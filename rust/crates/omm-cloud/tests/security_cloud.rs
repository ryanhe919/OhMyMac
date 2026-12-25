//! 验证 omm-cloud 的零回拉元数据安全契约、符号链接逃逸/环路拦截及受限目录优雅降级。

use std::error::Error;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_cloud::scan_cloud_storage_in_home;
use omm_domain::CloudScanRequest;

type TestResult = Result<(), Box<dyn Error>>;

const SPARSE_PLACEHOLDER_BYTES: u64 = 32 * 1024 * 1024; // 零物理块占位测试文件的逻辑大小（32 MiB）

/// RAII 权限恢复守卫，确保测试结束时将临时目录或文件恢复为可清理权限。
struct ModeRestoreGuard {
    path: std::path::PathBuf,
    mode: u32,
}

impl Drop for ModeRestoreGuard {
    /// 在测试作用域退出时自动还原文件系统条目权限以便临时目录清理。
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, Permissions::from_mode(self.mode));
    }
}

/// 写入具备真实物理块的测试文件并刷盘。
fn create_solid_file(path: &Path, len: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(&vec![0xA5u8; len])?;
    file.sync_all()?;
    Ok(())
}

/// 验证扫描 chmod 000 不可读云盘文件与稀疏占位文件绝不调用 open/read 触发 FileProvider 回拉。
#[test]
fn security_zero_hydration_never_opens_or_reads_cloud_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let gdrive = home.join("Library/CloudStorage/GoogleDrive-sec@example.com/My Drive");
    fs::create_dir_all(&gdrive)?;

    let local_file = gdrive.join("UnreadableLocal.bin");
    create_solid_file(&local_file, 64 * 1024)?;

    let dataless_file = gdrive.join("UnreadableCloudOnly.mov");
    let sparse = File::create(&dataless_file)?;
    sparse.set_len(SPARSE_PLACEHOLDER_BYTES)?;
    sparse.sync_all()?;
    drop(sparse);

    fs::set_permissions(&local_file, Permissions::from_mode(0o000))?;
    let _guard_local = ModeRestoreGuard {
        path: local_file.clone(),
        mode: 0o644,
    };
    fs::set_permissions(&dataless_file, Permissions::from_mode(0o000))?;
    let _guard_dataless = ModeRestoreGuard {
        path: dataless_file.clone(),
        mode: 0o644,
    };

    let atime_local_before = fs::symlink_metadata(&local_file)?.atime();
    let atime_dataless_before = fs::symlink_metadata(&dataless_file)?.atime();

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;

    assert_eq!(report.restricted_dir_count, 0);
    assert_eq!(report.total_downloaded_files, 1);
    assert_eq!(report.total_dataless_files, 1);

    let scanned_local = report
        .items
        .iter()
        .find(|item| item.display_name == "UnreadableLocal.bin")
        .ok_or("expected chmod 000 local file to be inventoried via lstat without open()")?;
    assert!(!scanned_local.is_dataless);
    assert!(scanned_local.physical_bytes >= 64 * 1024);

    let scanned_dataless = report
        .items
        .iter()
        .find(|item| item.display_name == "UnreadableCloudOnly.mov")
        .ok_or("expected chmod 000 sparse dataless file to be classified without open()")?;
    assert!(scanned_dataless.is_dataless);
    assert_eq!(scanned_dataless.physical_bytes, 0);
    assert_eq!(scanned_dataless.logical_bytes, SPARSE_PLACEHOLDER_BYTES);

    assert_eq!(
        fs::symlink_metadata(&local_file)?.atime(),
        atime_local_before
    );
    assert_eq!(
        fs::symlink_metadata(&dataless_file)?.atime(),
        atime_dataless_before
    );
    Ok(())
}

/// 验证云盘根目录内的外部符号链接逃逸与目录环路均被严格忽略且不发生死循环。
#[test]
fn security_symlinks_and_directory_loops_are_strictly_ignored() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();

    let secret_outside = home.join("OutsideSecret.txt");
    create_solid_file(&secret_outside, 32 * 1024)?;

    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");
    let nested = icloud.join("Work/Sub");
    create_solid_file(&nested.join("RealDoc.pdf"), 32 * 1024)?;

    symlink(&secret_outside, icloud.join("EscapeLink.txt"))?;
    symlink(&icloud, nested.join("LoopToRoot"))?;

    let cloud_storage = home.join("Library/CloudStorage");
    fs::create_dir_all(&cloud_storage)?;
    symlink(home, cloud_storage.join("GoogleDrive-SymlinkMount"))?;

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;

    assert_eq!(report.providers.len(), 1);
    assert_eq!(report.total_downloaded_files, 1);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].display_name, "RealDoc.pdf");
    Ok(())
}

/// 验证遇到无权限受限子目录时优雅降级记录计数与告警而不中断其余可读目录扫描。
#[test]
fn security_permission_denied_directory_degrades_gracefully() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let onedrive = home.join("Library/CloudStorage/OneDrive-Enterprise");
    let readable = onedrive.join("Readable");
    let locked = onedrive.join("LockedVault");

    create_solid_file(&readable.join("Visible.bin"), 32 * 1024)?;
    create_solid_file(&locked.join("Hidden.bin"), 32 * 1024)?;

    fs::set_permissions(&locked, Permissions::from_mode(0o000))?;
    let _guard = ModeRestoreGuard {
        path: locked.clone(),
        mode: 0o755,
    };

    let enforce_perm_check = fs::read_dir(&locked).is_err();
    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;

    assert!(
        report
            .items
            .iter()
            .any(|item| item.display_name == "Visible.bin")
    );
    if enforce_perm_check {
        assert!(report.restricted_dir_count >= 1);
        assert!(!report.warnings.is_empty());
        assert!(
            !report
                .items
                .iter()
                .any(|item| item.display_name == "Hidden.bin")
        );
    }
    Ok(())
}

/// 验证安全遍历绝不暴露 `.photoslibrary`/`.pages`/`.key` 复合包内部子文件供单独驱逐或删除。
#[test]
fn security_package_bundle_internals_never_exposed_for_mutation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");

    create_solid_file(
        &icloud.join("Photos.photoslibrary/database/Photos.sqlite"),
        64 * 1024,
    )?;
    create_solid_file(&icloud.join("Board.key/Data/slide.mov"), 64 * 1024)?;
    create_solid_file(&icloud.join("Safe.pdf"), 16 * 1024)?;

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].display_name, "Safe.pdf");
    Ok(())
}
