//! 全卷废纸篓检测与带规范路径护栏的清倒单元测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use omm_domain::{CleanupActionKind, CleanupConfig, CleanupRiskLevel};

use crate::trash_bins::{empty_trash_dir_checked, scan_trash_bins_in};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证扫描能发现启动盘与外置卷非空废纸篓、跳过指向根目录的符号链接且绝不默认勾选。
#[test]
fn scans_startup_and_external_volume_trashes_never_preselected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let volumes = root.join("Volumes");
    let uid = 501u32;

    let startup_trash = home.join(".Trash");
    fs::create_dir_all(&startup_trash)?;
    fs::write(startup_trash.join("old-doc.pdf"), vec![1u8; 8192])?;
    fs::write(startup_trash.join(".DS_Store"), vec![0u8; 1024])?;

    let ext_trash = volumes.join("BackupSSD/.Trashes/501");
    fs::create_dir_all(&ext_trash)?;
    fs::write(ext_trash.join("movie.mov"), vec![2u8; 16384])?;

    let empty_ext = volumes.join("EmptyUSB/.Trashes/501");
    fs::create_dir_all(&empty_ext)?;
    fs::write(empty_ext.join(".DS_Store"), vec![0u8; 512])?;

    symlink(Path::new("/"), volumes.join("Macintosh HD"))?;

    let cfg = CleanupConfig::default_macos();
    let result = scan_trash_bins_in(&home, &volumes, uid, &cfg);

    assert_eq!(result.restricted_dirs, 0);
    assert!(result.warnings.is_empty());
    assert_eq!(result.items.len(), 2);

    for item in &result.items {
        assert_eq!(item.subcategory, "废纸篓清理");
        assert_eq!(item.action, CleanupActionKind::EmptyTrashVolume);
        assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(!item.recommended_selected);
        assert!(item.size_bytes > 0);
    }
    assert!(
        result
            .items
            .iter()
            .any(|i| i.id == "trash:volume:startup" && i.title.contains("1 项"))
    );
    assert!(
        result
            .items
            .iter()
            .any(|i| i.id == "trash:volume:BackupSSD" && i.title.contains("1 项"))
    );
    Ok(())
}

/// 验证安全清倒会保留废纸篓目录自身、精确统计释放字节并在局部受限时继续清理其余条目。
#[test]
fn empty_trash_dir_checked_keeps_trash_dir_and_reports_partial_failures() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let trash_dir = root.join(".Trash");
    let locked_sub = trash_dir.join("locked_folder");
    fs::create_dir_all(&locked_sub)?;

    fs::write(trash_dir.join("removable-a.bin"), vec![3u8; 8192])?;
    fs::write(locked_sub.join("stuck.bin"), vec![4u8; 4096])?;
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o500))?;

    let allowed = vec![trash_dir.clone()];
    let report = empty_trash_dir_checked(&trash_dir, &allowed)?;
    let _ = fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o700));

    assert!(trash_dir.is_dir());
    assert!(!trash_dir.join("removable-a.bin").exists());
    assert_eq!(report.removed_count, 1);
    assert!(report.reclaimed_bytes >= 8192);
    assert!(!report.failed_entries.is_empty());

    let second = empty_trash_dir_checked(&trash_dir, &allowed)?;
    assert!(trash_dir.is_dir());
    assert!(second.failed_entries.is_empty());
    assert_eq!(second.removed_count, 2);
    assert!(second.reclaimed_bytes >= 4096);
    Ok(())
}

/// 验证仅包含空子目录的废纸篓在清倒后会准确计入被移除目录数且保留废纸篓目录自身。
#[test]
fn empty_trash_dir_checked_counts_removed_empty_subdirectories() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let trash_dir = root.join(".Trash");
    fs::create_dir_all(trash_dir.join("empty_a/nested_empty"))?;
    fs::create_dir_all(trash_dir.join("empty_b"))?;

    let allowed = vec![trash_dir.clone()];
    let report = empty_trash_dir_checked(&trash_dir, &allowed)?;

    assert!(trash_dir.is_dir());
    assert!(report.failed_entries.is_empty());
    assert_eq!(report.removed_count, 3);
    assert_eq!(report.reclaimed_bytes, 0);
    assert!(fs::read_dir(&trash_dir)?.next().is_none());
    Ok(())
}
