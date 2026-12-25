//! 命令行 `omm cloud scan` 黑盒端到端契约测试：验证多云盘元数据分离、零回拉与参数过滤。

use std::error::Error;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{CloudProviderKind, CloudScanReport};

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径
const TWO_MIB_BYTES: usize = 2 * 1024 * 1024; // 用于测试 --min-size-mb 过滤的 2 MiB 实心文件尺寸
const CLOUD_SPARSE_BYTES: u64 = 12 * 1024 * 1024; // 用于测试云端占位的 12 MiB 稀疏文件尺寸

/// 在隔离临时主目录下执行 `omm` 命令行子进程并返回执行输出。
fn run_omm_in_home(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 在沙盒主目录中构造 iCloud Drive、Google Drive、OneDrive 与不可读占位测试夹具。
fn seed_cloud_home(home: &Path) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs/Design");
    fs::create_dir_all(&icloud)?;
    let mut big_local = File::create(icloud.join("Showreel.mov"))?;
    big_local.write_all(&vec![0x42u8; TWO_MIB_BYTES])?;
    big_local.sync_all()?;

    let mut stub = File::create(icloud.join(".ArchivedDeck.key.icloud"))?;
    stub.write_all(b"icloud-stub")?;
    stub.sync_all()?;

    let gdrive = home.join("Library/CloudStorage/GoogleDrive-cli@example.com/My Drive");
    fs::create_dir_all(&gdrive)?;
    let dataless_path = gdrive.join("CloudOnlyDataset.parquet");
    let sparse = File::create(&dataless_path)?;
    sparse.set_len(CLOUD_SPARSE_BYTES)?;
    sparse.sync_all()?;
    drop(sparse);
    fs::set_permissions(&dataless_path, Permissions::from_mode(0o000))?;

    let onedrive = home.join("Library/CloudStorage/OneDrive-Work/Docs");
    fs::create_dir_all(&onedrive)?;
    let mut small_doc = File::create(onedrive.join("Note.txt"))?;
    small_doc.write_all(&[0x31u8; 4096])?;
    small_doc.sync_all()?;

    Ok(dataless_path)
}

/// 验证 `omm cloud scan` 黑盒 JSON 输出、提供方与体积过滤、零回拉及非法提供方错误退出码。
#[test]
fn e2e_cloud_cli_scan_filters_zero_hydration_and_invalid_provider() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let dataless_path = seed_cloud_home(&home)?;

    let full_out = run_omm_in_home(&home, &["cloud", "scan", "--json"])?;
    let _ = fs::set_permissions(&dataless_path, Permissions::from_mode(0o644));
    assert_eq!(full_out.status.code(), Some(0));

    let report: CloudScanReport = serde_json::from_slice(&full_out.stdout)?;
    assert_eq!(report.providers.len(), 3);
    assert_eq!(report.total_downloaded_files, 2);
    assert_eq!(report.total_dataless_files, 2);
    assert!(report.total_local_physical_bytes >= TWO_MIB_BYTES as u64);
    assert!(report.total_cloud_only_logical_bytes >= CLOUD_SPARSE_BYTES);

    let gdrive_item = report
        .items
        .iter()
        .find(|item| item.display_name == "CloudOnlyDataset.parquet")
        .ok_or("expected chmod 000 Google Drive dataless file in JSON output")?;
    assert!(gdrive_item.is_dataless);
    assert_eq!(gdrive_item.physical_bytes, 0);
    assert!(!gdrive_item.supports_safe_eviction);

    let filtered_out = run_omm_in_home(
        &home,
        &[
            "cloud",
            "scan",
            "--provider",
            "icloud_drive",
            "--min-size-mb",
            "1",
            "--downloaded-only",
            "--json",
        ],
    )?;
    assert_eq!(filtered_out.status.code(), Some(0));
    let filtered: CloudScanReport = serde_json::from_slice(&filtered_out.stdout)?;
    assert_eq!(filtered.providers.len(), 1);
    assert_eq!(
        filtered.providers[0].provider,
        CloudProviderKind::ICloudDrive
    );
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].display_name, "Showreel.mov");
    assert!(filtered.items[0].supports_safe_eviction);

    let invalid_out = run_omm_in_home(&home, &["cloud", "scan", "--provider", "unknown_cloud"])?;
    assert_ne!(invalid_out.status.code(), Some(0));
    Ok(())
}
