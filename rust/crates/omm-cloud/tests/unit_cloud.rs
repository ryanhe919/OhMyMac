//! 验证 omm-cloud 对 iCloud Drive 与 FileProvider 挂载卷的分类、占位分离、硬链接去重与过滤排序。

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_cloud::{
    classify_file_provider_mount, clean_icloud_placeholder_name, is_icloud_placeholder_name,
    scan_cloud_storage_in_home,
};
use omm_domain::{CloudProviderKind, CloudScanRequest};

type TestResult = Result<(), Box<dyn Error>>;

const SPARSE_LOGICAL_SIZE: u64 = 16 * 1024 * 1024; // 稀疏云端占位文件的逻辑测试大小（16 MiB）

/// 向指定路径写入实心非零字节并刷盘以确保文件系统分配真实物理磁盘块。
fn write_allocated_file(path: &Path, byte_len: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(&vec![0x5Au8; byte_len])?;
    file.sync_all()?;
    Ok(())
}

/// 创建仅设置逻辑长度而不写入数据块的稀疏文件，用于模拟零物理块占用的云端占位文件。
fn write_sparse_dataless_file(path: &Path, logical_len: u64) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = File::create(path)?;
    file.set_len(logical_len)?;
    file.sync_all()?;
    Ok(())
}

/// 验证常见第三方 FileProvider 挂载目录名称能准确映射至对应云盘枚举与展示标题。
#[test]
fn unit_provider_mount_classification() {
    assert_eq!(
        classify_file_provider_mount("GoogleDrive-work@example.com"),
        (
            CloudProviderKind::GoogleDrive,
            "Google Drive (work@example.com)".to_string()
        )
    );
    assert_eq!(
        classify_file_provider_mount("OneDrive-Personal"),
        (
            CloudProviderKind::OneDrive,
            "OneDrive (Personal)".to_string()
        )
    );
    assert_eq!(
        classify_file_provider_mount("Dropbox"),
        (CloudProviderKind::Dropbox, "Dropbox".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("Dropbox (Personal)"),
        (CloudProviderKind::Dropbox, "Dropbox (Personal)".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("Box-Box"),
        (CloudProviderKind::Box, "Box".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("box_work"),
        (CloudProviderKind::Box, "Box (work)".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("pCloudDrive"),
        (
            CloudProviderKind::OtherFileProvider,
            "pCloudDrive".to_string()
        )
    );
    assert!(CloudProviderKind::ICloudDrive.supports_safe_eviction());
    assert!(!CloudProviderKind::GoogleDrive.supports_safe_eviction());
    assert!(!CloudProviderKind::OneDrive.supports_safe_eviction());
    assert!(!CloudProviderKind::Dropbox.supports_safe_eviction());
}

/// 验证 `.icloud` 占位文件名识别与可读展示名称剥离逻辑。
#[test]
fn unit_icloud_placeholder_name_helpers() {
    assert!(is_icloud_placeholder_name(".QuarterlyDeck.key.icloud"));
    assert!(!is_icloud_placeholder_name("RegularFile.pdf"));
    assert!(!is_icloud_placeholder_name(".icloud"));
    assert_eq!(
        clean_icloud_placeholder_name(".QuarterlyDeck.key.icloud"),
        "QuarterlyDeck.key"
    );
    assert_eq!(
        clean_icloud_placeholder_name("RegularFile.pdf"),
        "RegularFile.pdf"
    );
}

/// 验证多云盘混合扫描能准确区分本地物理块占用与云端 dataless 占位文件并生成汇总统计。
#[test]
fn unit_scan_separates_local_physical_and_dataless_across_providers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();

    let icloud_docs = home.join("Library/Mobile Documents/com~apple~CloudDocs");
    let icloud_pages = home.join("Library/Mobile Documents/com~apple~Pages");
    write_allocated_file(&icloud_docs.join("Videos/Demo.mov"), 128 * 1024)?;
    write_allocated_file(&icloud_docs.join("Docs/.Archive.zip.icloud"), 256)?;
    write_allocated_file(&icloud_pages.join("Deck.pages"), 64 * 1024)?;

    let gdrive = home.join("Library/CloudStorage/GoogleDrive-alice@example.com");
    write_allocated_file(&gdrive.join("My Drive/Dataset.bin"), 96 * 1024)?;
    write_sparse_dataless_file(
        &gdrive.join("My Drive/CloudOnly4K.mov"),
        SPARSE_LOGICAL_SIZE,
    )?;

    let onedrive = home.join("Library/CloudStorage/OneDrive-Personal");
    write_allocated_file(&onedrive.join("Photos/Trip.raw"), 48 * 1024)?;

    let dropbox = home.join("Library/CloudStorage/Dropbox");
    write_sparse_dataless_file(&dropbox.join("Backups/Full.tar"), SPARSE_LOGICAL_SIZE)?;

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;

    assert_eq!(report.providers.len(), 4);
    assert_eq!(report.total_downloaded_files, 4);
    assert_eq!(report.total_dataless_files, 3);
    assert!(report.total_local_physical_bytes >= (128 + 64 + 96 + 48) * 1024);
    assert!(report.total_cloud_only_logical_bytes >= SPARSE_LOGICAL_SIZE * 2);

    let icloud_summary = report
        .providers
        .iter()
        .find(|p| p.provider == CloudProviderKind::ICloudDrive)
        .ok_or("missing iCloud Drive summary")?;
    assert!(icloud_summary.supports_safe_eviction);
    assert_eq!(icloud_summary.downloaded_file_count, 2);
    assert_eq!(icloud_summary.dataless_file_count, 1);

    let gdrive_summary = report
        .providers
        .iter()
        .find(|p| p.provider == CloudProviderKind::GoogleDrive)
        .ok_or("missing Google Drive summary")?;
    assert!(!gdrive_summary.supports_safe_eviction);
    assert_eq!(gdrive_summary.downloaded_file_count, 1);
    assert_eq!(gdrive_summary.dataless_file_count, 1);
    assert_eq!(gdrive_summary.cloud_only_logical_bytes, SPARSE_LOGICAL_SIZE);

    let stub_item = report
        .items
        .iter()
        .find(|item| item.display_name == "Archive.zip")
        .ok_or("missing cleaned iCloud placeholder item")?;
    assert!(stub_item.is_dataless);
    assert_eq!(stub_item.physical_bytes, 0);
    assert!(!stub_item.supports_safe_eviction);

    let downloaded_icloud = report
        .items
        .iter()
        .find(|item| item.display_name == "Demo.mov")
        .ok_or("missing downloaded iCloud file")?;
    assert!(!downloaded_icloud.is_dataless);
    assert!(downloaded_icloud.physical_bytes >= 128 * 1024);
    assert!(downloaded_icloud.supports_safe_eviction);

    let pages_item = report
        .items
        .iter()
        .find(|item| item.display_name == "Deck.pages")
        .ok_or("missing Pages container item")?;
    assert_eq!(pages_item.relative_path, "Pages/Deck.pages");

    assert!(
        report
            .items
            .windows(2)
            .all(|pair| pair[0].physical_bytes >= pair[1].physical_bytes)
    );
    Ok(())
}

/// 验证硬链接去重避免同一物理文件在汇总统计与明细列表中被重复计费。
#[test]
fn unit_hardlinks_are_deduplicated_without_double_counting() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let dropbox = home.join("Library/CloudStorage/Dropbox");
    let primary = dropbox.join("Project/model.bin");
    let hardlink = dropbox.join("Project/model_copy.bin");
    write_allocated_file(&primary, 64 * 1024)?;
    fs::hard_link(&primary, &hardlink)?;

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;
    assert_eq!(report.total_downloaded_files, 1);
    assert_eq!(report.items.len(), 1);
    Ok(())
}

/// 验证提供方过滤、最小体积阈值、占位排除与最大条数截断按契约生效。
#[test]
fn unit_scan_request_filters_provider_min_size_and_dataless() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();

    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");
    write_allocated_file(&icloud.join("Large.bin"), 256 * 1024)?;
    write_allocated_file(&icloud.join("Small.txt"), 4 * 1024)?;
    write_allocated_file(&icloud.join(".Placeholder.dmg.icloud"), 256)?;

    let gdrive = home.join("Library/CloudStorage/GoogleDrive-user@example.com");
    write_allocated_file(&gdrive.join("OtherLarge.bin"), 256 * 1024)?;

    let cancel = AtomicBool::new(false);
    let request = CloudScanRequest {
        provider_filter: Some(CloudProviderKind::ICloudDrive),
        min_size_bytes: 128 * 1024,
        min_age_days: 0,
        include_dataless: false,
        max_items: 10,
    };
    let report = scan_cloud_storage_in_home(home, &request, &cancel)?;

    assert_eq!(report.providers.len(), 1);
    assert_eq!(report.providers[0].provider, CloudProviderKind::ICloudDrive);
    assert_eq!(report.providers[0].downloaded_file_count, 2);
    assert_eq!(report.providers[0].dataless_file_count, 1);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].display_name, "Large.bin");
    Ok(())
}

/// 验证遍历不会进入 `.pages`/`.key`/`.rtfd` 复合文档包内部拆解子文件。
#[test]
fn unit_package_bundle_internals_are_never_emitted() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");

    write_allocated_file(&icloud.join("Standalone.pdf"), 32 * 1024)?;
    write_allocated_file(&icloud.join("Deck.key/index.iwa"), 64 * 1024)?;
    write_allocated_file(&icloud.join("Deck.key/Data/video.mov"), 128 * 1024)?;
    write_allocated_file(&icloud.join("Report.pages/Index/Document.iwa"), 32 * 1024)?;
    write_allocated_file(&icloud.join("Notes.rtfd/TXT.rtf"), 16 * 1024)?;

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel)?;
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].display_name, "Standalone.pdf");
    assert!(!report.items.iter().any(|item| item.path.contains(".key/")
        || item.path.contains(".pages/")
        || item.path.contains(".rtfd/")));
    Ok(())
}

/// 验证多云盘在全局条数上限较小时通过公平配额防止大容量第三方云盘饿死 iCloud 条目。
#[test]
fn unit_provider_fairness_prevents_starvation_under_small_max_items() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let gdrive = home.join("Library/CloudStorage/GoogleDrive-big@example.com/My Drive");
    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs/Docs");

    for idx in 0..20 {
        write_allocated_file(&gdrive.join(format!("Huge_{idx:02}.bin")), 128 * 1024)?;
    }
    for idx in 0..3 {
        write_allocated_file(&icloud.join(format!("Small_{idx:02}.pdf")), 8 * 1024)?;
    }

    let cancel = AtomicBool::new(false);
    let request = CloudScanRequest {
        max_items: 8,
        ..CloudScanRequest::default()
    };
    let report = scan_cloud_storage_in_home(home, &request, &cancel)?;
    assert_eq!(report.items.len(), 8);
    let icloud_count = report
        .items
        .iter()
        .filter(|item| item.provider == CloudProviderKind::ICloudDrive)
        .count();
    let gdrive_count = report
        .items
        .iter()
        .filter(|item| item.provider == CloudProviderKind::GoogleDrive)
        .count();
    assert_eq!(icloud_count, 3);
    assert_eq!(gdrive_count, 5);
    Ok(())
}
