//! 提供 iCloud Drive 与本地 FileProvider 云盘的零回拉只读元数据扫描引擎。

mod metadata;
mod providers;
mod walker;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use omm_domain::{
    CloudScanReport, CloudScanRequest, DEFAULT_CLOUD_MAX_ITEMS, DomainError, HARD_CLOUD_MAX_ITEMS,
};
use omm_scanner::now_epoch_secs;

pub use metadata::{clean_icloud_placeholder_name, is_icloud_placeholder_name};
pub use providers::classify_file_provider_mount;

/// 使用当前系统用户主目录执行零回拉云盘只读元数据扫描。
pub fn scan_cloud_storage_default(
    request: &CloudScanRequest,
    cancel_flag: &AtomicBool,
) -> Result<CloudScanReport, DomainError> {
    let home = resolve_user_home()?;
    scan_cloud_storage_in_home(&home, request, cancel_flag)
}

/// 在指定主目录路径下执行零回拉云盘只读元数据扫描并汇总报告。
pub fn scan_cloud_storage_in_home(
    home: &Path,
    request: &CloudScanRequest,
    cancel_flag: &AtomicBool,
) -> Result<CloudScanReport, DomainError> {
    if cancel_flag.load(Ordering::Relaxed) {
        return Err(DomainError::ProviderFailure {
            provider: "cloud".to_string(),
            message: "Cloud storage scan cancelled".to_string(),
        });
    }

    let started = Instant::now();
    let now_secs = now_epoch_secs();
    let discovered = providers::discover_cloud_roots(home, request.provider_filter);

    let mut report = CloudScanReport {
        restricted_dir_count: discovered.restricted_dir_count,
        warnings: discovered.warnings,
        ..CloudScanReport::default()
    };

    let mut all_items = Vec::new();
    for mount in &discovered.roots {
        let outcome = walker::walk_cloud_mount(mount, request, cancel_flag, now_secs)?;
        report.total_local_physical_bytes = report
            .total_local_physical_bytes
            .saturating_add(outcome.summary.local_physical_bytes);
        report.total_cloud_only_logical_bytes = report
            .total_cloud_only_logical_bytes
            .saturating_add(outcome.summary.cloud_only_logical_bytes);
        report.total_downloaded_files = report
            .total_downloaded_files
            .saturating_add(outcome.summary.downloaded_file_count);
        report.total_dataless_files = report
            .total_dataless_files
            .saturating_add(outcome.summary.dataless_file_count);
        report.restricted_dir_count = report
            .restricted_dir_count
            .saturating_add(outcome.restricted_dir_count);
        report.warnings.extend(outcome.warnings);
        report.providers.push(outcome.summary);
        all_items.extend(outcome.items);
    }

    all_items.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    let effective_limit = resolve_item_limit(request.max_items);
    all_items.truncate(effective_limit);
    report.items = all_items;
    report.duration_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

/// 将请求的最大条目限制规范化至默认与安全硬上限区间内。
fn resolve_item_limit(requested: u32) -> usize {
    let clamped = if requested == 0 {
        DEFAULT_CLOUD_MAX_ITEMS
    } else {
        requested.min(HARD_CLOUD_MAX_ITEMS)
    };
    clamped as usize
}

/// 解析当前进程的宿主机用户主目录绝对路径。
fn resolve_user_home() -> Result<PathBuf, DomainError> {
    std::env::var_os("HOME")
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "cloud".to_string(),
            message: "HOME environment variable is not set".to_string(),
        })
}
