//! 提供 iCloud Drive 与本地 FileProvider 云盘的零回拉只读元数据扫描引擎。

mod metadata;
mod providers;
mod remote_analysis;
mod remote_oauth;
mod remote_parsers;
mod remote_parsers_dto;
mod walker;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use omm_domain::{
    CloudScanReport, CloudScanRequest, CloudStorageItem, DEFAULT_CLOUD_MAX_ITEMS, DomainError,
    HARD_CLOUD_MAX_ITEMS,
};
use omm_scanner::now_epoch_secs;

pub use metadata::{clean_icloud_placeholder_name, is_icloud_placeholder_name};
pub use providers::classify_file_provider_mount;
pub use remote_analysis::analyze_remote_cloud_files;
pub use remote_oauth::{
    all_oauth_provider_descriptors, oauth_provider_descriptor, redact_sensitive_text,
    validate_oauth_client_id, validate_pkce_verifier, validate_provider_endpoint_url,
    validate_redirect_uri, validate_remote_file_id,
};
pub use remote_parsers::{
    MAX_REMOTE_JSON_BYTES, parse_remote_cloud_files_page_json, parse_remote_cloud_quota_json,
};
pub use remote_parsers_dto::{compute_age_days, parse_rfc3339_epoch_secs};

/// 使用当前系统用户主目录执行零回拉云盘只读元数据扫描。
pub fn scan_cloud_storage_default(
    request: &CloudScanRequest,
    cancel_flag: &AtomicBool,
) -> Result<CloudScanReport, DomainError> {
    let home = resolve_user_home()?;
    scan_cloud_storage_in_home(&home, request, cancel_flag)
}

/// 在指定主目录路径下执行零回拉云盘只读元数据扫描并按多云盘公平配额汇总报告。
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
    let effective_limit = resolve_item_limit(request.max_items);
    let discovered = providers::discover_cloud_roots(home, request.provider_filter);

    let mut report = CloudScanReport {
        restricted_dir_count: discovered.restricted_dir_count,
        warnings: discovered.warnings,
        ..CloudScanReport::default()
    };

    let mut per_mount_items: Vec<Vec<CloudStorageItem>> =
        Vec::with_capacity(discovered.roots.len());
    for mount in &discovered.roots {
        let outcome =
            walker::walk_cloud_mount(mount, request, cancel_flag, now_secs, effective_limit)?;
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
        if !outcome.items.is_empty() {
            per_mount_items.push(outcome.items);
        }
    }

    report.items = merge_fair_top_items(per_mount_items, effective_limit);
    report.duration_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

/// 在全局条数上限内为每个非空挂载卷保留公平基础配额，再按全局体积补齐剩余名额，避免单云盘饿死其他云盘。
fn merge_fair_top_items(
    per_mount_items: Vec<Vec<CloudStorageItem>>,
    limit: usize,
) -> Vec<CloudStorageItem> {
    if per_mount_items.is_empty() || limit == 0 {
        return Vec::new();
    }
    if per_mount_items.len() == 1 {
        let mut only = per_mount_items.into_iter().next().unwrap_or_default();
        only.truncate(limit);
        return only;
    }

    let quota = (limit / per_mount_items.len()).max(1);
    let mut selected = Vec::with_capacity(limit);
    let mut overflow = Vec::new();

    for items in per_mount_items {
        let mut iter = items.into_iter();
        for item in iter.by_ref().take(quota) {
            selected.push(item);
        }
        overflow.extend(iter);
    }

    walker::sort_cloud_items(&mut selected);
    if selected.len() > limit {
        selected.truncate(limit);
        return selected;
    }

    if selected.len() < limit && !overflow.is_empty() {
        walker::sort_cloud_items(&mut overflow);
        let remaining = limit - selected.len();
        selected.extend(overflow.into_iter().take(remaining));
        walker::sort_cloud_items(&mut selected);
    }
    selected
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
