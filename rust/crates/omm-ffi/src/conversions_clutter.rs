//! 个人杂乱文件整理领域模型与 FFI 跨语言类型之间的双向转换实现。

use omm_domain::{
    ClutterScanReport, ClutterScanRequest, ClutterVolumeOption, DownloadClutterItem,
    DownloadItemKind, DownloadSourceKind, DuplicateRetentionPolicy,
};

use crate::models_clutter::{
    FfiClutterScanReport, FfiClutterScanRequest, FfiClutterVolumeOption, FfiDownloadClutterItem,
    FfiDownloadItemKind, FfiDownloadSourceKind, FfiDuplicateRetentionPolicy,
};

impl From<DuplicateRetentionPolicy> for FfiDuplicateRetentionPolicy {
    /// 将领域重复文件保留策略转换为 FFI 策略枚举。
    fn from(value: DuplicateRetentionPolicy) -> Self {
        match value {
            DuplicateRetentionPolicy::NewestModified => Self::NewestModified,
            DuplicateRetentionPolicy::OldestCreated => Self::OldestCreated,
            DuplicateRetentionPolicy::ShortestPath => Self::ShortestPath,
            DuplicateRetentionPolicy::PreferDocuments => Self::PreferDocuments,
        }
    }
}

impl From<FfiDuplicateRetentionPolicy> for DuplicateRetentionPolicy {
    /// 将 FFI 重复文件保留策略还原为领域策略枚举。
    fn from(value: FfiDuplicateRetentionPolicy) -> Self {
        match value {
            FfiDuplicateRetentionPolicy::NewestModified => Self::NewestModified,
            FfiDuplicateRetentionPolicy::OldestCreated => Self::OldestCreated,
            FfiDuplicateRetentionPolicy::ShortestPath => Self::ShortestPath,
            FfiDuplicateRetentionPolicy::PreferDocuments => Self::PreferDocuments,
        }
    }
}

impl From<DownloadSourceKind> for FfiDownloadSourceKind {
    /// 将领域下载来源枚举转换为 FFI 下载来源枚举。
    fn from(value: DownloadSourceKind) -> Self {
        match value {
            DownloadSourceKind::Safari => Self::Safari,
            DownloadSourceKind::Chrome => Self::Chrome,
            DownloadSourceKind::Arc => Self::Arc,
            DownloadSourceKind::Edge => Self::Edge,
            DownloadSourceKind::Firefox => Self::Firefox,
            DownloadSourceKind::Slack => Self::Slack,
            DownloadSourceKind::WeChat => Self::WeChat,
            DownloadSourceKind::Mail => Self::Mail,
            DownloadSourceKind::AirDrop => Self::AirDrop,
            DownloadSourceKind::AppStoreOrInstaller => Self::AppStoreOrInstaller,
            DownloadSourceKind::DirectOrUnknown => Self::DirectOrUnknown,
        }
    }
}

impl From<DownloadItemKind> for FfiDownloadItemKind {
    /// 将领域下载内容类型枚举转换为 FFI 内容类型枚举。
    fn from(value: DownloadItemKind) -> Self {
        match value {
            DownloadItemKind::Installer => Self::Installer,
            DownloadItemKind::Archive => Self::Archive,
            DownloadItemKind::Document => Self::Document,
            DownloadItemKind::Media => Self::Media,
            DownloadItemKind::Other => Self::Other,
        }
    }
}

impl From<ClutterVolumeOption> for FfiClutterVolumeOption {
    /// 将领域磁盘卷选项转换为 FFI 磁盘卷记录。
    fn from(value: ClutterVolumeOption) -> Self {
        Self {
            path: value.path,
            name: value.name,
            is_external: value.is_external,
            is_removable: value.is_removable,
            available_bytes: value.available_bytes,
            total_bytes: value.total_bytes,
        }
    }
}

impl From<DownloadClutterItem> for FfiDownloadClutterItem {
    /// 将领域下载归类条目转换为 FFI 下载条目记录。
    fn from(value: DownloadClutterItem) -> Self {
        Self {
            id: value.id,
            title: value.title,
            path: value.path,
            size_bytes: value.size_bytes,
            source_kind: value.source_kind.into(),
            source_label: value.source_label,
            where_from_url: value.where_from_url,
            item_kind: value.item_kind.into(),
            downloaded_epoch_secs: value.downloaded_epoch_secs,
            inactive_days: value.inactive_days,
            is_protected: value.is_protected,
        }
    }
}

impl From<FfiClutterScanRequest> for ClutterScanRequest {
    /// 将 FFI 杂乱整理扫描请求还原为领域扫描请求模型。
    fn from(value: FfiClutterScanRequest) -> Self {
        Self {
            scan_roots: value.scan_roots,
            include_downloads: value.include_downloads,
            include_duplicates: value.include_duplicates,
            include_large_old: value.include_large_old,
            include_ai_clutter: value.include_ai_clutter,
            duplicate_policy: value.duplicate_policy.into(),
            large_file_min_bytes: value.large_file_min_bytes,
            large_file_min_days: value.large_file_min_days,
            operation_id: value.operation_id,
        }
    }
}

impl From<ClutterScanReport> for FfiClutterScanReport {
    /// 将领域杂乱整理扫描报告转换为 FFI 扫描报告记录。
    fn from(value: ClutterScanReport) -> Self {
        Self {
            scanned_roots: value.scanned_roots,
            available_volumes: value
                .available_volumes
                .into_iter()
                .map(Into::into)
                .collect(),
            downloads: value.downloads.into_iter().map(Into::into).collect(),
            duplicates: value.duplicates.into_iter().map(Into::into).collect(),
            large_old_files: value.large_old_files.into_iter().map(Into::into).collect(),
            ai_clutter: value.ai_clutter.into_iter().map(Into::into).collect(),
            total_reclaimable_bytes: value.total_reclaimable_bytes,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
            scanned_at_epoch_secs: value.scanned_at_epoch_secs,
        }
    }
}
