//! 个人杂乱文件整理模块的 UniFFI 跨语言记录与枚举模型定义。

use crate::models_cleanup::FfiCleanupItem;

/// 跨语言传输的重复文件主副本保留策略枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDuplicateRetentionPolicy {
    NewestModified,
    OldestCreated,
    ShortestPath,
    PreferDocuments,
}

/// 跨语言传输的下载来源分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDownloadSourceKind {
    Safari,
    Chrome,
    Arc,
    Edge,
    Firefox,
    Slack,
    WeChat,
    Mail,
    AirDrop,
    AppStoreOrInstaller,
    DirectOrUnknown,
}

/// 跨语言传输的下载文件类型分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDownloadItemKind {
    Installer,
    Archive,
    Document,
    Media,
    Other,
}

/// 跨语言传输的可选外置或本地磁盘卷记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClutterVolumeOption {
    pub path: String,
    pub name: String,
    pub is_external: bool,
    pub is_removable: bool,
    pub available_bytes: u64,
    pub total_bytes: u64,
}

/// 跨语言传输的单条下载目录智能归类条目记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDownloadClutterItem {
    pub id: String,
    pub title: String,
    pub path: String,
    pub size_bytes: u64,
    pub source_kind: FfiDownloadSourceKind,
    pub source_label: String,
    pub where_from_url: Option<String>,
    pub item_kind: FfiDownloadItemKind,
    pub downloaded_epoch_secs: Option<i64>,
    pub inactive_days: Option<u32>,
    pub is_protected: bool,
}

/// 跨语言传输的杂乱整理扫描请求参数记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClutterScanRequest {
    pub scan_roots: Vec<String>,
    pub include_downloads: bool,
    pub include_duplicates: bool,
    pub include_large_old: bool,
    pub include_ai_clutter: bool,
    pub duplicate_policy: FfiDuplicateRetentionPolicy,
    pub large_file_min_bytes: u64,
    pub large_file_min_days: u32,
    pub operation_id: Option<String>,
}

/// 跨语言传输的杂乱整理四维综合扫描报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClutterScanReport {
    pub scanned_roots: Vec<String>,
    pub available_volumes: Vec<FfiClutterVolumeOption>,
    pub downloads: Vec<FfiDownloadClutterItem>,
    pub duplicates: Vec<FfiCleanupItem>,
    pub large_old_files: Vec<FfiCleanupItem>,
    pub ai_clutter: Vec<FfiCleanupItem>,
    pub total_reclaimable_bytes: u64,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
    pub scanned_at_epoch_secs: i64,
}
