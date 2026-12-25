//! 面向 Swift 宿主暴露的实时恶意软件监控配置、状态、告警与后台增量扫描 FFI 模型定义。

use crate::models_malware::{FfiMalwareScanReport, FfiMalwareThreat};

/// 跨 FFI 传输的后台定期增量扫描频率枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPeriodicScanFrequency {
    Off,
    Every6Hours,
    Daily,
    Weekly,
}

/// 跨 FFI 传输的实时恶意威胁告警来源枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRealtimeAlertSource {
    FSEventsRealtime,
    PeriodicIncremental,
}

/// 跨 FFI 传输的实时恶意软件监控配置记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRealtimeProtectionConfig {
    pub enabled: bool,
    pub periodic_frequency: FfiPeriodicScanFrequency,
    pub watch_paths: Vec<String>,
    pub excluded_dir_names: Vec<String>,
    pub debounce_ms: u64,
    pub max_files_per_sec: u32,
    pub auto_notify: bool,
}

/// 跨 FFI 传输的单条实时恶意软件威胁告警记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRealtimeMalwareAlert {
    pub id: String,
    pub threat: FfiMalwareThreat,
    pub source: FfiRealtimeAlertSource,
    pub detected_at_epoch_secs: i64,
    pub acknowledged: bool,
    pub quarantined: bool,
}

/// 跨 FFI 传输的实时防护运行态与事件计数快照记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRealtimeProtectionStatus {
    pub is_running: bool,
    pub backend_name: String,
    pub watched_path_count: u32,
    pub events_received: u64,
    pub events_debounced: u64,
    pub events_excluded: u64,
    pub events_rate_limited: u64,
    pub files_scanned: u64,
    pub threats_detected: u64,
    pub active_alert_count: u32,
    pub last_event_epoch_secs: Option<i64>,
    pub last_incremental_scan_epoch_secs: Option<i64>,
    pub last_incremental_skipped_unmodified: u64,
}

/// 跨 FFI 传输的后台增量恶意软件扫描请求记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIncrementalScanRequest {
    pub custom_paths: Vec<String>,
    pub include_default_targets: bool,
}

/// 跨 FFI 传输的后台增量恶意软件扫描汇总报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIncrementalScanReport {
    pub scan_report: FfiMalwareScanReport,
    pub skipped_unmodified_count: u64,
    pub cache_entries_count: u64,
    pub reindexed_due_to_rule_update: bool,
    pub new_alerts: Vec<FfiRealtimeMalwareAlert>,
}
