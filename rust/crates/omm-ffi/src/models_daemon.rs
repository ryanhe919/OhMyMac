//! 定义跨 UniFFI 边界暴露给 Swift 宿主的后台健康告警、废纸篓卸载残留提议与只读定时任务模型。

use crate::models_software::FfiAssociatedArtifact;

/// 跨 FFI 传输的后台健康告警类别枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiHealthAlertKind {
    LowDiskSpace,
    TrashOverflow,
    SustainedMemoryPressure,
    HungApplication,
    RealtimeMalwareThreat,
    TrashAppLeftovers,
}

/// 跨 FFI 传输的后台健康告警严重度等级枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiHealthAlertSeverity {
    Info,
    Warning,
    Critical,
}

/// 跨 FFI 传输的后台健康告警阈值、通道开关与冷却防骚扰配置记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHealthAlertConfig {
    pub enabled: bool,
    pub low_disk_free_percent_threshold: u8,
    pub low_disk_free_gb_threshold: u32,
    pub trash_overflow_gb_threshold: u32,
    pub memory_pressure_percent_threshold: u8,
    pub memory_pressure_sustained_samples: u32,
    pub hung_app_alerts_enabled: bool,
    pub malware_alerts_enabled: bool,
    pub trash_app_watcher_enabled: bool,
    pub cooldown_minutes: u32,
}

/// 跨 FFI 传输的单个无响应应用进程候选记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHungAppCandidate {
    pub pid: u32,
    pub name: String,
    pub bundle_id: Option<String>,
}

/// 跨 FFI 传输的单轮健康告警评估输入快照记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHealthAlertEvaluationInput {
    pub startup_disk_total_bytes: u64,
    pub startup_disk_free_bytes: u64,
    pub trash_total_bytes: u64,
    pub memory_used_percent: u8,
    pub hung_apps: Vec<FfiHungAppCandidate>,
    pub active_malware_alert_count: u32,
    pub now_epoch_secs: i64,
}

/// 跨 FFI 传输的单条持久化后台健康告警事件记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHealthAlertEvent {
    pub id: String,
    pub kind: FfiHealthAlertKind,
    pub severity: FfiHealthAlertSeverity,
    pub title: String,
    pub detail: String,
    pub subject_key: String,
    pub reclaimable_bytes: u64,
    pub action_label: String,
    pub target_section: String,
    pub created_at_epoch_secs: i64,
    pub acknowledged: bool,
}

/// 跨 FFI 传输的单轮健康告警评估结果记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHealthAlertEvaluationOutcome {
    pub triggered_alerts: Vec<FfiHealthAlertEvent>,
    pub suppressed_by_cooldown_count: u32,
    pub consecutive_memory_pressure_samples: u32,
}

/// 跨 FFI 传输的废纸篓 `.app` 应用关联残留清理提议记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTrashAppLeftoverOffer {
    pub id: String,
    pub app_name: String,
    pub bundle_id: Option<String>,
    pub trashed_app_path: String,
    pub leftover_paths: Vec<FfiAssociatedArtifact>,
    pub total_leftover_bytes: u64,
    pub detected_at_epoch_secs: i64,
    pub dismissed: bool,
}

/// 跨 FFI 传输的废纸篓 `.app` 监听器当前运行态记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTrashAppWatcherStatus {
    pub is_running: bool,
    pub backend_name: String,
    pub watched_trash_path: Option<String>,
    pub offers_detected_count: u64,
    pub active_offer_count: u32,
}

/// 跨 FFI 传输的严格只读定时计划任务类别枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiScheduledTaskKind {
    SmartCareSilentScan,
    MalwareRuleDbCheck,
}

/// 跨 FFI 传输的定时计划任务执行周期枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiScheduleFrequency {
    Off,
    Daily,
    Weekly,
    Monthly,
}

/// 跨 FFI 传输的只读定时计划任务规则记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiScheduledTaskRule {
    pub id: String,
    pub kind: FfiScheduledTaskKind,
    pub enabled: bool,
    pub frequency: FfiScheduleFrequency,
    pub preferred_hour: u8,
    pub read_only_enforced: bool,
    pub last_run_epoch_secs: Option<i64>,
    pub last_run_status: Option<String>,
    pub last_run_summary: Option<String>,
    pub next_run_epoch_secs: Option<i64>,
}

/// 跨 FFI 传输的单次只读定时计划任务执行结果记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiScheduledTaskRunResult {
    pub rule_id: String,
    pub kind: FfiScheduledTaskKind,
    pub started_at_epoch_secs: i64,
    pub finished_at_epoch_secs: i64,
    pub status: String,
    pub summary: String,
    pub findings_count: u32,
    pub reclaimable_bytes: u64,
    pub files_deleted_count: u32,
}
