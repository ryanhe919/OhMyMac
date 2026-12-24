//! 面向 Swift 宿主的系统性能维护任务、卷选项、执行请求、流式日志与结果报告 FFI 类型定义。

/// 跨 FFI 传输的八项系统维护任务枚举标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMaintenanceTaskId {
    FreeUpRam,
    FlushDnsCache,
    ReindexSpotlight,
    FreeUpPurgeableSpace,
    SpeedUpMail,
    VerifyStartupDisk,
    RepairHomePermissionsAndLaunchServices,
    PeriodicMaintenance,
}

/// 跨 FFI 传输的维护任务执行终态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMaintenanceTaskStatus {
    Succeeded,
    Partial,
    Failed,
    Blocked,
    Cancelled,
}

/// 跨 FFI 传输的维护任务风险与权限分级枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMaintenanceRiskLevel {
    Safe,
    RequiresAdmin,
    DestructiveReview,
}

/// 跨 FFI 传输的单项系统维护任务描述信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceTaskDescriptor {
    pub id: FfiMaintenanceTaskId,
    pub title: String,
    pub summary: String,
    pub risk: FfiMaintenanceRiskLevel,
    pub requires_admin: bool,
    pub supports_volume_selection: bool,
    pub recommended_selected: bool,
    pub privilege_note: Option<String>,
}

/// 跨 FFI 传输的可选 Spotlight 目标挂载卷描述信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceVolumeOption {
    pub path: String,
    pub name: String,
    pub indexing_status: String,
    pub is_startup_disk: bool,
}

/// 跨 FFI 传输的批量系统维护执行请求载荷。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceRunRequest {
    pub task_ids: Vec<FfiMaintenanceTaskId>,
    pub target_volume: Option<String>,
    pub operation_id: Option<String>,
}

/// 跨 FFI 传输的单项系统维护任务执行回执。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceTaskResult {
    pub task_id: FfiMaintenanceTaskId,
    pub status: FfiMaintenanceTaskStatus,
    pub summary: String,
    pub detail: String,
    pub before_metric: Option<String>,
    pub after_metric: Option<String>,
    pub reclaimed_bytes: u64,
    pub duration_ms: u64,
    pub requires_admin_elevation: bool,
    pub logs: Vec<String>,
}

/// 跨 FFI 传输的批量系统维护汇总报告。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceRunReport {
    pub results: Vec<FfiMaintenanceTaskResult>,
    pub succeeded_count: u32,
    pub failed_count: u32,
    pub blocked_count: u32,
    pub total_reclaimed_bytes: u64,
    pub duration_ms: u64,
    pub completed_at_epoch_secs: i64,
}

/// 跨 FFI 传输的单条系统维护流式日志事件。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceLogEvent {
    pub operation_id: String,
    pub task_id: FfiMaintenanceTaskId,
    pub stream: String,
    pub line: String,
    pub timestamp_epoch_secs: i64,
}

/// 跨 FFI 传输的系统性能维护工作区总览数据。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMaintenanceOverview {
    pub tasks: Vec<FfiMaintenanceTaskDescriptor>,
    pub volumes: Vec<FfiMaintenanceVolumeOption>,
    pub ram_total_bytes: u64,
    pub ram_available_bytes: u64,
    pub last_run_epoch_secs: Option<i64>,
    pub recommended_task_count: u32,
}

/// 供 Swift 宿主实现的系统维护流式日志监听回调接口。
#[uniffi::export(callback_interface)]
pub trait MaintenanceLogListener: Send + Sync {
    /// 接收单条系统维护实时流式日志事件。
    fn on_log(&self, event: FfiMaintenanceLogEvent);
}
