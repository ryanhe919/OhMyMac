//! 系统性能维护领域模型与 FFI 传输模型之间的双向与单向转换实现。

use omm_domain::{
    MaintenanceLogEvent, MaintenanceOverview, MaintenanceRiskLevel, MaintenanceRunReport,
    MaintenanceRunRequest, MaintenanceTaskDescriptor, MaintenanceTaskId, MaintenanceTaskResult,
    MaintenanceTaskStatus, MaintenanceVolumeOption,
};

use crate::models_maintenance::{
    FfiMaintenanceLogEvent, FfiMaintenanceOverview, FfiMaintenanceRiskLevel,
    FfiMaintenanceRunReport, FfiMaintenanceRunRequest, FfiMaintenanceTaskDescriptor,
    FfiMaintenanceTaskId, FfiMaintenanceTaskResult, FfiMaintenanceTaskStatus,
    FfiMaintenanceVolumeOption,
};

impl From<MaintenanceTaskId> for FfiMaintenanceTaskId {
    /// 将领域系统维护任务标识转换为 FFI 枚举。
    fn from(value: MaintenanceTaskId) -> Self {
        match value {
            MaintenanceTaskId::FreeUpRam => Self::FreeUpRam,
            MaintenanceTaskId::FlushDnsCache => Self::FlushDnsCache,
            MaintenanceTaskId::ReindexSpotlight => Self::ReindexSpotlight,
            MaintenanceTaskId::FreeUpPurgeableSpace => Self::FreeUpPurgeableSpace,
            MaintenanceTaskId::SpeedUpMail => Self::SpeedUpMail,
            MaintenanceTaskId::VerifyStartupDisk => Self::VerifyStartupDisk,
            MaintenanceTaskId::RepairHomePermissionsAndLaunchServices => {
                Self::RepairHomePermissionsAndLaunchServices
            }
            MaintenanceTaskId::PeriodicMaintenance => Self::PeriodicMaintenance,
        }
    }
}

impl From<FfiMaintenanceTaskId> for MaintenanceTaskId {
    /// 将 FFI 系统维护任务标识转换为领域枚举。
    fn from(value: FfiMaintenanceTaskId) -> Self {
        match value {
            FfiMaintenanceTaskId::FreeUpRam => Self::FreeUpRam,
            FfiMaintenanceTaskId::FlushDnsCache => Self::FlushDnsCache,
            FfiMaintenanceTaskId::ReindexSpotlight => Self::ReindexSpotlight,
            FfiMaintenanceTaskId::FreeUpPurgeableSpace => Self::FreeUpPurgeableSpace,
            FfiMaintenanceTaskId::SpeedUpMail => Self::SpeedUpMail,
            FfiMaintenanceTaskId::VerifyStartupDisk => Self::VerifyStartupDisk,
            FfiMaintenanceTaskId::RepairHomePermissionsAndLaunchServices => {
                Self::RepairHomePermissionsAndLaunchServices
            }
            FfiMaintenanceTaskId::PeriodicMaintenance => Self::PeriodicMaintenance,
        }
    }
}

impl From<MaintenanceTaskStatus> for FfiMaintenanceTaskStatus {
    /// 将领域维护任务状态转换为 FFI 枚举。
    fn from(value: MaintenanceTaskStatus) -> Self {
        match value {
            MaintenanceTaskStatus::Succeeded => Self::Succeeded,
            MaintenanceTaskStatus::Partial => Self::Partial,
            MaintenanceTaskStatus::Failed => Self::Failed,
            MaintenanceTaskStatus::Blocked => Self::Blocked,
            MaintenanceTaskStatus::Cancelled => Self::Cancelled,
        }
    }
}

impl From<MaintenanceRiskLevel> for FfiMaintenanceRiskLevel {
    /// 将领域维护任务风险分级转换为 FFI 枚举。
    fn from(value: MaintenanceRiskLevel) -> Self {
        match value {
            MaintenanceRiskLevel::Safe => Self::Safe,
            MaintenanceRiskLevel::RequiresAdmin => Self::RequiresAdmin,
            MaintenanceRiskLevel::DestructiveReview => Self::DestructiveReview,
        }
    }
}

impl From<MaintenanceTaskDescriptor> for FfiMaintenanceTaskDescriptor {
    /// 将领域维护任务描述记录转换为 FFI 记录。
    fn from(value: MaintenanceTaskDescriptor) -> Self {
        Self {
            id: value.id.into(),
            title: value.title,
            summary: value.summary,
            risk: value.risk.into(),
            requires_admin: value.requires_admin,
            supports_volume_selection: value.supports_volume_selection,
            recommended_selected: value.recommended_selected,
            privilege_note: value.privilege_note,
        }
    }
}

impl From<MaintenanceVolumeOption> for FfiMaintenanceVolumeOption {
    /// 将领域可选挂载卷信息转换为 FFI 记录。
    fn from(value: MaintenanceVolumeOption) -> Self {
        Self {
            path: value.path,
            name: value.name,
            indexing_status: value.indexing_status,
            is_startup_disk: value.is_startup_disk,
        }
    }
}

impl From<FfiMaintenanceRunRequest> for MaintenanceRunRequest {
    /// 将 FFI 批量维护执行请求转换为领域请求结构。
    fn from(value: FfiMaintenanceRunRequest) -> Self {
        Self {
            task_ids: value.task_ids.into_iter().map(Into::into).collect(),
            target_volume: value.target_volume,
            operation_id: value.operation_id,
        }
    }
}

impl From<MaintenanceTaskResult> for FfiMaintenanceTaskResult {
    /// 将领域单项维护任务回执转换为 FFI 记录。
    fn from(value: MaintenanceTaskResult) -> Self {
        Self {
            task_id: value.task_id.into(),
            status: value.status.into(),
            summary: value.summary,
            detail: value.detail,
            before_metric: value.before_metric,
            after_metric: value.after_metric,
            reclaimed_bytes: value.reclaimed_bytes,
            duration_ms: value.duration_ms,
            requires_admin_elevation: value.requires_admin_elevation,
            logs: value.logs,
        }
    }
}

impl From<MaintenanceRunReport> for FfiMaintenanceRunReport {
    /// 将领域批量维护报告转换为 FFI 报告记录。
    fn from(value: MaintenanceRunReport) -> Self {
        Self {
            results: value.results.into_iter().map(Into::into).collect(),
            succeeded_count: value.succeeded_count,
            failed_count: value.failed_count,
            blocked_count: value.blocked_count,
            total_reclaimed_bytes: value.total_reclaimed_bytes,
            duration_ms: value.duration_ms,
            completed_at_epoch_secs: value.completed_at_epoch_secs,
        }
    }
}

impl From<MaintenanceLogEvent> for FfiMaintenanceLogEvent {
    /// 将领域流式维护日志事件转换为 FFI 日志记录。
    fn from(value: MaintenanceLogEvent) -> Self {
        Self {
            operation_id: value.operation_id,
            task_id: value.task_id.into(),
            stream: value.stream,
            line: value.line,
            timestamp_epoch_secs: value.timestamp_epoch_secs,
        }
    }
}

impl From<MaintenanceOverview> for FfiMaintenanceOverview {
    /// 将领域系统维护总览转换为 FFI 总览记录。
    fn from(value: MaintenanceOverview) -> Self {
        Self {
            tasks: value.tasks.into_iter().map(Into::into).collect(),
            volumes: value.volumes.into_iter().map(Into::into).collect(),
            ram_total_bytes: value.ram_total_bytes,
            ram_available_bytes: value.ram_available_bytes,
            last_run_epoch_secs: value.last_run_epoch_secs,
            recommended_task_count: value.recommended_task_count,
        }
    }
}
