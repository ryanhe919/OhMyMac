//! 实现后台健康告警、废纸篓卸载残留提议与只读定时计划任务在领域层与 FFI 层之间的双向转换。

use omm_domain::{
    HealthAlertConfig, HealthAlertEvaluationInput, HealthAlertEvaluationOutcome, HealthAlertEvent,
    HealthAlertKind, HealthAlertSeverity, HungAppCandidate, ScheduleFrequency, ScheduledTaskKind,
    ScheduledTaskRule, ScheduledTaskRunResult, TrashAppLeftoverOffer, TrashAppWatcherStatus,
};

use crate::models_daemon::{
    FfiHealthAlertConfig, FfiHealthAlertEvaluationInput, FfiHealthAlertEvaluationOutcome,
    FfiHealthAlertEvent, FfiHealthAlertKind, FfiHealthAlertSeverity, FfiHungAppCandidate,
    FfiScheduleFrequency, FfiScheduledTaskKind, FfiScheduledTaskRule, FfiScheduledTaskRunResult,
    FfiTrashAppLeftoverOffer, FfiTrashAppWatcherStatus,
};

impl From<HealthAlertKind> for FfiHealthAlertKind {
    /// 将领域健康告警类别转换为 FFI 枚举值。
    fn from(value: HealthAlertKind) -> Self {
        match value {
            HealthAlertKind::LowDiskSpace => Self::LowDiskSpace,
            HealthAlertKind::TrashOverflow => Self::TrashOverflow,
            HealthAlertKind::SustainedMemoryPressure => Self::SustainedMemoryPressure,
            HealthAlertKind::HungApplication => Self::HungApplication,
            HealthAlertKind::RealtimeMalwareThreat => Self::RealtimeMalwareThreat,
            HealthAlertKind::TrashAppLeftovers => Self::TrashAppLeftovers,
        }
    }
}

impl From<HealthAlertSeverity> for FfiHealthAlertSeverity {
    /// 将领域健康告警严重度转换为 FFI 枚举值。
    fn from(value: HealthAlertSeverity) -> Self {
        match value {
            HealthAlertSeverity::Info => Self::Info,
            HealthAlertSeverity::Warning => Self::Warning,
            HealthAlertSeverity::Critical => Self::Critical,
        }
    }
}

impl From<HealthAlertConfig> for FfiHealthAlertConfig {
    /// 将领域健康告警配置转换为 FFI 记录结构。
    fn from(value: HealthAlertConfig) -> Self {
        Self {
            enabled: value.enabled,
            low_disk_free_percent_threshold: value.low_disk_free_percent_threshold,
            low_disk_free_gb_threshold: value.low_disk_free_gb_threshold,
            trash_overflow_gb_threshold: value.trash_overflow_gb_threshold,
            memory_pressure_percent_threshold: value.memory_pressure_percent_threshold,
            memory_pressure_sustained_samples: value.memory_pressure_sustained_samples,
            hung_app_alerts_enabled: value.hung_app_alerts_enabled,
            malware_alerts_enabled: value.malware_alerts_enabled,
            trash_app_watcher_enabled: value.trash_app_watcher_enabled,
            cooldown_minutes: value.cooldown_minutes,
        }
    }
}

impl From<FfiHealthAlertConfig> for HealthAlertConfig {
    /// 将 FFI 健康告警配置转换为领域模型。
    fn from(value: FfiHealthAlertConfig) -> Self {
        Self {
            enabled: value.enabled,
            low_disk_free_percent_threshold: value.low_disk_free_percent_threshold,
            low_disk_free_gb_threshold: value.low_disk_free_gb_threshold,
            trash_overflow_gb_threshold: value.trash_overflow_gb_threshold,
            memory_pressure_percent_threshold: value.memory_pressure_percent_threshold,
            memory_pressure_sustained_samples: value.memory_pressure_sustained_samples,
            hung_app_alerts_enabled: value.hung_app_alerts_enabled,
            malware_alerts_enabled: value.malware_alerts_enabled,
            trash_app_watcher_enabled: value.trash_app_watcher_enabled,
            cooldown_minutes: value.cooldown_minutes,
        }
    }
}

impl From<FfiHungAppCandidate> for HungAppCandidate {
    /// 将 FFI 无响应应用候选项转换为领域模型。
    fn from(value: FfiHungAppCandidate) -> Self {
        Self {
            pid: value.pid,
            name: value.name,
            bundle_id: value.bundle_id,
        }
    }
}

impl From<FfiHealthAlertEvaluationInput> for HealthAlertEvaluationInput {
    /// 将 FFI 健康告警评估输入转换为领域模型。
    fn from(value: FfiHealthAlertEvaluationInput) -> Self {
        Self {
            startup_disk_total_bytes: value.startup_disk_total_bytes,
            startup_disk_free_bytes: value.startup_disk_free_bytes,
            trash_total_bytes: value.trash_total_bytes,
            memory_used_percent: value.memory_used_percent,
            hung_apps: value.hung_apps.into_iter().map(Into::into).collect(),
            active_malware_alert_count: value.active_malware_alert_count,
            now_epoch_secs: value.now_epoch_secs,
        }
    }
}

impl From<HealthAlertEvent> for FfiHealthAlertEvent {
    /// 将领域健康告警事件转换为 FFI 记录结构。
    fn from(value: HealthAlertEvent) -> Self {
        Self {
            id: value.id,
            kind: value.kind.into(),
            severity: value.severity.into(),
            title: value.title,
            detail: value.detail,
            subject_key: value.subject_key,
            reclaimable_bytes: value.reclaimable_bytes,
            action_label: value.action_label,
            target_section: value.target_section,
            created_at_epoch_secs: value.created_at_epoch_secs,
            acknowledged: value.acknowledged,
        }
    }
}

impl From<HealthAlertEvaluationOutcome> for FfiHealthAlertEvaluationOutcome {
    /// 将领域健康告警评估结果转换为 FFI 记录结构。
    fn from(value: HealthAlertEvaluationOutcome) -> Self {
        Self {
            triggered_alerts: value.triggered_alerts.into_iter().map(Into::into).collect(),
            suppressed_by_cooldown_count: value.suppressed_by_cooldown_count,
            consecutive_memory_pressure_samples: value.consecutive_memory_pressure_samples,
        }
    }
}

impl From<TrashAppLeftoverOffer> for FfiTrashAppLeftoverOffer {
    /// 将领域废纸篓应用卸载残留提议转换为 FFI 记录结构。
    fn from(value: TrashAppLeftoverOffer) -> Self {
        Self {
            id: value.id,
            app_name: value.app_name,
            bundle_id: value.bundle_id,
            trashed_app_path: value.trashed_app_path,
            leftover_paths: value.leftover_paths.into_iter().map(Into::into).collect(),
            total_leftover_bytes: value.total_leftover_bytes,
            detected_at_epoch_secs: value.detected_at_epoch_secs,
            dismissed: value.dismissed,
        }
    }
}

impl From<TrashAppWatcherStatus> for FfiTrashAppWatcherStatus {
    /// 将领域废纸篓监听器状态转换为 FFI 记录结构。
    fn from(value: TrashAppWatcherStatus) -> Self {
        Self {
            is_running: value.is_running,
            backend_name: value.backend_name,
            watched_trash_path: value.watched_trash_path,
            offers_detected_count: value.offers_detected_count,
            active_offer_count: value.active_offer_count,
        }
    }
}

impl From<ScheduledTaskKind> for FfiScheduledTaskKind {
    /// 将领域定时任务类型转换为 FFI 枚举值。
    fn from(value: ScheduledTaskKind) -> Self {
        match value {
            ScheduledTaskKind::SmartCareSilentScan => Self::SmartCareSilentScan,
            ScheduledTaskKind::MalwareRuleDbCheck => Self::MalwareRuleDbCheck,
        }
    }
}

impl From<FfiScheduledTaskKind> for ScheduledTaskKind {
    /// 将 FFI 定时任务类型转换为领域枚举值。
    fn from(value: FfiScheduledTaskKind) -> Self {
        match value {
            FfiScheduledTaskKind::SmartCareSilentScan => Self::SmartCareSilentScan,
            FfiScheduledTaskKind::MalwareRuleDbCheck => Self::MalwareRuleDbCheck,
        }
    }
}

impl From<ScheduleFrequency> for FfiScheduleFrequency {
    /// 将领域定时计划频率转换为 FFI 枚举值。
    fn from(value: ScheduleFrequency) -> Self {
        match value {
            ScheduleFrequency::Off => Self::Off,
            ScheduleFrequency::Daily => Self::Daily,
            ScheduleFrequency::Weekly => Self::Weekly,
            ScheduleFrequency::Monthly => Self::Monthly,
        }
    }
}

impl From<FfiScheduleFrequency> for ScheduleFrequency {
    /// 将 FFI 定时计划频率转换为领域枚举值。
    fn from(value: FfiScheduleFrequency) -> Self {
        match value {
            FfiScheduleFrequency::Off => Self::Off,
            FfiScheduleFrequency::Daily => Self::Daily,
            FfiScheduleFrequency::Weekly => Self::Weekly,
            FfiScheduleFrequency::Monthly => Self::Monthly,
        }
    }
}

impl From<ScheduledTaskRule> for FfiScheduledTaskRule {
    /// 将领域定时计划规则转换为 FFI 记录结构。
    fn from(value: ScheduledTaskRule) -> Self {
        Self {
            id: value.id,
            kind: value.kind.into(),
            enabled: value.enabled,
            frequency: value.frequency.into(),
            preferred_hour: value.preferred_hour,
            read_only_enforced: value.read_only_enforced,
            last_run_epoch_secs: value.last_run_epoch_secs,
            last_run_status: value.last_run_status,
            last_run_summary: value.last_run_summary,
            next_run_epoch_secs: value.next_run_epoch_secs,
        }
    }
}

impl From<FfiScheduledTaskRule> for ScheduledTaskRule {
    /// 将 FFI 定时计划规则转换为领域模型并强制固化只读标志。
    fn from(value: FfiScheduledTaskRule) -> Self {
        Self {
            id: value.id,
            kind: value.kind.into(),
            enabled: value.enabled,
            frequency: value.frequency.into(),
            preferred_hour: value.preferred_hour,
            read_only_enforced: true,
            last_run_epoch_secs: value.last_run_epoch_secs,
            last_run_status: value.last_run_status,
            last_run_summary: value.last_run_summary,
            next_run_epoch_secs: value.next_run_epoch_secs,
        }
    }
}

impl From<ScheduledTaskRunResult> for FfiScheduledTaskRunResult {
    /// 将领域定时计划执行结果转换为 FFI 记录结构。
    fn from(value: ScheduledTaskRunResult) -> Self {
        Self {
            rule_id: value.rule_id,
            kind: value.kind.into(),
            started_at_epoch_secs: value.started_at_epoch_secs,
            finished_at_epoch_secs: value.finished_at_epoch_secs,
            status: value.status,
            summary: value.summary,
            findings_count: value.findings_count,
            reclaimable_bytes: value.reclaimable_bytes,
            files_deleted_count: value.files_deleted_count,
        }
    }
}
