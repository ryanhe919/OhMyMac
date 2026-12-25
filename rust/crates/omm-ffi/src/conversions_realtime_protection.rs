//! 提供领域实时恶意软件监控与增量扫描模型同 FFI 模型的双向无损转换实现。

use omm_domain::{
    IncrementalScanReport, IncrementalScanRequest, PeriodicScanFrequency, RealtimeAlertSource,
    RealtimeMalwareAlert, RealtimeProtectionConfig, RealtimeProtectionStatus,
};

use crate::models_realtime_protection::{
    FfiIncrementalScanReport, FfiIncrementalScanRequest, FfiPeriodicScanFrequency,
    FfiRealtimeAlertSource, FfiRealtimeMalwareAlert, FfiRealtimeProtectionConfig,
    FfiRealtimeProtectionStatus,
};

impl From<PeriodicScanFrequency> for FfiPeriodicScanFrequency {
    /// 将领域定期扫描频率转换为 FFI 枚举值。
    fn from(value: PeriodicScanFrequency) -> Self {
        match value {
            PeriodicScanFrequency::Off => Self::Off,
            PeriodicScanFrequency::Every6Hours => Self::Every6Hours,
            PeriodicScanFrequency::Daily => Self::Daily,
            PeriodicScanFrequency::Weekly => Self::Weekly,
        }
    }
}

impl From<FfiPeriodicScanFrequency> for PeriodicScanFrequency {
    /// 将 FFI 定期扫描频率枚举转换为领域枚举值。
    fn from(value: FfiPeriodicScanFrequency) -> Self {
        match value {
            FfiPeriodicScanFrequency::Off => Self::Off,
            FfiPeriodicScanFrequency::Every6Hours => Self::Every6Hours,
            FfiPeriodicScanFrequency::Daily => Self::Daily,
            FfiPeriodicScanFrequency::Weekly => Self::Weekly,
        }
    }
}

impl From<RealtimeAlertSource> for FfiRealtimeAlertSource {
    /// 将领域实时告警来源转换为 FFI 枚举值。
    fn from(value: RealtimeAlertSource) -> Self {
        match value {
            RealtimeAlertSource::FSEventsRealtime => Self::FSEventsRealtime,
            RealtimeAlertSource::PeriodicIncremental => Self::PeriodicIncremental,
        }
    }
}

impl From<RealtimeProtectionConfig> for FfiRealtimeProtectionConfig {
    /// 将领域实时防护配置转换为 FFI 传输记录。
    fn from(value: RealtimeProtectionConfig) -> Self {
        Self {
            enabled: value.enabled,
            periodic_frequency: value.periodic_frequency.into(),
            watch_paths: value.watch_paths,
            excluded_dir_names: value.excluded_dir_names,
            debounce_ms: value.debounce_ms,
            max_files_per_sec: value.max_files_per_sec,
            auto_notify: value.auto_notify,
        }
    }
}

impl From<FfiRealtimeProtectionConfig> for RealtimeProtectionConfig {
    /// 将 FFI 实时防护配置转换为领域配置结构。
    fn from(value: FfiRealtimeProtectionConfig) -> Self {
        Self {
            enabled: value.enabled,
            periodic_frequency: value.periodic_frequency.into(),
            watch_paths: value.watch_paths,
            excluded_dir_names: value.excluded_dir_names,
            debounce_ms: value.debounce_ms,
            max_files_per_sec: value.max_files_per_sec,
            auto_notify: value.auto_notify,
        }
    }
}

impl From<RealtimeMalwareAlert> for FfiRealtimeMalwareAlert {
    /// 将领域实时恶意威胁告警记录转换为 FFI 传输记录。
    fn from(value: RealtimeMalwareAlert) -> Self {
        Self {
            id: value.id,
            threat: value.threat.into(),
            source: value.source.into(),
            detected_at_epoch_secs: value.detected_at_epoch_secs,
            acknowledged: value.acknowledged,
            quarantined: value.quarantined,
        }
    }
}

impl From<RealtimeProtectionStatus> for FfiRealtimeProtectionStatus {
    /// 将领域实时防护状态快照转换为 FFI 传输记录。
    fn from(value: RealtimeProtectionStatus) -> Self {
        Self {
            is_running: value.is_running,
            backend_name: value.backend_name,
            watched_path_count: value.watched_path_count,
            events_received: value.events_received,
            events_debounced: value.events_debounced,
            events_excluded: value.events_excluded,
            events_rate_limited: value.events_rate_limited,
            files_scanned: value.files_scanned,
            threats_detected: value.threats_detected,
            active_alert_count: value.active_alert_count,
            last_event_epoch_secs: value.last_event_epoch_secs,
            last_incremental_scan_epoch_secs: value.last_incremental_scan_epoch_secs,
            last_incremental_skipped_unmodified: value.last_incremental_skipped_unmodified,
        }
    }
}

impl From<FfiIncrementalScanRequest> for IncrementalScanRequest {
    /// 将 FFI 增量扫描请求转换为领域增量扫描请求。
    fn from(value: FfiIncrementalScanRequest) -> Self {
        Self {
            custom_paths: value.custom_paths,
            include_default_targets: value.include_default_targets,
        }
    }
}

impl From<IncrementalScanReport> for FfiIncrementalScanReport {
    /// 将领域增量扫描报告转换为 FFI 传输记录。
    fn from(value: IncrementalScanReport) -> Self {
        Self {
            scan_report: value.scan_report.into(),
            skipped_unmodified_count: value.skipped_unmodified_count,
            cache_entries_count: value.cache_entries_count,
            reindexed_due_to_rule_update: value.reindexed_due_to_rule_update,
            new_alerts: value.new_alerts.into_iter().map(Into::into).collect(),
        }
    }
}
