//! 实现后台健康告警阈值评估、连续内存压力防抖动与按类别和主题键持久化的冷却防骚扰策略。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{
    BYTES_PER_DECIMAL_GB, DomainError, HealthAlertConfig, HealthAlertEvaluationInput,
    HealthAlertEvaluationOutcome, HealthAlertEvent, HealthAlertKind, HealthAlertSeverity,
};
use omm_storage::MAX_HEALTH_ALERTS;

use crate::OhMyMacEngine;

static HEALTH_ALERT_SEQ: AtomicU64 = AtomicU64::new(1); // 进程内健康告警事件编号单调递增计数器
const CRITICAL_DISK_FREE_PERCENT: u64 = 5; // 触发危急级别低磁盘告警的剩余百分比门槛
const CRITICAL_DISK_FREE_BYTES: u64 = 5_000_000_000; // 触发危急级别低磁盘告警的剩余容量门槛（5 GB）
const CRITICAL_MEMORY_USED_PERCENT: u8 = 92; // 触发危急级别持续内存压力告警的占用百分比门槛
const MAX_HUNG_APPS_PER_TICK: usize = 8; // 单轮健康告警评估最多处理的无响应应用数量上限

impl OhMyMacEngine {
    /// 读取持久化保存的后台健康告警配置。
    pub fn health_alert_config(&self) -> Result<HealthAlertConfig, DomainError> {
        self.persistent_store.load_health_alert_config()
    }

    /// 规整阈值上下界并持久化保存后台健康告警配置，同时立即确认已关闭通道对应的活跃告警。
    pub fn save_health_alert_config(
        &self,
        config: HealthAlertConfig,
    ) -> Result<HealthAlertConfig, DomainError> {
        let saved = self.persistent_store.save_health_alert_config(config)?;
        if !saved.enabled {
            self.set_consecutive_memory_samples(0);
        }
        self.acknowledge_alerts_for_disabled_channels(&saved)?;
        Ok(saved)
    }

    /// 按时间倒序查询持久化保存的后台健康告警事件列表。
    pub fn list_health_alerts(
        &self,
        limit: u32,
        active_only: bool,
    ) -> Result<Vec<HealthAlertEvent>, DomainError> {
        self.persistent_store.list_health_alerts(limit, active_only)
    }

    /// 将指定后台健康告警及其同类别同主题的重复活跃告警一并标记为已确认忽略。
    pub fn acknowledge_health_alert(&self, alert_id: &str) -> Result<bool, DomainError> {
        let target = self.persistent_store.get_health_alert_by_id(alert_id)?;
        let updated = self.persistent_store.acknowledge_health_alert(alert_id)?;
        if let Some(alert) = target {
            let _ = self
                .persistent_store
                .acknowledge_health_alerts_by_subject(alert.kind, &alert.subject_key)?;
        }
        Ok(updated)
    }

    /// 依据当前持久化告警阈值与冷却窗口评估单轮系统健康快照、自动消解已恢复告警并落盘去重后的新增告警。
    pub fn evaluate_health_alerts(
        &self,
        input: HealthAlertEvaluationInput,
    ) -> Result<HealthAlertEvaluationOutcome, DomainError> {
        let config = self.persistent_store.load_health_alert_config()?;
        if !config.enabled {
            self.set_consecutive_memory_samples(0);
            self.acknowledge_alerts_for_disabled_channels(&config)?;
            return Ok(HealthAlertEvaluationOutcome::default());
        }

        let has_system_metrics = input.startup_disk_total_bytes > 0;
        let has_memory_sample = has_system_metrics || input.memory_used_percent > 0;
        let consecutive_mem = if has_memory_sample {
            self.update_memory_pressure_counter(
                input.memory_used_percent,
                config.memory_pressure_percent_threshold,
            )
        } else {
            self.current_consecutive_memory_samples()
        };
        let candidates = build_candidate_alerts(&config, &input, consecutive_mem);
        self.reconcile_active_health_alerts(
            &config,
            &input,
            &candidates,
            has_system_metrics,
            has_memory_sample,
        )?;
        let cooldown_secs = config.cooldown_secs();

        let mut triggered_alerts = Vec::new();
        let mut suppressed_by_cooldown_count = 0u32;

        for candidate in candidates {
            if self.is_in_cooldown(
                candidate.kind,
                &candidate.subject_key,
                input.now_epoch_secs,
                cooldown_secs,
            )? {
                suppressed_by_cooldown_count = suppressed_by_cooldown_count.saturating_add(1);
                continue;
            }
            self.persistent_store.set_alert_cooldown(
                candidate.kind,
                &candidate.subject_key,
                input.now_epoch_secs,
            )?;
            let _ = self
                .persistent_store
                .acknowledge_health_alerts_by_subject(candidate.kind, &candidate.subject_key)?;
            let saved = self.persistent_store.upsert_health_alert(&candidate)?;
            triggered_alerts.push(saved);
        }

        Ok(HealthAlertEvaluationOutcome {
            triggered_alerts,
            suppressed_by_cooldown_count,
            consecutive_memory_pressure_samples: consecutive_mem,
        })
    }

    /// 自动确认当前配置下已被全局或分通道禁用的全部活跃后台健康告警（含废纸篓残留告警）。
    fn acknowledge_alerts_for_disabled_channels(
        &self,
        config: &HealthAlertConfig,
    ) -> Result<(), DomainError> {
        let active = self
            .persistent_store
            .list_health_alerts(MAX_HEALTH_ALERTS as u32, true)?;
        for alert in active {
            if !is_alert_channel_enabled(alert.kind, config) {
                let _ = self.persistent_store.acknowledge_health_alert(&alert.id)?;
            }
        }
        Ok(())
    }

    /// 批量确认指定类别的全部活跃后台健康告警。
    pub(crate) fn acknowledge_active_health_alerts_of_kind(&self, kind: HealthAlertKind) {
        let Ok(active) = self
            .persistent_store
            .list_health_alerts(MAX_HEALTH_ALERTS as u32, true)
        else {
            return;
        };
        for alert in active {
            if alert.kind == kind {
                let _ = self.persistent_store.acknowledge_health_alert(&alert.id);
            }
        }
    }

    /// 对账当前全部活跃健康告警：自动清除已恢复或已关闭通道的告警，合并重复主题并刷新最新指标文案。
    fn reconcile_active_health_alerts(
        &self,
        config: &HealthAlertConfig,
        input: &HealthAlertEvaluationInput,
        candidates: &[HealthAlertEvent],
        has_system_metrics: bool,
        has_memory_sample: bool,
    ) -> Result<(), DomainError> {
        let active = self
            .persistent_store
            .list_health_alerts(MAX_HEALTH_ALERTS as u32, true)?;
        if active.is_empty() {
            return Ok(());
        }
        let candidate_by_key: HashMap<(HealthAlertKind, String), &HealthAlertEvent> = candidates
            .iter()
            .map(|c| ((c.kind, c.subject_key.clone()), c))
            .collect();
        let mut seen_keys: HashSet<(HealthAlertKind, String)> = HashSet::new();

        for existing in active {
            let key = (existing.kind, existing.subject_key.clone());
            let still_active = is_existing_alert_still_active(
                &existing,
                config,
                input,
                &candidate_by_key,
                has_system_metrics,
                has_memory_sample,
            );
            if !still_active || !seen_keys.insert(key.clone()) {
                let _ = self
                    .persistent_store
                    .acknowledge_health_alert(&existing.id)?;
                continue;
            }
            if let Some(fresh) = candidate_by_key.get(&key) {
                self.refresh_active_alert_if_changed(&existing, fresh)?;
            }
        }
        Ok(())
    }

    /// 当持续活跃告警的严重度、详情文本或可回收字节发生变化时原地刷新其持久化展示内容。
    fn refresh_active_alert_if_changed(
        &self,
        existing: &HealthAlertEvent,
        fresh: &HealthAlertEvent,
    ) -> Result<(), DomainError> {
        if existing.detail == fresh.detail
            && existing.severity == fresh.severity
            && existing.reclaimable_bytes == fresh.reclaimable_bytes
        {
            return Ok(());
        }
        let mut updated = existing.clone();
        updated.severity = fresh.severity;
        updated.detail = fresh.detail.clone();
        updated.reclaimable_bytes = fresh.reclaimable_bytes;
        let _ = self.persistent_store.upsert_health_alert(&updated)?;
        Ok(())
    }

    /// 读取当前连续高内存压力采样计数而不重置其状态。
    fn current_consecutive_memory_samples(&self) -> u32 {
        *self
            .consecutive_memory_pressure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 内部更新连续高内存压力采样计数器并返回更新后的连续次数。
    fn update_memory_pressure_counter(&self, used_percent: u8, threshold: u8) -> u32 {
        let mut guard = self
            .consecutive_memory_pressure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if used_percent >= threshold {
            *guard = guard.saturating_add(1);
        } else {
            *guard = 0;
        }
        *guard
    }

    /// 将连续内存压力采样计数器重置为指定值。
    fn set_consecutive_memory_samples(&self, count: u32) {
        let mut guard = self
            .consecutive_memory_pressure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = count;
    }

    /// 判断指定告警类别与主题键在当前时间戳是否仍处于冷却抑制窗口内。
    fn is_in_cooldown(
        &self,
        kind: HealthAlertKind,
        subject_key: &str,
        now_epoch_secs: i64,
        cooldown_secs: i64,
    ) -> Result<bool, DomainError> {
        let Some(last_notified) = self
            .persistent_store
            .get_alert_cooldown(kind, subject_key)?
        else {
            return Ok(false);
        };
        if now_epoch_secs < last_notified {
            return Ok(false);
        }
        Ok(now_epoch_secs.saturating_sub(last_notified) < cooldown_secs)
    }
}

/// 判断指定健康告警类别在当前持久化配置下是否处于启用状态。
fn is_alert_channel_enabled(kind: HealthAlertKind, config: &HealthAlertConfig) -> bool {
    if !config.enabled {
        return false;
    }
    match kind {
        HealthAlertKind::LowDiskSpace
        | HealthAlertKind::TrashOverflow
        | HealthAlertKind::SustainedMemoryPressure => true,
        HealthAlertKind::HungApplication => config.hung_app_alerts_enabled,
        HealthAlertKind::RealtimeMalwareThreat => config.malware_alerts_enabled,
        HealthAlertKind::TrashAppLeftovers => config.trash_app_watcher_enabled,
    }
}

/// 判断既有活跃健康告警在本轮实时采样下是否仍处于未恢复状态。
fn is_existing_alert_still_active(
    existing: &HealthAlertEvent,
    config: &HealthAlertConfig,
    input: &HealthAlertEvaluationInput,
    candidate_by_key: &HashMap<(HealthAlertKind, String), &HealthAlertEvent>,
    has_system_metrics: bool,
    has_memory_sample: bool,
) -> bool {
    if !is_alert_channel_enabled(existing.kind, config) {
        return false;
    }
    let key = (existing.kind, existing.subject_key.clone());
    match existing.kind {
        HealthAlertKind::LowDiskSpace | HealthAlertKind::TrashOverflow => {
            !has_system_metrics || candidate_by_key.contains_key(&key)
        }
        HealthAlertKind::SustainedMemoryPressure => {
            !has_memory_sample
                || input.memory_used_percent >= config.memory_pressure_percent_threshold
        }
        HealthAlertKind::HungApplication | HealthAlertKind::RealtimeMalwareThreat => {
            candidate_by_key.contains_key(&key)
        }
        HealthAlertKind::TrashAppLeftovers => true,
    }
}

/// 逐项检查磁盘、废纸篓、持续内存压力、无响应应用与实时恶意软件告警条件并构造候选事件列表。
fn build_candidate_alerts(
    config: &HealthAlertConfig,
    input: &HealthAlertEvaluationInput,
    consecutive_mem: u32,
) -> Vec<HealthAlertEvent> {
    let mut alerts = Vec::new();
    if let Some(disk_alert) = evaluate_low_disk_alert(config, input) {
        alerts.push(disk_alert);
    }
    if let Some(trash_alert) = evaluate_trash_overflow_alert(config, input) {
        alerts.push(trash_alert);
    }
    if let Some(mem_alert) = evaluate_memory_pressure_alert(config, input, consecutive_mem) {
        alerts.push(mem_alert);
    }
    if config.hung_app_alerts_enabled {
        append_hung_app_alerts(input, &mut alerts);
    }
    if let Some(malware_alert) = evaluate_malware_alert(config, input) {
        alerts.push(malware_alert);
    }
    alerts
}

/// 评估启动盘剩余比例或剩余字节数是否触及低磁盘空间告警阈值。
fn evaluate_low_disk_alert(
    config: &HealthAlertConfig,
    input: &HealthAlertEvaluationInput,
) -> Option<HealthAlertEvent> {
    if input.startup_disk_total_bytes == 0 {
        return None;
    }
    let free_percent = ((u128::from(input.startup_disk_free_bytes) * 100)
        / u128::from(input.startup_disk_total_bytes))
    .min(100) as u64;
    let gb_threshold_bytes =
        u64::from(config.low_disk_free_gb_threshold).saturating_mul(BYTES_PER_DECIMAL_GB);
    let below_percent = free_percent <= u64::from(config.low_disk_free_percent_threshold);
    let below_gb = input.startup_disk_free_bytes <= gb_threshold_bytes;
    if !below_percent && !below_gb {
        return None;
    }
    let severity = if free_percent <= CRITICAL_DISK_FREE_PERCENT
        || input.startup_disk_free_bytes <= CRITICAL_DISK_FREE_BYTES
    {
        HealthAlertSeverity::Critical
    } else {
        HealthAlertSeverity::Warning
    };
    let free_gb = input.startup_disk_free_bytes as f64 / BYTES_PER_DECIMAL_GB as f64;
    Some(HealthAlertEvent {
        id: next_health_alert_id("disk", input.now_epoch_secs),
        kind: HealthAlertKind::LowDiskSpace,
        severity,
        title: "Low Startup Disk Space".to_string(),
        detail: format!("Only {free_gb:.1} GB ({free_percent}%) remaining on startup disk."),
        subject_key: "startup_disk".to_string(),
        reclaimable_bytes: 0,
        action_label: "Clean Space".to_string(),
        target_section: "deep_cleanup".to_string(),
        created_at_epoch_secs: input.now_epoch_secs,
        acknowledged: false,
    })
}

/// 评估废纸篓占用总字节数是否超过预设容量阈值。
fn evaluate_trash_overflow_alert(
    config: &HealthAlertConfig,
    input: &HealthAlertEvaluationInput,
) -> Option<HealthAlertEvent> {
    let threshold_bytes =
        u64::from(config.trash_overflow_gb_threshold).saturating_mul(BYTES_PER_DECIMAL_GB);
    if input.trash_total_bytes < threshold_bytes {
        return None;
    }
    let trash_gb = input.trash_total_bytes as f64 / BYTES_PER_DECIMAL_GB as f64;
    Some(HealthAlertEvent {
        id: next_health_alert_id("trash", input.now_epoch_secs),
        kind: HealthAlertKind::TrashOverflow,
        severity: HealthAlertSeverity::Warning,
        title: "Trash Exceeded Threshold".to_string(),
        detail: format!(
            "Trash holds {trash_gb:.1} GB (threshold {} GB).",
            config.trash_overflow_gb_threshold
        ),
        subject_key: "trash".to_string(),
        reclaimable_bytes: input.trash_total_bytes,
        action_label: "Empty Trash".to_string(),
        target_section: "deep_cleanup".to_string(),
        created_at_epoch_secs: input.now_epoch_secs,
        acknowledged: false,
    })
}

/// 仅在连续采样次数达到阈值时生成持续高内存压力告警事件。
fn evaluate_memory_pressure_alert(
    config: &HealthAlertConfig,
    input: &HealthAlertEvaluationInput,
    consecutive_mem: u32,
) -> Option<HealthAlertEvent> {
    if consecutive_mem < config.memory_pressure_sustained_samples {
        return None;
    }
    let severity = if input.memory_used_percent >= CRITICAL_MEMORY_USED_PERCENT {
        HealthAlertSeverity::Critical
    } else {
        HealthAlertSeverity::Warning
    };
    Some(HealthAlertEvent {
        id: next_health_alert_id("mem", input.now_epoch_secs),
        kind: HealthAlertKind::SustainedMemoryPressure,
        severity,
        title: "Sustained Memory Pressure".to_string(),
        detail: format!(
            "Memory usage stayed at {}% across {} consecutive samples.",
            input.memory_used_percent, consecutive_mem
        ),
        subject_key: "memory_pressure".to_string(),
        reclaimable_bytes: 0,
        action_label: "Free RAM".to_string(),
        target_section: "performance".to_string(),
        created_at_epoch_secs: input.now_epoch_secs,
        acknowledged: false,
    })
}

/// 为当前轮次检测到的无响应应用列表生成带独立冷却主题键的告警事件。
fn append_hung_app_alerts(input: &HealthAlertEvaluationInput, out: &mut Vec<HealthAlertEvent>) {
    for app in input.hung_apps.iter().take(MAX_HUNG_APPS_PER_TICK) {
        let name = app.name.trim();
        if app.pid == 0 || name.is_empty() {
            continue;
        }
        let subject_key = format!("hung:{}:{name}", app.pid);
        out.push(HealthAlertEvent {
            id: next_health_alert_id("hung", input.now_epoch_secs),
            kind: HealthAlertKind::HungApplication,
            severity: HealthAlertSeverity::Warning,
            title: format!("{name} Is Not Responding"),
            detail: format!("Process PID {} appears unresponsive.", app.pid),
            subject_key,
            reclaimable_bytes: 0,
            action_label: "Force Quit".to_string(),
            target_section: "performance".to_string(),
            created_at_epoch_secs: input.now_epoch_secs,
            acknowledged: false,
        });
    }
}

/// 当存在活跃未处置实时恶意软件威胁告警且恶意软件通道开启时生成守护告警事件。
fn evaluate_malware_alert(
    config: &HealthAlertConfig,
    input: &HealthAlertEvaluationInput,
) -> Option<HealthAlertEvent> {
    if !config.malware_alerts_enabled || input.active_malware_alert_count == 0 {
        return None;
    }
    Some(HealthAlertEvent {
        id: next_health_alert_id("malware", input.now_epoch_secs),
        kind: HealthAlertKind::RealtimeMalwareThreat,
        severity: HealthAlertSeverity::Critical,
        title: "Real-Time Malware Threat Detected".to_string(),
        detail: format!(
            "{} active malware alert(s) awaiting quarantine or review.",
            input.active_malware_alert_count
        ),
        subject_key: "realtime_malware".to_string(),
        reclaimable_bytes: 0,
        action_label: "Inspect Threats".to_string(),
        target_section: "protection".to_string(),
        created_at_epoch_secs: input.now_epoch_secs,
        acknowledged: false,
    })
}

/// 生成进程内单调递增的后台健康告警事件唯一编号。
pub(crate) fn next_health_alert_id(tag: &str, epoch_secs: i64) -> String {
    let seq = HEALTH_ALERT_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("halert:{tag}:{epoch_secs}:{seq}")
}
