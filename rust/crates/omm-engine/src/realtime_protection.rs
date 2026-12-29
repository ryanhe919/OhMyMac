//! 编排实时恶意软件监控会话、持久化告警处置、后台增量扫描缓存更新与安全隔离联动。

use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{
    ActivityStatus, DomainError, HealthAlertKind, IncrementalScanReport, IncrementalScanRequest,
    MalwareScanReport, QuarantineEntry, RealtimeMalwareAlert, RealtimeProtectionConfig,
    RealtimeProtectionStatus,
};
use omm_protection::{
    IncrementalScanInput, RealtimeMonitorConfig, RealtimeMonitorHandle,
    resolve_existing_watch_roots, scan_malware_incremental,
};
use omm_storage::MAX_REALTIME_ALERTS;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::malware::{QuarantineFileRequest, flatten_malware_join};
use crate::reconcile::normalize_reconcile_path;
use crate::smart_care_prune::now_epoch_secs;

static REALTIME_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 增量扫描任务操作编号单调递增计数器
const SNAPSHOT_KEY_INCREMENTAL_LATEST: &str = "malware_incremental_latest"; // 最近一次后台增量扫描摘要持久化键名
const ALERT_LOOKUP_LIMIT: u32 = 500; // 按标识查找持久化实时告警时的查询上限

/// 持久化记录最近一次后台增量扫描的时间戳与未修改跳过计数。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedIncrementalSummary {
    scanned_at_epoch_secs: i64,
    skipped_unmodified_count: u64,
}

/// 持有引擎当前活跃的实时恶意软件监控句柄，在停止或引擎销毁时保证优雅退出。
pub(crate) struct RealtimeMonitorSession {
    handle: RealtimeMonitorHandle,
}

impl RealtimeMonitorSession {
    /// 优雅停止底层 FSEvents 流与后台去抖查杀线程。
    pub(crate) fn stop(&mut self) {
        self.handle.stop();
    }

    /// 清除指定路径与哈希对应的去重冷却记录，保证隔离或处置后重投威胁立即再次触发告警。
    pub(crate) fn clear_emitted_alert_for_target(&self, file_path: &str, sha256_hex: &str) {
        self.handle
            .clear_emitted_alert_for_target(file_path, sha256_hex);
    }
}

/// 在增量扫描退出或被提前丢弃时自动置位取消标志并清理登记表的 RAII 守卫。
struct IncrementalCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for IncrementalCancellationGuard<'_> {
    /// 通知阻塞增量扫描线程退出、中止取消桥接协程并注销操作编号。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

impl OhMyMacEngine {
    /// 读取持久化保存的实时恶意软件监控与后台定期增量查杀配置。
    pub fn realtime_protection_config(&self) -> Result<RealtimeProtectionConfig, DomainError> {
        self.persistent_store.load_realtime_protection_config()
    }

    /// 严格校验、钳位并持久化实时防护配置；仅在监听参数实际变更时重启监控，避免无关选项重置实时计数。
    pub fn save_realtime_protection_config(
        &self,
        config: RealtimeProtectionConfig,
    ) -> Result<RealtimeProtectionConfig, DomainError> {
        let _lifecycle = self.lock_realtime_lifecycle();
        let previous = self.persistent_store.load_realtime_protection_config()?;
        let saved = self
            .persistent_store
            .save_realtime_protection_config(config)?;
        if self.is_realtime_monitor_running() {
            if !saved.enabled {
                self.stop_realtime_protection_locked();
            } else if watcher_config_changed(&previous, &saved) {
                self.stop_realtime_protection_locked();
                self.start_realtime_protection_locked()?;
            }
        }
        Ok(saved)
    }

    /// 启动实时恶意软件监控会话（若已运行则幂等返回当前实时状态），沙盒引擎自动隔离宿主机主目录。
    pub fn start_realtime_protection(&self) -> Result<RealtimeProtectionStatus, DomainError> {
        {
            let _lifecycle = self.lock_realtime_lifecycle();
            self.start_realtime_protection_locked()?;
        }
        self.realtime_protection_status()
    }

    /// 优雅停止当前活跃的实时恶意软件监控会话并返回最新状态快照。
    pub fn stop_realtime_protection(&self) -> Result<RealtimeProtectionStatus, DomainError> {
        {
            let _lifecycle = self.lock_realtime_lifecycle();
            self.stop_realtime_protection_locked();
        }
        self.realtime_protection_status()
    }

    /// 在规则热更新或误报白名单变更后平滑重载正在运行的实时监控会话。
    pub(crate) fn reload_realtime_monitor_if_running(&self) {
        let _lifecycle = self.lock_realtime_lifecycle();
        if !self.is_realtime_monitor_running() {
            return;
        }
        self.stop_realtime_protection_locked();
        if let Err(err) = self.start_realtime_protection_locked() {
            tracing::warn!(error = %err, "failed to reload realtime malware monitor");
        }
    }

    /// 获取实时监控生命周期互斥锁并在中毒时安全恢复。
    fn lock_realtime_lifecycle(&self) -> std::sync::MutexGuard<'_, ()> {
        self.realtime_lifecycle_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 判断当前是否已有运行中的实时恶意软件监控会话。
    fn is_realtime_monitor_running(&self) -> bool {
        self.realtime_monitor
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    /// 清除当前活跃监控管线中指定目标的告警去重冷却状态，避免隔离后重投样本被静默抑制。
    pub(crate) fn clear_realtime_dedup_for_target(&self, file_path: &str, sha256_hex: &str) {
        if let Ok(guard) = self.realtime_monitor.lock()
            && let Some(ref session) = *guard
        {
            session.clear_emitted_alert_for_target(file_path, sha256_hex);
        }
    }

    /// 在持有生命周期互斥锁前提下执行实时监控会话启动逻辑。
    fn start_realtime_protection_locked(&self) -> Result<(), DomainError> {
        if self.is_realtime_monitor_running() {
            return Ok(());
        }

        let mut protection_config = self.persistent_store.load_realtime_protection_config()?;
        let mut scan_config = self.build_malware_scan_config()?;
        let mut enable_os_watcher = true;
        if let Some(ref sandbox) = self.malware_sandbox {
            scan_config.home_dir = sandbox.root_dir().to_path_buf();
            scan_config.include_host_system_targets = false;
            if protection_config.watch_paths.is_empty() {
                enable_os_watcher = false;
                let sandbox_watch = sandbox.root_dir().join("watch");
                let _ = std::fs::create_dir_all(&sandbox_watch);
                protection_config.watch_paths = vec![sandbox_watch.to_string_lossy().to_string()];
            }
        }

        let whitelist = self.persistent_store.list_malware_whitelist()?;
        let store_ref = Arc::clone(&self.persistent_store);
        let handle = RealtimeMonitorHandle::start(
            RealtimeMonitorConfig {
                protection_config,
                scan_config,
                whitelist,
                enable_os_watcher,
            },
            Arc::new(move |alert| {
                if let Err(err) = store_ref.upsert_realtime_alert(&alert) {
                    tracing::warn!(error = %err, "failed to persist realtime malware alert");
                }
            }),
        )?;

        let mut guard = self
            .realtime_monitor
            .lock()
            .map_err(|_| DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "realtime monitor mutex poisoned".to_string(),
            })?;
        *guard = Some(RealtimeMonitorSession { handle });
        Ok(())
    }

    /// 在持有生命周期互斥锁前提下取出活跃会话并在释放状态锁后优雅停止。
    fn stop_realtime_protection_locked(&self) {
        let taken = self
            .realtime_monitor
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(mut session) = taken {
            session.stop();
        }
    }

    /// 返回当前实时防护运行状态、监听目录数、事件统计、对账后的活跃告警数及最近增量扫描摘要。
    pub fn realtime_protection_status(&self) -> Result<RealtimeProtectionStatus, DomainError> {
        self.reconcile_active_realtime_alerts()?;
        let active_alert_count = self.persistent_store.count_active_realtime_alerts()?;
        let inc_summary: Option<PersistedIncrementalSummary> = self
            .persistent_store
            .load_snapshot_value(SNAPSHOT_KEY_INCREMENTAL_LATEST)
            .ok()
            .flatten();

        let mut status = if let Ok(guard) = self.realtime_monitor.lock()
            && let Some(ref session) = *guard
        {
            session.handle.status()
        } else {
            let watched_path_count = self.estimate_watched_path_count();
            RealtimeProtectionStatus {
                is_running: false,
                backend_name: default_platform_backend_name().to_string(),
                watched_path_count,
                ..Default::default()
            }
        };

        status.active_alert_count = active_alert_count;
        if let Some(summary) = inc_summary {
            status.last_incremental_scan_epoch_secs = Some(summary.scanned_at_epoch_secs);
            status.last_incremental_skipped_unmodified = summary.skipped_unmodified_count;
        }
        Ok(status)
    }

    /// 按检出时间倒序查询持久化的实时恶意软件威胁告警列表，活跃查询时自动消解已不存在的威胁文件告警。
    pub fn list_realtime_alerts(
        &self,
        limit: u32,
        active_only: bool,
    ) -> Result<Vec<RealtimeMalwareAlert>, DomainError> {
        if active_only {
            self.reconcile_active_realtime_alerts()?;
        }
        self.persistent_store
            .list_realtime_alerts(limit, active_only)
    }

    /// 对账当前活跃实时恶意威胁告警，自动确认已消失威胁、剪枝扫描缓存并联动更新保护卡片与健康告警。
    fn reconcile_active_realtime_alerts(&self) -> Result<(), DomainError> {
        let active = self
            .persistent_store
            .list_realtime_alerts(ALERT_LOOKUP_LIMIT, true)?;
        let mut resolved_any = false;
        for alert in active {
            if matches!(
                std::fs::symlink_metadata(&alert.threat.file_path),
                Err(err) if err.kind() == ErrorKind::NotFound
            ) {
                self.resolve_missing_realtime_alert(&alert)?;
                resolved_any = true;
            }
        }
        if resolved_any {
            self.acknowledge_realtime_health_alert_if_empty();
            self.sync_smart_care_protect_card_only();
        }
        Ok(())
    }

    /// 清除单个已从磁盘消失的实时威胁告警、剪枝扫描报告并移除活跃去重冷却状态。
    fn resolve_missing_realtime_alert(
        &self,
        alert: &RealtimeMalwareAlert,
    ) -> Result<(), DomainError> {
        let _ = self
            .persistent_store
            .acknowledge_realtime_alert(&alert.id)?;
        self.prune_cached_malware_threat(&alert.threat.file_path, &alert.threat.sha256_hex);
        self.clear_realtime_dedup_for_target(&alert.threat.file_path, &alert.threat.sha256_hex);
        Ok(())
    }

    /// 将指定实时威胁告警标记为已确认忽略，清理活跃去重冷却并同步保护卡片与健康告警状态。
    pub fn acknowledge_realtime_alert(&self, alert_id: &str) -> Result<bool, DomainError> {
        let target = self
            .persistent_store
            .list_realtime_alerts(ALERT_LOOKUP_LIMIT, false)?
            .into_iter()
            .find(|item| item.id == alert_id.trim());
        let updated = self.persistent_store.acknowledge_realtime_alert(alert_id)?;
        if updated {
            if let Some(alert) = target {
                self.clear_realtime_dedup_for_target(
                    &alert.threat.file_path,
                    &alert.threat.sha256_hex,
                );
            }
            self.acknowledge_realtime_health_alert_if_empty();
            self.sync_smart_care_protect_card_only();
        }
        Ok(updated)
    }

    /// 对指定实时告警指向的威胁文件执行安全守卫与 SHA-256 TOCTOU 复验后一键 0700 隔离。
    pub fn quarantine_realtime_alert(
        &self,
        alert_id: &str,
    ) -> Result<QuarantineEntry, DomainError> {
        let trimmed = alert_id.trim();
        if trimmed.is_empty() {
            return Err(DomainError::InvalidArgument(
                "realtime alert id cannot be empty".to_string(),
            ));
        }
        let alerts = self
            .persistent_store
            .list_realtime_alerts(ALERT_LOOKUP_LIMIT, false)?;
        let alert = alerts
            .into_iter()
            .find(|item| item.id == trimmed)
            .ok_or_else(|| {
                DomainError::InvalidArgument(format!("unknown realtime alert id: {trimmed}"))
            })?;
        if matches!(
            std::fs::symlink_metadata(&alert.threat.file_path),
            Err(err) if err.kind() == ErrorKind::NotFound
        ) {
            self.resolve_missing_realtime_alert(&alert)?;
            self.acknowledge_realtime_health_alert_if_empty();
            self.sync_smart_care_protect_card_only();
            return Err(DomainError::InvalidArgument(format!(
                "威胁文件已不存在或已被移除，已自动清除告警：{}",
                alert.threat.file_path
            )));
        }

        let entry = self.quarantine_malware_file(QuarantineFileRequest {
            file_path: alert.threat.file_path,
            rule_id: alert.threat.rule_id,
            rule_name: alert.threat.rule_name,
            family: alert.threat.family,
            severity: alert.threat.severity,
            reason: format!("实时防护一键隔离：{}", alert.threat.description),
            expected_sha256_hex: Some(alert.threat.sha256_hex),
        })?;
        let _ = self
            .persistent_store
            .mark_realtime_alert_quarantined(trimmed)?;
        self.acknowledge_realtime_health_alert_if_empty();
        self.sync_smart_care_protect_card_only();
        Ok(entry)
    }

    /// 向当前活跃的实时监控会话注入确定性合成路径事件（用于集成测试与压力验证）。
    pub fn submit_synthetic_realtime_events(&self, paths: &[PathBuf]) -> Result<bool, DomainError> {
        let guard = self
            .realtime_monitor
            .lock()
            .map_err(|_| DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "realtime monitor mutex poisoned".to_string(),
            })?;
        let Some(ref session) = *guard else {
            return Ok(false);
        };
        session.handle.submit_synthetic_events(paths);
        Ok(true)
    }

    /// 阻塞等待当前活跃实时监控管线处理完所有排队与在途事件。
    pub fn wait_realtime_idle(&self, timeout: std::time::Duration) -> bool {
        let Ok(guard) = self.realtime_monitor.lock() else {
            return false;
        };
        match *guard {
            Some(ref session) => session.handle.wait_until_idle(timeout),
            None => true,
        }
    }

    /// 异步执行后台静默增量恶意软件扫描，跳过未修改洁净文件并持久化增量缓存与新增告警。
    pub async fn scan_malware_incremental(
        &self,
        request: IncrementalScanRequest,
        operation_id: Option<String>,
    ) -> Result<IncrementalScanReport, DomainError> {
        let op_id = operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| next_realtime_op_id("incremental"));
        let config = self.build_malware_scan_config()?;
        let rt_cfg = self.persistent_store.load_realtime_protection_config()?;
        let whitelist = self.persistent_store.list_malware_whitelist()?;
        let existing_cache = self.persistent_store.load_incremental_cache()?;

        let cancel_signal = self.register_cancellation(&op_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let _guard = IncrementalCancellationGuard {
            engine: self,
            operation_id: op_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };

        let flag = Arc::clone(&cancel_flag);
        let input = IncrementalScanInput {
            config,
            request,
            excluded_dir_names: rt_cfg.excluded_dir_names,
            whitelist,
            existing_cache,
        };
        let mut handle =
            tokio::task::spawn_blocking(move || scan_malware_incremental(input, &flag));

        let mut output = tokio::select! {
            res = &mut handle => flatten_malware_join(res)?,
            _ = cancel_signal.cancelled() => {
                cancel_flag.store(true, Ordering::SeqCst);
                let _ = handle.await;
                return Err(DomainError::ProviderFailure {
                    provider: "protection".to_string(),
                    message: "Incremental malware scan cancelled".to_string(),
                });
            }
        };

        if !output.evicted_cache_paths.is_empty() {
            let _ = self
                .persistent_store
                .remove_incremental_cache_paths(&output.evicted_cache_paths)?;
        }
        let total_cache_entries = self
            .persistent_store
            .upsert_incremental_cache_batch(&output.updated_cache_entries)?;
        output.report.cache_entries_count = total_cache_entries;

        let mut persisted_alerts = Vec::with_capacity(output.report.new_alerts.len());
        for alert in &output.report.new_alerts {
            if let Ok(saved) = self.persistent_store.upsert_realtime_alert(alert)
                && !saved.acknowledged
            {
                persisted_alerts.push(saved);
            }
        }
        output.report.new_alerts = persisted_alerts;

        let _ = self.persistent_store.save_snapshot_value(
            SNAPSHOT_KEY_INCREMENTAL_LATEST,
            &PersistedIncrementalSummary {
                scanned_at_epoch_secs: output.report.scan_report.scanned_at_epoch_secs,
                skipped_unmodified_count: output.report.skipped_unmodified_count,
            },
        );
        if !output.report.new_alerts.is_empty() {
            self.record_malware_activity(
                "incremental_scan_threats",
                format!("后台增量查杀发现 {} 项威胁", output.report.new_alerts.len()),
                format!(
                    "扫描 {} 个新增/变更文件，跳过 {} 个未改文件",
                    output.report.scan_report.scanned_file_count,
                    output.report.skipped_unmodified_count
                ),
                output.report.new_alerts.len() as u32,
                ActivityStatus::Succeeded,
            );
            self.sync_smart_care_protect_card_only();
        }

        Ok(output.report)
    }

    /// 汇总最近一次恶意软件扫描结果与活跃实时威胁告警并按规范路径与摘要去重计数。
    pub(crate) fn count_combined_active_malware_threats(
        &self,
        last_scan: Option<&MalwareScanReport>,
    ) -> u32 {
        let mut seen_paths = HashSet::new();
        let mut seen_hashes = HashSet::new();
        let mut total = last_scan.map_or(0, |r| r.threats.len() as u32);
        for threat in last_scan.into_iter().flat_map(|r| r.threats.iter()) {
            let norm_path = normalize_threat_identity_path(&threat.file_path);
            if !norm_path.is_empty() {
                seen_paths.insert(norm_path);
            }
            let norm_sha = threat.sha256_hex.trim().to_ascii_lowercase();
            if !norm_sha.is_empty() {
                seen_hashes.insert(norm_sha);
            }
        }
        let active_alerts = self
            .persistent_store
            .list_realtime_alerts(MAX_REALTIME_ALERTS as u32, true)
            .unwrap_or_default();
        for alert in active_alerts {
            let norm_path = normalize_threat_identity_path(&alert.threat.file_path);
            let norm_sha = alert.threat.sha256_hex.trim().to_ascii_lowercase();
            let duplicated = if !norm_path.is_empty() {
                !seen_paths.insert(norm_path)
            } else {
                !norm_sha.is_empty() && !seen_hashes.insert(norm_sha)
            };
            if !duplicated {
                total = total.saturating_add(1);
            }
        }
        total
    }

    /// 当全部活跃实时恶意软件告警归零时自动确认后台健康告警表中的实时威胁事件。
    pub(crate) fn acknowledge_realtime_health_alert_if_empty(&self) {
        if self
            .persistent_store
            .count_active_realtime_alerts()
            .is_ok_and(|count| count == 0)
        {
            self.acknowledge_active_health_alerts_of_kind(HealthAlertKind::RealtimeMalwareThreat);
        }
    }

    /// 清空持久化增量扫描洁净文件缓存并返回移除条目总数。
    pub fn clear_incremental_scan_cache(&self) -> Result<u64, DomainError> {
        self.persistent_store.clear_incremental_cache()
    }

    /// 在监控未启动状态下无副作用估算当前配置对应的有效监听目录数。
    fn estimate_watched_path_count(&self) -> u32 {
        let Ok(cfg) = self.persistent_store.load_realtime_protection_config() else {
            return 0;
        };
        if self.malware_sandbox.is_some() && cfg.watch_paths.is_empty() {
            return 0;
        }
        let Ok(scan_cfg) = self.build_malware_scan_config() else {
            return 0;
        };
        resolve_existing_watch_roots(
            &cfg.watch_paths,
            &scan_cfg.home_dir,
            scan_cfg.include_host_system_targets,
        )
        .len() as u32
    }
}

/// 判断实时防护配置变更是否影响底层监听流或限流过滤参数，用于避免无关设置重置运行统计。
fn watcher_config_changed(
    previous: &RealtimeProtectionConfig,
    next: &RealtimeProtectionConfig,
) -> bool {
    previous.watch_paths != next.watch_paths
        || previous.excluded_dir_names != next.excluded_dir_names
        || previous.debounce_ms != next.debounce_ms
        || previous.max_files_per_sec != next.max_files_per_sec
}

/// 返回当前目标平台对应的实时监控后端默认名称。
fn default_platform_backend_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macOS FSEvents"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "Sandbox Feeder"
    }
}

/// 标准化威胁文件路径用于跨扫描报告与实时告警去重比对。
fn normalize_threat_identity_path(raw: &str) -> String {
    let normalized = normalize_reconcile_path(raw);
    if !normalized.is_empty() {
        return normalized;
    }
    raw.trim().trim_end_matches('/').to_string()
}

/// 生成进程内单调递增的实时与增量查杀操作唯一编号。
fn next_realtime_op_id(kind: &str) -> String {
    let seq = REALTIME_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("realtime:{kind}:{}:{seq}", now_epoch_secs())
}
