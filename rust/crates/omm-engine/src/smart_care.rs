//! 实现智能养护五合一编排引擎，统一调度清理、更新、整理与未来扩展槽位并落盘快照。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityModule, CleanupConfig, CleanupScanReport, DomainError, IgnoreScope, MacHealthScore,
    ScanProgressEvent, SmartCarePreferences, SmartCareReport, SoftwareItem,
};
use serde_json::Value;

use crate::OhMyMacEngine;
use crate::cancellation::CancellationSignal;
use crate::smart_care_cards::{
    UpdateCheckOutcome, build_all_dimension_cards, build_smart_care_cleanup_config,
    collect_brew_outdated_result, extract_score_inputs, partition_cleanup_report,
    report_has_permission_warnings,
};
use crate::smart_care_score::{
    HealthScoreSignals, build_recommendations, compute_health_score_from_signals,
    read_root_volume_space,
};

const SNAPSHOT_KEY_SMART_CARE: &str = "smart_care_latest"; // 最新智能养护报告持久化快照键名
const SNAPSHOT_KEY_OUTDATED_CACHE: &str = "smart_care_outdated_cache"; // 轻量更新检查结果缓存键名
const OUTDATED_CACHE_TTL_SECS: i64 = 600; // 轻量更新检查缓存有效秒数（10 分钟）
const SMART_CARE_BREW_TIMEOUT_SECS: u64 = 8; // 智能养护阶段检查 Homebrew 更新的超时秒数
const SMART_CARE_MAS_TIMEOUT_SECS: u64 = 5; // 智能养护阶段检查 App Store 更新的超时秒数
const SMART_CARE_TOTAL_STEPS: u32 = 5; // 智能养护五维编排统一进度总步数
const SECS_PER_DAY: i64 = 86_400; // 每日秒数换算基准值

/// 协调智能养护五维分段扫描、健康评分与报告落盘的核心编排器。
pub struct SmartCareOrchestrator<'a> {
    engine: &'a OhMyMacEngine,
}

impl<'a> SmartCareOrchestrator<'a> {
    /// 基于指定核心引擎实例构造智能养护编排器。
    pub fn new(engine: &'a OhMyMacEngine) -> Self {
        Self { engine }
    }

    /// 执行智能养护五维编排扫描，支持偏好覆盖、清理配置覆盖、取消令牌与统一进度流。
    pub async fn run_scan<F>(
        &self,
        operation_id: Option<String>,
        preferences_override: Option<SmartCarePreferences>,
        cleanup_config_override: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<SmartCareReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let started = Instant::now();
        let prefs = match preferences_override {
            Some(custom) => custom,
            None => self.engine.smart_care_preferences().unwrap_or_default(),
        };
        let op_id = operation_id.unwrap_or_else(|| format!("smart_care:{}", now_epoch_secs()));
        let cancel_signal = self.engine.register_cancellation(&op_id);

        let result = self
            .execute_staged_scan(
                &prefs,
                cleanup_config_override,
                &cancel_signal,
                &on_progress,
            )
            .await;

        self.engine.cleanup_cancellation(&op_id);

        let mut report = result?;
        report.duration_ms = started.elapsed().as_millis() as u64;
        self.engine.store_smart_care_report(&report);

        on_progress(ScanProgressEvent {
            stage: "completed".to_string(),
            message: format!(
                "智能养护体检完成，健康评分 {} 分",
                report.health_score.score
            ),
            completed_steps: SMART_CARE_TOTAL_STEPS,
            total_steps: SMART_CARE_TOTAL_STEPS,
            discovered_count: report.total_issue_count,
        });

        Ok(report)
    }

    /// 按固定五阶段依次编排清理与整理、更新、安全与性能槽位及综合评分计算。
    async fn execute_staged_scan<F>(
        &self,
        prefs: &SmartCarePreferences,
        cleanup_config_override: Option<CleanupConfig>,
        cancel_signal: &CancellationSignal,
        on_progress: &F,
    ) -> Result<SmartCareReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        emit_stage(on_progress, "starting", "正在初始化智能养护五维扫描…", 0, 0);
        ensure_not_cancelled(cancel_signal)?;

        let cleanup_report = self
            .run_combined_cleanup_and_declutter(
                prefs,
                cleanup_config_override,
                cancel_signal,
                on_progress,
            )
            .await?;
        ensure_not_cancelled(cancel_signal)?;

        let (clean_metrics, declutter_metrics) = partition_cleanup_report(cleanup_report.as_ref());
        let found_after_cleanup = clean_metrics.issue_count + declutter_metrics.issue_count;

        emit_stage(
            on_progress,
            "update",
            "正在检查应用资产与软件更新状态…",
            2,
            found_after_cleanup,
        );
        let update_outcome = self
            .run_update_dimension(prefs.include_updates, cancel_signal)
            .await?;
        ensure_not_cancelled(cancel_signal)?;

        let found_after_update = found_after_cleanup + update_outcome.outdated_count;
        emit_stage(
            on_progress,
            "protect",
            "正在核对安全保护与性能优化扩展槽位…",
            3,
            found_after_update,
        );
        let cards =
            build_all_dimension_cards(prefs, &clean_metrics, &declutter_metrics, &update_outcome);
        ensure_not_cancelled(cancel_signal)?;

        emit_stage(
            on_progress,
            "scoring",
            "正在综合计算 Mac 健康评分与智能建议…",
            4,
            found_after_update,
        );

        let total_reclaimable_bytes = cards[0]
            .reclaimable_bytes
            .saturating_add(cards[4].reclaimable_bytes);
        let safe_reclaimable_bytes = cards[0]
            .safe_reclaimable_bytes
            .saturating_add(cards[4].safe_reclaimable_bytes);
        let total_issue_count = cards[0]
            .issue_count
            .saturating_add(cards[4].issue_count)
            .saturating_add(cards[3].issue_count);
        let mut safe_actionable_item_ids = clean_metrics.safe_item_ids;
        safe_actionable_item_ids.extend(declutter_metrics.safe_item_ids);

        let has_perm_warnings = cleanup_report
            .as_ref()
            .is_some_and(report_has_permission_warnings);
        let signals = self.collect_health_signals(
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            cards[3].issue_count,
            cards[4].issue_count,
            has_perm_warnings,
        );

        Ok(SmartCareReport {
            cards,
            health_score: compute_health_score_from_signals(&signals),
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            total_issue_count,
            safe_actionable_item_ids,
            cleanup_report,
            recommendations: build_recommendations(&signals),
            scanned_at_epoch_secs: now_epoch_secs(),
            duration_ms: 0,
        })
    }

    /// 合并清理与杂乱整理分类执行单次深度扫描，避免重复遍历文件系统。
    async fn run_combined_cleanup_and_declutter<F>(
        &self,
        prefs: &SmartCarePreferences,
        cleanup_config_override: Option<CleanupConfig>,
        cancel_signal: &CancellationSignal,
        on_progress: &F,
    ) -> Result<Option<CleanupScanReport>, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        if !prefs.include_cleanup && !prefs.include_clutter {
            return Ok(None);
        }

        let effective = build_smart_care_cleanup_config(
            cleanup_config_override.unwrap_or_else(|| self.engine.cleanup_config()),
            prefs,
        );

        emit_stage(
            on_progress,
            "clean_and_declutter",
            "正在统一扫描系统缓存、开发垃圾与杂乱文件…",
            1,
            0,
        );

        let scan_fut = self.engine.scan_deep_cleanup(Some(effective), |evt| {
            on_progress(ScanProgressEvent {
                stage: "clean_and_declutter".to_string(),
                message: evt.message,
                completed_steps: 1,
                total_steps: SMART_CARE_TOTAL_STEPS,
                discovered_count: evt.discovered_count,
            });
        });

        tokio::select! {
            res = scan_fut => res.map(Some),
            _ = cancel_signal.cancelled() => Err(cancelled_error()),
        }
    }

    /// 轻量执行软件清单盘点与待更新计数，并应用应用作用域全局忽略规则。
    async fn run_update_dimension(
        &self,
        enabled: bool,
        cancel_signal: &CancellationSignal,
    ) -> Result<UpdateCheckOutcome, DomainError> {
        if !enabled {
            return Ok(UpdateCheckOutcome::default());
        }

        let software = self.ensure_software_inventory(cancel_signal).await?;
        let installed_count = software.len();
        let has_homebrew_provider = self
            .engine
            .providers
            .iter()
            .any(|provider| provider.id() == "homebrew");
        if !has_homebrew_provider {
            return Ok(UpdateCheckOutcome {
                installed_count,
                outdated_count: 0,
                unavailable_reason: None,
            });
        }

        if let Some(cached_ids) = self.load_fresh_outdated_cache() {
            let filtered = self.count_non_ignored_updates(&cached_ids);
            return Ok(UpdateCheckOutcome {
                installed_count,
                outdated_count: filtered,
                unavailable_reason: None,
            });
        }

        let (ids, unavailable_reason) = self.probe_live_outdated_ids(cancel_signal).await?;
        if unavailable_reason.is_none() {
            self.save_outdated_cache(&ids);
        }
        let filtered_count = self.count_non_ignored_updates(&ids);
        Ok(UpdateCheckOutcome {
            installed_count,
            outdated_count: filtered_count,
            unavailable_reason,
        })
    }

    /// 确保已安装软件清单已加载至内存，优先复用内存与持久化快照避免重复扫描。
    async fn ensure_software_inventory(
        &self,
        cancel_signal: &CancellationSignal,
    ) -> Result<Vec<SoftwareItem>, DomainError> {
        let cached = self.engine.cached_software();
        if !cached.is_empty() {
            return Ok(cached);
        }
        if let Ok(Some(persisted)) = self.engine.load_persisted_software_snapshot()
            && !persisted.is_empty()
        {
            return Ok(persisted);
        }
        if self.engine.providers.is_empty() {
            return Ok(Vec::new());
        }
        tokio::select! {
            res = self.engine.scan_all(|_| {}) => res,
            _ = cancel_signal.cancelled() => Err(cancelled_error()),
        }
    }

    /// 带快速超时和取消感知地探测 Homebrew 与 App Store 过期条目标识集合。
    async fn probe_live_outdated_ids(
        &self,
        cancel_signal: &CancellationSignal,
    ) -> Result<(Vec<String>, Option<String>), DomainError> {
        let mut ids = Vec::new();
        let mut unavailable: Option<String> = None;

        if self.engine.is_homebrew_installed() {
            let brew_fut = tokio::time::timeout(
                Duration::from_secs(SMART_CARE_BREW_TIMEOUT_SECS),
                self.engine.check_brew_outdated(false),
            );
            let brew_res = tokio::select! {
                res = brew_fut => res,
                _ = cancel_signal.cancelled() => return Err(cancelled_error()),
            };
            collect_brew_outdated_result(brew_res, &mut ids, &mut unavailable);
        }

        if self.engine.is_mas_installed() {
            let mas_fut = tokio::time::timeout(
                Duration::from_secs(SMART_CARE_MAS_TIMEOUT_SECS),
                self.engine.check_mas_outdated(),
            );
            let mas_res = tokio::select! {
                res = mas_fut => res,
                _ = cancel_signal.cancelled() => return Err(cancelled_error()),
            };
            if let Ok(Ok(entries)) = mas_res {
                ids.extend(
                    entries
                        .into_iter()
                        .map(|entry| format!("mas:{}", entry.app_id)),
                );
            }
        }

        Ok((ids, unavailable))
    }

    /// 统计未被全局或应用作用域忽略规则排除的待更新条目数量。
    fn count_non_ignored_updates(&self, ids: &[String]) -> u32 {
        let mut count = 0u32;
        for id in ids {
            let token = id.rsplit(':').next().unwrap_or(id);
            let ignored_by_id = self
                .engine
                .is_ignored(IgnoreScope::Applications, id)
                .unwrap_or(false);
            let ignored_by_token = self
                .engine
                .is_ignored(IgnoreScope::Applications, token)
                .unwrap_or(false);
            if !ignored_by_id && !ignored_by_token {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// 读取仍在有效期内的更新检查缓存标识列表。
    fn load_fresh_outdated_cache(&self) -> Option<Vec<String>> {
        let snapshot = self
            .engine
            .persistent_store
            .load_scan_snapshot(SNAPSHOT_KEY_OUTDATED_CACHE)
            .ok()??;
        let age = now_epoch_secs().saturating_sub(snapshot.updated_at_epoch_secs);
        if !(0..=OUTDATED_CACHE_TTL_SECS).contains(&age) {
            return None;
        }
        let parsed: Value = serde_json::from_str(&snapshot.payload_json).ok()?;
        let arr = parsed.get("ids")?.as_array()?;
        Some(
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect(),
        )
    }

    /// 将最新探测到的待更新标识列表写入轻量快照缓存。
    fn save_outdated_cache(&self, ids: &[String]) {
        let payload = serde_json::json!({ "ids": ids });
        if let Ok(serialized) = serde_json::to_string(&payload) {
            let _ = self
                .engine
                .persistent_store
                .save_scan_snapshot(SNAPSHOT_KEY_OUTDATED_CACHE, &serialized);
        }
    }

    /// 采集当前磁盘空间、活动历史间隔与扫描结果构建健康评分信号。
    fn collect_health_signals(
        &self,
        reclaimable_bytes: u64,
        safe_reclaimable_bytes: u64,
        outdated_count: u32,
        declutter_issue_count: u32,
        has_permission_warnings: bool,
    ) -> HealthScoreSignals {
        let (disk_free_bytes, disk_total_bytes) = match read_root_volume_space() {
            Some((free, total)) => (Some(free), Some(total)),
            None => (None, None),
        };
        HealthScoreSignals {
            disk_free_bytes,
            disk_total_bytes,
            days_since_last_cleanup: self.compute_days_since_last_cleanup(),
            outdated_count,
            reclaimable_bytes,
            safe_reclaimable_bytes,
            declutter_issue_count,
            has_permission_warnings,
        }
    }

    /// 从持久化活动历史推算距离最近一次养护或清理经过的天数。
    fn compute_days_since_last_cleanup(&self) -> Option<u32> {
        let last_cleanup_epoch = self
            .engine
            .list_activities(50, None)
            .ok()
            .and_then(|events| {
                events
                    .into_iter()
                    .filter(|event| {
                        matches!(
                            event.module,
                            ActivityModule::SmartCare
                                | ActivityModule::Cleanup
                                | ActivityModule::Clutter
                        )
                    })
                    .map(|event| event.created_at_epoch_secs)
                    .max()
            })
            .or_else(|| {
                self.engine
                    .activity_summary()
                    .ok()
                    .and_then(|summary| summary.last_activity_epoch_secs)
            })?;

        let elapsed_secs = now_epoch_secs().saturating_sub(last_cleanup_epoch).max(0);
        Some((elapsed_secs / SECS_PER_DAY) as u32)
    }
}

impl OhMyMacEngine {
    /// 执行智能养护五合一编排扫描并返回包含五维卡片、健康评分与建议的完整报告。
    pub async fn run_smart_care_scan<F>(
        &self,
        operation_id: Option<String>,
        preferences_override: Option<SmartCarePreferences>,
        on_progress: F,
    ) -> Result<SmartCareReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        SmartCareOrchestrator::new(self)
            .run_scan(operation_id, preferences_override, None, on_progress)
            .await
    }

    /// 使用自定义深度清理配置执行智能养护编排扫描，便于沙盒隔离验证。
    pub async fn run_smart_care_scan_with_cleanup_config<F>(
        &self,
        operation_id: Option<String>,
        preferences_override: Option<SmartCarePreferences>,
        cleanup_config_override: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<SmartCareReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        SmartCareOrchestrator::new(self)
            .run_scan(
                operation_id,
                preferences_override,
                cleanup_config_override,
                on_progress,
            )
            .await
    }

    /// 读取最近一次内存缓存或已持久化落盘的智能养护扫描报告。
    pub fn last_smart_care_report(&self) -> Result<Option<SmartCareReport>, DomainError> {
        if let Ok(guard) = self.last_smart_care.read()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(Some(cached.clone()));
        }
        self.persistent_store
            .load_snapshot_value(SNAPSHOT_KEY_SMART_CARE)
    }

    /// 结合当前实时磁盘容量、历史养护间隔与最近扫描结果计算 Mac 健康评分。
    pub fn compute_health_score(&self) -> Result<MacHealthScore, DomainError> {
        let latest = self.last_smart_care_report()?;
        let (reclaimable, safe_reclaimable, outdated, declutter_issues, has_perm_warnings) =
            extract_score_inputs(self, latest.as_ref());
        let orchestrator = SmartCareOrchestrator::new(self);
        let signals = orchestrator.collect_health_signals(
            reclaimable,
            safe_reclaimable,
            outdated,
            declutter_issues,
            has_perm_warnings,
        );
        Ok(compute_health_score_from_signals(&signals))
    }

    /// 更新内存中的最新智能养护报告并持久化落盘至扫描快照表。
    pub(crate) fn store_smart_care_report(&self, report: &SmartCareReport) {
        if let Ok(mut guard) = self.last_smart_care.write() {
            *guard = Some(report.clone());
        }
        if let Err(err) = self
            .persistent_store
            .save_snapshot_value(SNAPSHOT_KEY_SMART_CARE, report)
        {
            tracing::warn!(error = %err, "failed to persist smart_care_latest snapshot");
        }
    }
}

/// 向统一扫描进度回调发送单个阶段的进度事件。
fn emit_stage<F>(on_progress: &F, stage: &str, message: &str, step: u32, discovered: u32)
where
    F: Fn(ScanProgressEvent) + Send + Sync,
{
    on_progress(ScanProgressEvent {
        stage: stage.to_string(),
        message: message.to_string(),
        completed_steps: step,
        total_steps: SMART_CARE_TOTAL_STEPS,
        discovered_count: discovered,
    });
}

/// 校验取消信号并在已取消时返回标准取消错误。
fn ensure_not_cancelled(signal: &CancellationSignal) -> Result<(), DomainError> {
    if signal.is_cancelled() {
        Err(cancelled_error())
    } else {
        Ok(())
    }
}

/// 构造智能养护任务被取消时的统一领域错误。
fn cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "smart_care".to_string(),
        message: "Smart Care scan cancelled".to_string(),
    }
}

/// 返回当前系统 Unix 秒级时间戳。
fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "smart_care_tests.rs"]
mod tests;
