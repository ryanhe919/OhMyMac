//! 实现智能养护五合一编排引擎，统一调度清理、更新、整理与未来扩展槽位扫描。

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use omm_cleanup::prune_report_by_ids_and_paths;
use omm_domain::{
    CleanupConfig, CleanupScanReport, DomainError, IgnoreScope, ScanProgressEvent,
    SmartCarePreferences, SmartCareReport, SoftwareItem, is_declutter_category,
};

use crate::OhMyMacEngine;
use crate::cancellation::{CancellationGuard, CancellationSignal};
use crate::smart_care_cards::{
    UpdateCheckOutcome, build_all_dimension_cards, build_smart_care_cleanup_config,
    collect_brew_outdated_result, collect_mas_outdated_result, partition_cleanup_report,
    report_has_permission_warnings,
};
use crate::smart_care_prune::{
    collect_engine_health_signals, item_matches_clutter_rules, load_fresh_outdated_cache,
    now_epoch_secs, save_outdated_cache,
};
use crate::smart_care_score::{build_recommendations, compute_health_score_from_signals};

pub(crate) const SNAPSHOT_KEY_OUTDATED_CACHE: &str = "smart_care_outdated_cache"; // 轻量更新检查结果缓存键名
const SMART_CARE_BREW_TIMEOUT_SECS: u64 = 8; // 智能养护阶段检查 Homebrew 更新的超时秒数
const SMART_CARE_MAS_TIMEOUT_SECS: u64 = 5; // 智能养护阶段检查 App Store 更新的超时秒数
const SMART_CARE_TOTAL_STEPS: u32 = 5; // 智能养护五维编排统一进度总步数

static SMART_CARE_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 智能养护操作编号单调递增计数器

/// 协调智能养护五维分段扫描、健康评分与报告落盘的核心编排器。
pub struct SmartCareOrchestrator<'a> {
    engine: &'a OhMyMacEngine,
}

impl<'a> SmartCareOrchestrator<'a> {
    /// 基于指定核心引擎实例构造智能养护编排器。
    pub fn new(engine: &'a OhMyMacEngine) -> Self {
        Self { engine }
    }

    /// 执行智能养护五维编排扫描，支持偏好覆盖、清理配置覆盖、取消守卫与统一进度流。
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
        let op_id = operation_id.unwrap_or_else(next_smart_care_operation_id);
        let cancel_guard = CancellationGuard::register_with_flag(self.engine, op_id);

        let mut report = self
            .execute_staged_scan(
                &prefs,
                cleanup_config_override,
                cancel_guard.signal(),
                cancel_guard.flag(),
                &on_progress,
            )
            .await?;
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
        cancel_flag: Arc<AtomicBool>,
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
                cancel_flag,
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
            "正在执行恶意软件快速查杀与系统维护状态核对…",
            3,
            found_after_update,
        );
        let protect_outcome = if prefs.include_protection {
            Some(
                self.engine
                    .run_smart_care_protect_check(cancel_signal)
                    .await?,
            )
        } else {
            None
        };
        ensure_not_cancelled(cancel_signal)?;
        let maintenance_overview = if prefs.include_performance {
            Some(self.engine.maintenance_overview().await)
        } else {
            None
        };
        let built_cards = build_all_dimension_cards(
            prefs,
            &clean_metrics,
            &declutter_metrics,
            &update_outcome,
            protect_outcome.as_ref(),
            maintenance_overview.as_ref(),
        );
        ensure_not_cancelled(cancel_signal)?;

        emit_stage(
            on_progress,
            "scoring",
            "正在综合计算 Mac 健康评分与智能建议…",
            4,
            found_after_update
                .saturating_add(built_cards.protect.issue_count)
                .saturating_add(built_cards.speed_up.issue_count),
        );

        let mut safe_actionable_item_ids = clean_metrics.safe_item_ids;
        safe_actionable_item_ids.extend(declutter_metrics.safe_item_ids);
        Ok(self.finalize_smart_care_report(built_cards, safe_actionable_item_ids, cleanup_report))
    }

    /// 汇总五维卡片指标并结合引擎实时健康信号组装最终智能养护扫描报告。
    fn finalize_smart_care_report(
        &self,
        built_cards: crate::smart_care_cards::BuiltDimensionCards,
        safe_actionable_item_ids: Vec<String>,
        cleanup_report: Option<CleanupScanReport>,
    ) -> SmartCareReport {
        let total_reclaimable_bytes = built_cards
            .clean
            .reclaimable_bytes
            .saturating_add(built_cards.declutter.reclaimable_bytes);
        let safe_reclaimable_bytes = built_cards
            .clean
            .safe_reclaimable_bytes
            .saturating_add(built_cards.declutter.safe_reclaimable_bytes);
        let total_issue_count = built_cards
            .clean
            .issue_count
            .saturating_add(built_cards.protect.issue_count)
            .saturating_add(built_cards.declutter.issue_count)
            .saturating_add(built_cards.update.issue_count)
            .saturating_add(built_cards.speed_up.issue_count);
        let has_perm_warnings = cleanup_report
            .as_ref()
            .is_some_and(report_has_permission_warnings);
        let signals = collect_engine_health_signals(
            self.engine,
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            built_cards.update.issue_count,
            built_cards.declutter.issue_count,
            has_perm_warnings,
        );

        SmartCareReport {
            cards: built_cards.into_vec(),
            health_score: compute_health_score_from_signals(&signals),
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            total_issue_count,
            safe_actionable_item_ids,
            cleanup_report,
            recommendations: build_recommendations(&signals),
            scanned_at_epoch_secs: now_epoch_secs(),
            duration_ms: 0,
        }
    }

    /// 合并清理与杂乱整理执行单次深度扫描，部分维度关闭时隔离扫描不覆盖完整深度清理快照。
    async fn run_combined_cleanup_and_declutter<F>(
        &self,
        prefs: &SmartCarePreferences,
        cleanup_config_override: Option<CleanupConfig>,
        cancel_signal: &CancellationSignal,
        cancel_flag: Arc<AtomicBool>,
        on_progress: &F,
    ) -> Result<Option<CleanupScanReport>, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        if !prefs.include_cleanup && !prefs.include_clutter {
            return Ok(None);
        }

        let mut effective = build_smart_care_cleanup_config(
            cleanup_config_override.unwrap_or_else(|| self.engine.cleanup_config()),
            prefs,
        );
        let persist_deep_cleanup_cache = prefs.include_cleanup && prefs.include_clutter;
        if !prefs.include_cleanup && prefs.include_clutter {
            self.engine
                .merge_scopes_into_cleanup_config(&mut effective, true);
        }

        emit_stage(
            on_progress,
            "clean_and_declutter",
            "正在统一扫描系统缓存、开发垃圾与杂乱文件…",
            1,
            0,
        );

        let forward_progress = |evt: ScanProgressEvent| {
            on_progress(ScanProgressEvent {
                stage: "clean_and_declutter".to_string(),
                message: evt.message,
                completed_steps: 1,
                total_steps: SMART_CARE_TOTAL_STEPS,
                discovered_count: evt.discovered_count,
            });
        };

        let result = if persist_deep_cleanup_cache {
            let fut = self.engine.scan_deep_cleanup_with_cancel(
                Some(effective),
                Some(cancel_flag),
                forward_progress,
            );
            tokio::select! {
                res = fut => res,
                _ = cancel_signal.cancelled() => return Err(cancelled_error()),
            }
        } else {
            let fut = self.engine.scan_deep_cleanup_isolated_with_cancel(
                Some(effective),
                Some(cancel_flag),
                forward_progress,
            );
            tokio::select! {
                res = fut => res,
                _ = cancel_signal.cancelled() => return Err(cancelled_error()),
            }
        };

        let mut report = result?;
        if prefs.include_clutter {
            self.apply_clutter_ignores_to_declutter_items(&mut report);
        }
        Ok(Some(report))
    }

    /// 对智能养护报告中归属杂乱维度的条目应用 Clutter 作用域忽略规则，并维护分组主副本不变量。
    fn apply_clutter_ignores_to_declutter_items(&self, report: &mut CleanupScanReport) {
        let Ok(rules) = self
            .engine
            .persistent_store
            .list_ignore_rules(Some(IgnoreScope::Clutter))
        else {
            return;
        };
        if rules.is_empty() {
            return;
        }
        let matched_ids: HashSet<String> = report
            .items
            .iter()
            .filter(|item| is_declutter_category(item.category))
            .filter(|item| item_matches_clutter_rules(item, &rules))
            .map(|item| item.id.clone())
            .collect();
        if !matched_ids.is_empty()
            && let Some(pruned) =
                prune_report_by_ids_and_paths(report, &matched_ids, &HashSet::new())
        {
            *report = pruned;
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

        if let Some(cached_ids) = load_fresh_outdated_cache(self.engine) {
            let filtered = self.count_non_ignored_updates(&cached_ids);
            return Ok(UpdateCheckOutcome {
                installed_count,
                outdated_count: filtered,
                unavailable_reason: None,
            });
        }

        let (ids, unavailable_reason) = self.probe_live_outdated_ids(cancel_signal).await?;
        if unavailable_reason.is_none() {
            save_outdated_cache(self.engine, &ids);
        }
        let filtered_count = self.count_non_ignored_updates(&ids);
        Ok(UpdateCheckOutcome {
            installed_count,
            outdated_count: filtered_count,
            unavailable_reason,
        })
    }

    /// 确保已安装软件清单已回填至引擎内存仓库，持写锁并递增代际以防与并发扫描或安全采集竞争。
    async fn ensure_software_inventory(
        &self,
        cancel_signal: &CancellationSignal,
    ) -> Result<Vec<SoftwareItem>, DomainError> {
        {
            let _guard = self
                .engine
                .inventory_write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cached = self.engine.storage.list_all();
            if !cached.is_empty() {
                return Ok(cached);
            }
            if let Ok(Some(persisted)) = self.engine.load_persisted_software_snapshot()
                && !persisted.is_empty()
            {
                self.engine
                    .inventory_generation
                    .fetch_add(1, Ordering::SeqCst);
                self.engine.storage.replace_all(persisted.clone());
                return Ok(persisted);
            }
        }
        if self.engine.providers.is_empty() {
            return Ok(Vec::new());
        }
        tokio::select! {
            res = self.engine.scan_all(|_| {}) => res,
            _ = cancel_signal.cancelled() => Err(cancelled_error()),
        }
    }

    /// 并发且带快速超时与取消感知地探测 Homebrew 与 App Store 过期条目标识集合。
    async fn probe_live_outdated_ids(
        &self,
        cancel_signal: &CancellationSignal,
    ) -> Result<(Vec<String>, Option<String>), DomainError> {
        let has_brew = self.engine.is_homebrew_installed();
        let has_mas = self.engine.is_mas_installed();

        let brew_fut = async {
            if has_brew {
                Some(
                    tokio::time::timeout(
                        Duration::from_secs(SMART_CARE_BREW_TIMEOUT_SECS),
                        self.engine.check_brew_outdated(false),
                    )
                    .await,
                )
            } else {
                None
            }
        };
        let mas_fut = async {
            if has_mas {
                Some(
                    tokio::time::timeout(
                        Duration::from_secs(SMART_CARE_MAS_TIMEOUT_SECS),
                        self.engine.check_mas_outdated(),
                    )
                    .await,
                )
            } else {
                None
            }
        };

        let combined_fut = async { tokio::join!(brew_fut, mas_fut) };
        let (brew_opt, mas_opt) = tokio::select! {
            pair = combined_fut => pair,
            _ = cancel_signal.cancelled() => return Err(cancelled_error()),
        };

        let mut ids = Vec::new();
        let mut unavailable: Option<String> = None;
        if let Some(brew_res) = brew_opt {
            collect_brew_outdated_result(brew_res, &mut ids, &mut unavailable);
        }
        if let Some(mas_res) = mas_opt {
            collect_mas_outdated_result(mas_res, &mut ids, &mut unavailable);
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

    /// 执行隔离只读深度清理扫描且不覆盖深度清理页已缓存的扫描快照。
    pub async fn scan_deep_cleanup_isolated<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_deep_cleanup_isolated_with_cancel(override_config, None, on_progress)
            .await
    }

    /// 执行支持协作取消标志的隔离只读深度清理扫描且不覆盖深度清理页缓存。
    pub(crate) async fn scan_deep_cleanup_isolated_with_cancel<F>(
        &self,
        override_config: Option<CleanupConfig>,
        cancel_flag: Option<Arc<AtomicBool>>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let mut effective = override_config.unwrap_or_else(|| self.cleanup.config());
        self.merge_persistent_ignores_into_cleanup(&mut effective);
        self.cleanup
            .scan_isolated_with_cancel(Some(effective), cancel_flag, on_progress)
            .await
    }
}

/// 生成进程内唯一且不会同秒碰撞的智能养护任务标识。
fn next_smart_care_operation_id() -> String {
    let seq = SMART_CARE_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("smart_care:{}:{seq}", now_epoch_secs())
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

#[cfg(test)]
#[path = "smart_care_tests.rs"]
mod tests;
