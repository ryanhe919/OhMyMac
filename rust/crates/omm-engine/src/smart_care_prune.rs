//! 实现智能养护报告清理后剪枝重算、清理间隔统计、健康评分刷新与快照持久化读写。

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, MacHealthScore, SmartCareDimension,
    SmartCareDimensionStatus, SmartCareReport,
};

use crate::OhMyMacEngine;
use crate::smart_care_cards::{
    build_clean_card, build_declutter_card, extract_score_inputs, partition_cleanup_report,
    rebuild_pruned_cleanup_report, report_has_permission_warnings,
};
use crate::smart_care_score::{
    HealthScoreSignals, build_recommendations, compute_health_score_from_signals,
    read_root_volume_space,
};

pub(crate) const SNAPSHOT_KEY_SMART_CARE: &str = "smart_care_latest"; // 最新智能养护报告持久化快照键名
const SECS_PER_DAY: i64 = 86_400; // 每日秒数换算基准值
const CLEANUP_RECENCY_QUERY_LIMIT: u32 = 100; // 单模块查询近期清理活动记录的条数上限

impl OhMyMacEngine {
    /// 从最新智能养护报告与深度清理缓存中剪枝已清理条目、重算评分建议并落盘快照。
    pub fn prune_smart_care_report(
        &self,
        removed_item_ids: Vec<String>,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        let Some(current) = self.last_smart_care_report()? else {
            return Ok(None);
        };
        let removed_set: HashSet<String> = removed_item_ids
            .into_iter()
            .filter(|id| !id.is_empty())
            .collect();
        if removed_set.is_empty() {
            return Ok(Some(current));
        }

        if let Some(pruned_deep) = self.cleanup.prune_cached_items(&removed_set) {
            self.persist_cleanup_snapshot(&pruned_deep);
        }

        let pruned_cleanup = current
            .cleanup_report
            .as_ref()
            .map(|report| rebuild_pruned_cleanup_report(report, &removed_set));
        let (clean_metrics, declutter_metrics) = partition_cleanup_report(pruned_cleanup.as_ref());

        let clean_enabled = card_is_enabled(&current.cards, SmartCareDimension::Clean);
        let declutter_enabled = card_is_enabled(&current.cards, SmartCareDimension::Declutter);

        let clean_card = build_clean_card(clean_enabled, &clean_metrics);
        let declutter_card = build_declutter_card(declutter_enabled, &declutter_metrics);
        let update_issues = card_issue_count(&current.cards, SmartCareDimension::Update);
        let protect_issues = card_issue_count(&current.cards, SmartCareDimension::Protect);
        let speed_up_issues = card_issue_count(&current.cards, SmartCareDimension::SpeedUp);

        let cards: Vec<_> = current
            .cards
            .into_iter()
            .map(|card| match card.dimension {
                SmartCareDimension::Clean => clean_card.clone(),
                SmartCareDimension::Declutter => declutter_card.clone(),
                _ => card,
            })
            .collect();

        let total_reclaimable_bytes = clean_card
            .reclaimable_bytes
            .saturating_add(declutter_card.reclaimable_bytes);
        let safe_reclaimable_bytes = clean_card
            .safe_reclaimable_bytes
            .saturating_add(declutter_card.safe_reclaimable_bytes);
        let total_issue_count = clean_card
            .issue_count
            .saturating_add(protect_issues)
            .saturating_add(declutter_card.issue_count)
            .saturating_add(update_issues)
            .saturating_add(speed_up_issues);
        let mut safe_actionable_item_ids = clean_metrics.safe_item_ids;
        safe_actionable_item_ids.extend(declutter_metrics.safe_item_ids);

        let has_perm_warnings = pruned_cleanup
            .as_ref()
            .is_some_and(report_has_permission_warnings);
        let signals = collect_engine_health_signals(
            self,
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            update_issues,
            declutter_card.issue_count,
            has_perm_warnings,
        );

        let updated = SmartCareReport {
            cards,
            health_score: compute_health_score_from_signals(&signals),
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            total_issue_count,
            safe_actionable_item_ids,
            cleanup_report: pruned_cleanup,
            recommendations: build_recommendations(&signals),
            scanned_at_epoch_secs: current.scanned_at_epoch_secs,
            duration_ms: current.duration_ms,
        };
        self.store_smart_care_report(&updated);
        Ok(Some(updated))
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
        let signals = collect_engine_health_signals(
            self,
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

/// 采集当前磁盘空间、清理模块历史间隔与扫描结果构建健康评分信号。
pub(crate) fn collect_engine_health_signals(
    engine: &OhMyMacEngine,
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
        days_since_last_cleanup: compute_days_since_last_cleanup(engine),
        outdated_count,
        reclaimable_bytes,
        safe_reclaimable_bytes,
        declutter_issue_count,
        malware_threat_count: engine.latest_malware_threat_count(),
        has_permission_warnings,
    }
}

/// 严格从清理相关模块的成功或部分成功有效记录中计算距离上次养护的天数。
pub(crate) fn compute_days_since_last_cleanup(engine: &OhMyMacEngine) -> Option<u32> {
    let cleanup_modules = [
        ActivityModule::SmartCare,
        ActivityModule::Cleanup,
        ActivityModule::Clutter,
    ];
    let mut latest_epoch: Option<i64> = None;

    for module in cleanup_modules {
        let Ok(events) = engine.list_activities(CLEANUP_RECENCY_QUERY_LIMIT, Some(module)) else {
            continue;
        };
        for event in events {
            let effective = matches!(
                event.status,
                ActivityStatus::Succeeded | ActivityStatus::Partial
            ) && (event.item_count > 0 || event.reclaimed_bytes > 0);
            if effective {
                latest_epoch = Some(match latest_epoch {
                    Some(current) => current.max(event.created_at_epoch_secs),
                    None => event.created_at_epoch_secs,
                });
            }
        }
    }

    let last_epoch = latest_epoch?;
    let elapsed_secs = now_epoch_secs().saturating_sub(last_epoch).max(0);
    Some((elapsed_secs / SECS_PER_DAY) as u32)
}

/// 判断指定维度卡片在当前智能养护报告中是否处于启用态。
fn card_is_enabled(cards: &[omm_domain::SmartCareCard], dimension: SmartCareDimension) -> bool {
    cards
        .iter()
        .find(|card| card.dimension == dimension)
        .is_none_or(|card| card.status != SmartCareDimensionStatus::Skipped)
}

/// 读取指定维度卡片在当前报告中的问题计数。
fn card_issue_count(cards: &[omm_domain::SmartCareCard], dimension: SmartCareDimension) -> u32 {
    cards
        .iter()
        .find(|card| card.dimension == dimension)
        .map(|card| card.issue_count)
        .unwrap_or(0)
}

/// 返回当前系统 Unix 秒级时间戳。
pub(crate) fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
