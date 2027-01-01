//! 实现智能养护报告清理后剪枝重算、清理间隔统计、健康评分刷新与快照持久化读写。

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_cleanup::prune_report_by_ids_and_paths;
use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, MacHealthScore, SmartCareCard, SmartCareDimension,
    SmartCareDimensionStatus, SmartCareReport,
};

use crate::OhMyMacEngine;
use crate::maintenance::build_live_speed_up_card;
use crate::smart_care_cards::{
    UpdateCheckOutcome, build_clean_card, build_declutter_card, build_update_card,
    extract_score_inputs, partition_cleanup_report, report_has_permission_warnings,
};
use crate::smart_care_protect::{ProtectCheckOutcome, build_live_protect_card};
use crate::smart_care_score::{
    HealthScoreSignals, build_recommendations, compute_health_score_from_signals,
    read_root_volume_space,
};
use crate::smart_care_update_cache::{
    count_non_ignored_update_ids, dedup_non_empty_ids, load_fresh_outdated_cache,
    save_authoritative_outdated_cache,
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
        self.reconcile_removed_paths(removed_item_ids, Vec::new(), false)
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

    /// 结合最新恶意软件状态、系统维护记录与软件更新变更原地刷新智能养护卡片与健康评分（await 后重读最新快照防并发写覆盖）。
    pub async fn sync_smart_care_live_dimensions(
        &self,
        invalidate_outdated_cache: bool,
        resolved_update_count: u32,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        if invalidate_outdated_cache {
            self.invalidate_outdated_software_cache();
        }
        let Some(initial) = self.last_smart_care_report()? else {
            return Ok(None);
        };

        let speed_up_card = if card_is_enabled(&initial.cards, SmartCareDimension::SpeedUp) {
            let overview = self.maintenance_overview().await;
            Some(build_live_speed_up_card(&overview))
        } else {
            None
        };

        let Some(latest) = self.last_smart_care_report()? else {
            return Ok(None);
        };
        let protect_card = self.rebuild_protect_card_if_enabled(&latest.cards);
        let update_card = if resolved_update_count > 0 {
            rebuild_update_card_after_resolution(&latest.cards, resolved_update_count)
        } else if !invalidate_outdated_cache {
            self.rebuild_update_card_from_authoritative_cache(&latest.cards)
        } else {
            None
        };

        let cards: Vec<SmartCareCard> = latest
            .cards
            .into_iter()
            .map(|card| match card.dimension {
                SmartCareDimension::Protect => protect_card.clone().unwrap_or(card),
                SmartCareDimension::SpeedUp => speed_up_card.clone().unwrap_or(card),
                SmartCareDimension::Update => update_card.clone().unwrap_or(card),
                _ => card,
            })
            .collect();

        let updated = self.rebuild_smart_care_totals(
            cards,
            latest.cleanup_report,
            latest.safe_actionable_item_ids,
            latest.scanned_at_epoch_secs,
            latest.duration_ms,
        );
        self.store_smart_care_report(&updated);
        Ok(Some(updated))
    }

    /// 接收应用管理多渠道检查产出的权威软件总数与待更新标识，写入缓存并同步刷新智能养护报告与评分。
    pub fn sync_smart_care_software_updates(
        &self,
        installed_count: u32,
        outdated_ids: Vec<String>,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        let deduped = dedup_non_empty_ids(outdated_ids);
        save_authoritative_outdated_cache(self, installed_count as usize, &deduped);

        let Some(current) = self.last_smart_care_report()? else {
            return Ok(None);
        };
        if !card_is_enabled(&current.cards, SmartCareDimension::Update) {
            return Ok(Some(current));
        }

        let outcome = UpdateCheckOutcome {
            installed_count: installed_count as usize,
            outdated_count: deduped.len() as u32,
            unavailable_reason: None,
        };
        let update_card = build_update_card(true, &outcome);
        let cards: Vec<SmartCareCard> = current
            .cards
            .into_iter()
            .map(|card| {
                if card.dimension == SmartCareDimension::Update {
                    update_card.clone()
                } else {
                    card
                }
            })
            .collect();
        let updated = self.rebuild_smart_care_totals(
            cards,
            current.cleanup_report,
            current.safe_actionable_item_ids,
            current.scanned_at_epoch_secs,
            current.duration_ms,
        );
        self.store_smart_care_report(&updated);
        Ok(Some(updated))
    }

    /// 若存在来自应用管理的有效权威更新缓存且更新维度已启用，则按权威数据重建更新卡片。
    fn rebuild_update_card_from_authoritative_cache(
        &self,
        cards: &[SmartCareCard],
    ) -> Option<SmartCareCard> {
        if !card_is_enabled(cards, SmartCareDimension::Update) {
            return None;
        }
        let cached = load_fresh_outdated_cache(self)?;
        if !cached.authoritative {
            return None;
        }
        let installed_count = cached.installed_count.unwrap_or_else(|| {
            crate::smart_care::count_primary_software_items(&self.cached_software())
        });
        let outcome = UpdateCheckOutcome {
            installed_count,
            outdated_count: count_non_ignored_update_ids(self, &cached.ids),
            unavailable_reason: None,
        };
        Some(build_update_card(true, &outcome))
    }

    /// 仅基于最新恶意软件缓存与活跃实时告警同步刷新智能养护中的安全防护卡片与健康评分。
    pub(crate) fn sync_smart_care_protect_card_only(&self) {
        let Ok(Some(current)) = self.last_smart_care_report() else {
            return;
        };
        let Some(protect_card) = self.rebuild_protect_card_if_enabled(&current.cards) else {
            return;
        };
        let cards: Vec<SmartCareCard> = current
            .cards
            .into_iter()
            .map(|card| {
                if card.dimension == SmartCareDimension::Protect {
                    protect_card.clone()
                } else {
                    card
                }
            })
            .collect();
        let updated = self.rebuild_smart_care_totals(
            cards,
            current.cleanup_report,
            current.safe_actionable_item_ids,
            current.scanned_at_epoch_secs,
            current.duration_ms,
        );
        self.store_smart_care_report(&updated);
    }

    /// 按条目标识与规范路径剪枝最新智能养护报告的清理与杂乱维度并同步更新安全卡片与评分。
    pub(crate) fn prune_smart_care_by_ids_and_paths(
        &self,
        removed_ids: &HashSet<String>,
        removed_paths: &HashSet<String>,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        self.prune_smart_care_internal(removed_ids, removed_paths, true)
    }

    /// 仅剪枝智能养护报告的清理与杂乱维度并重算评分，不刷新安全防护维度。
    pub(crate) fn prune_smart_care_cleanup_only(
        &self,
        removed_ids: &HashSet<String>,
        removed_paths: &HashSet<String>,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        self.prune_smart_care_internal(removed_ids, removed_paths, false)
    }

    /// 剪枝智能养护报告内嵌清理报告、重建清理/杂乱卡片并按需同步刷新安全防护卡片。
    fn prune_smart_care_internal(
        &self,
        removed_ids: &HashSet<String>,
        removed_paths: &HashSet<String>,
        refresh_protect_card: bool,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        let Some(current) = self.last_smart_care_report()? else {
            return Ok(None);
        };
        if removed_ids.is_empty() && removed_paths.is_empty() {
            return Ok(Some(current));
        }

        let pruned_cleanup = current.cleanup_report.as_ref().map(|report| {
            prune_report_by_ids_and_paths(report, removed_ids, removed_paths)
                .unwrap_or_else(|| report.clone())
        });
        let (clean_metrics, declutter_metrics) = partition_cleanup_report(pruned_cleanup.as_ref());
        let clean_enabled = card_is_enabled(&current.cards, SmartCareDimension::Clean);
        let declutter_enabled = card_is_enabled(&current.cards, SmartCareDimension::Declutter);
        let clean_card = build_clean_card(clean_enabled, &clean_metrics);
        let declutter_card = build_declutter_card(declutter_enabled, &declutter_metrics);
        let protect_card = if refresh_protect_card {
            self.rebuild_protect_card_if_enabled(&current.cards)
        } else {
            None
        };

        let cards: Vec<SmartCareCard> = current
            .cards
            .into_iter()
            .map(|card| match card.dimension {
                SmartCareDimension::Clean => clean_card.clone(),
                SmartCareDimension::Declutter => declutter_card.clone(),
                SmartCareDimension::Protect => protect_card.clone().unwrap_or(card),
                _ => card,
            })
            .collect();

        let mut safe_actionable_item_ids = clean_metrics.safe_item_ids;
        safe_actionable_item_ids.extend(declutter_metrics.safe_item_ids);

        let updated = self.rebuild_smart_care_totals(
            cards,
            pruned_cleanup,
            safe_actionable_item_ids,
            current.scanned_at_epoch_secs,
            current.duration_ms,
        );
        self.store_smart_care_report(&updated);
        Ok(Some(updated))
    }

    /// 汇总更新后的五维卡片指标并重新计算综合健康评分与智能建议列表。
    fn rebuild_smart_care_totals(
        &self,
        cards: Vec<SmartCareCard>,
        cleanup_report: Option<omm_domain::CleanupScanReport>,
        safe_actionable_item_ids: Vec<String>,
        scanned_at_epoch_secs: i64,
        duration_ms: u64,
    ) -> SmartCareReport {
        let clean_reclaim = card_reclaimable(&cards, SmartCareDimension::Clean);
        let declutter_reclaim = card_reclaimable(&cards, SmartCareDimension::Declutter);
        let total_reclaimable_bytes = clean_reclaim.0.saturating_add(declutter_reclaim.0);
        let safe_reclaimable_bytes = clean_reclaim.1.saturating_add(declutter_reclaim.1);
        let update_issues = card_issue_count(&cards, SmartCareDimension::Update);
        let declutter_issues = card_issue_count(&cards, SmartCareDimension::Declutter);
        let total_issue_count = cards
            .iter()
            .fold(0u32, |acc, card| acc.saturating_add(card.issue_count));
        let has_perm_warnings = cleanup_report
            .as_ref()
            .is_some_and(report_has_permission_warnings);
        let signals = collect_engine_health_signals(
            self,
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            update_issues,
            declutter_issues,
            has_perm_warnings,
        );

        SmartCareReport {
            cards,
            health_score: compute_health_score_from_signals(&signals),
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            total_issue_count,
            safe_actionable_item_ids,
            cleanup_report,
            recommendations: build_recommendations(&signals),
            scanned_at_epoch_secs,
            duration_ms,
        }
    }

    /// 若安全防护维度处于启用态则基于当前恶意软件缓存与活跃实时告警重建实时卡片。
    fn rebuild_protect_card_if_enabled(&self, cards: &[SmartCareCard]) -> Option<SmartCareCard> {
        if !card_is_enabled(cards, SmartCareDimension::Protect) {
            return None;
        }
        let overview = self.malware_status().ok()?;
        let live_scan = self.last_malware_scan_report();
        let active_realtime_alerts = self.active_realtime_alerts_for_scoring();
        let outcome = ProtectCheckOutcome {
            overview,
            live_scan,
            active_realtime_alerts,
            scan_error: None,
        };
        Some(build_live_protect_card(&outcome))
    }
}

/// 在用户完成若干应用升级后即时扣减智能养护更新卡片上的待更新计数。
fn rebuild_update_card_after_resolution(
    cards: &[SmartCareCard],
    resolved_update_count: u32,
) -> Option<SmartCareCard> {
    if resolved_update_count == 0 || !card_is_enabled(cards, SmartCareDimension::Update) {
        return None;
    }
    let existing = cards
        .iter()
        .find(|card| card.dimension == SmartCareDimension::Update)?;
    if existing.status == SmartCareDimensionStatus::Unavailable {
        return None;
    }
    let remaining = existing.issue_count.saturating_sub(resolved_update_count);
    let outcome = UpdateCheckOutcome {
        installed_count: 0,
        outdated_count: remaining,
        unavailable_reason: None,
    };
    let mut rebuilt = build_update_card(true, &outcome);
    if remaining == 0 {
        rebuilt.detail = "已同步最新应用更新状态，当前未检测到待更新软件包。".to_string();
    } else {
        rebuilt.detail = format!("已同步最新应用状态，仍有 {remaining} 项可前往应用管理更新。");
    }
    Some(rebuilt)
}

/// 读取指定维度卡片的总可回收与安全可回收字节数。
fn card_reclaimable(cards: &[SmartCareCard], dimension: SmartCareDimension) -> (u64, u64) {
    cards
        .iter()
        .find(|card| card.dimension == dimension)
        .map(|card| (card.reclaimable_bytes, card.safe_reclaimable_bytes))
        .unwrap_or((0, 0))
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
        malware_threat_count: engine.effective_malware_threat_count(),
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
            let effective = !is_read_only_activity_action(&event.action)
                && matches!(
                    event.status,
                    ActivityStatus::Succeeded | ActivityStatus::Partial
                )
                && (event.item_count > 0 || event.reclaimed_bytes > 0);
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

/// 判断历史活动动作标识是否属于严格只读扫描或状态巡检（绝不可重置清理养护间隔）。
fn is_read_only_activity_action(action: &str) -> bool {
    let normalized = action.trim().to_ascii_lowercase();
    normalized == "scheduled_smart_care_scan"
        || normalized.starts_with("scheduled_")
        || normalized.ends_with("_scan")
        || normalized.ends_with("_check")
}

/// 判断指定维度卡片在当前智能养护报告中是否处于启用态。
pub(crate) fn card_is_enabled(
    cards: &[omm_domain::SmartCareCard],
    dimension: SmartCareDimension,
) -> bool {
    cards
        .iter()
        .find(|card| card.dimension == dimension)
        .is_none_or(|card| card.status != SmartCareDimensionStatus::Skipped)
}

/// 读取指定维度卡片在当前报告中的问题计数。
pub(crate) fn card_issue_count(
    cards: &[omm_domain::SmartCareCard],
    dimension: SmartCareDimension,
) -> u32 {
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

/// 判断单条杂乱清理项是否命中任意 Clutter 作用域忽略规则。
pub(crate) fn item_matches_clutter_rules(
    item: &omm_domain::CleanupItem,
    rules: &[omm_domain::IgnoreRule],
) -> bool {
    let canonical = std::fs::canonicalize(&item.target_path)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| item.target_path.clone());
    rules.iter().any(|rule| {
        rule.matches(omm_domain::IgnoreScope::Clutter, &item.id)
            || (!item.resource_id.is_empty()
                && rule.matches(omm_domain::IgnoreScope::Clutter, &item.resource_id))
            || rule.matches(omm_domain::IgnoreScope::Clutter, &item.target_path)
            || rule.matches(omm_domain::IgnoreScope::Clutter, &canonical)
    })
}
