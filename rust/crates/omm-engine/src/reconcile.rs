//! 提供跨模块文件移除缓存对账、智能养护多维实时刷新与失效协同编排。

use std::collections::HashSet;
use std::path::Path;

use omm_cleanup::prune_report_by_ids_and_paths;
use omm_domain::{
    CleanupActionKind, DomainError, SmartCareCard, SmartCareDimension, SmartCareDimensionStatus,
    SmartCareReport,
};

use crate::OhMyMacEngine;
use crate::maintenance::build_live_speed_up_card;
use crate::smart_care::SNAPSHOT_KEY_OUTDATED_CACHE;
use crate::smart_care_cards::{
    UpdateCheckOutcome, build_clean_card, build_declutter_card, build_update_card,
    partition_cleanup_report, report_has_permission_warnings,
};
use crate::smart_care_protect::{ProtectCheckOutcome, build_live_protect_card};
use crate::smart_care_prune::{card_is_enabled, card_issue_count, collect_engine_health_signals};
use crate::smart_care_score::{build_recommendations, compute_health_score_from_signals};

const PRIVACY_SENSITIVE_SUBSTRINGS: [&str; 6] = [
    // 命中浏览器缓存或最近记录路径时触发隐私扫描缓存失效的目录特征集合
    "/library/caches/",
    "/library/application support/google/chrome",
    "/library/application support/microsoft edge",
    "/library/application support/firefox",
    "/library/safari/",
    "com.apple.sharedfilelist",
];

impl OhMyMacEngine {
    /// 按条目标识、规范路径与废纸篓清空信号统一裁剪跨模块引擎缓存并重算智能养护状态。
    pub fn reconcile_removed_paths(
        &self,
        removed_ids: Vec<String>,
        removed_paths: Vec<String>,
        trash_emptied: bool,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        let mut id_set: HashSet<String> = removed_ids
            .into_iter()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();
        let path_set: HashSet<String> = removed_paths
            .into_iter()
            .map(|raw| normalize_reconcile_path(&raw))
            .filter(|path| !path.is_empty())
            .collect();

        if trash_emptied {
            self.collect_cached_trash_item_ids(&mut id_set);
        }

        if !id_set.is_empty() || !path_set.is_empty() {
            if let Some(pruned_deep) = self
                .cleanup
                .prune_cached_by_ids_and_paths(&id_set, &path_set)
            {
                self.persist_cleanup_snapshot(&pruned_deep);
            }
            if !path_set.is_empty() {
                self.prune_space_lens_session_silently(&path_set);
                self.prune_malware_for_removed_paths(&path_set);
                if touches_privacy_paths(&path_set) {
                    self.invalidate_privacy_scan_cache();
                }
            }
        }

        if trash_emptied || !path_set.is_empty() {
            self.invalidate_trash_metrics_cache();
        }

        self.prune_smart_care_by_ids_and_paths(&id_set, &path_set)
    }

    /// 结合最新恶意软件状态、系统维护记录与软件更新变更原地刷新智能养护卡片与健康评分。
    pub async fn sync_smart_care_live_dimensions(
        &self,
        invalidate_outdated_cache: bool,
        resolved_update_count: u32,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        if invalidate_outdated_cache {
            self.invalidate_outdated_software_cache();
        }
        let Some(current) = self.last_smart_care_report()? else {
            return Ok(None);
        };

        let protect_card = self.rebuild_protect_card_if_enabled(&current.cards);
        let speed_up_card = if card_is_enabled(&current.cards, SmartCareDimension::SpeedUp) {
            let overview = self.maintenance_overview().await;
            Some(build_live_speed_up_card(&overview))
        } else {
            None
        };
        let update_card =
            rebuild_update_card_after_resolution(&current.cards, resolved_update_count);

        let cards: Vec<SmartCareCard> = current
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
            current.cleanup_report,
            current.safe_actionable_item_ids,
            current.scanned_at_epoch_secs,
            current.duration_ms,
        );
        self.store_smart_care_report(&updated);
        Ok(Some(updated))
    }

    /// 删除持久化软件更新短期缓存，防止应用升级或卸载后智能养护在窗口期内误报过期。
    pub(crate) fn invalidate_outdated_software_cache(&self) {
        let _ = self
            .persistent_store
            .delete_scan_snapshot(SNAPSHOT_KEY_OUTDATED_CACHE);
    }

    /// 清除指标采样器中的废纸篓字节短期缓存以保证下次采样实时反映最新容量。
    pub(crate) fn invalidate_trash_metrics_cache(&self) {
        if let Ok(mut sampler) = self.metrics_sampler.lock() {
            sampler.invalidate_trash_cache();
        }
    }

    /// 在新增忽略规则后立即从深度清理与智能养护缓存中裁剪命中项并持久化更新。
    pub(crate) fn prune_caches_for_ignored_target(&self, raw_target: &str) {
        let trimmed = raw_target.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        if trimmed.starts_with('/') {
            paths.insert(normalize_reconcile_path(trimmed));
        } else {
            ids.insert(trimmed.to_string());
        }
        let _ = self.reconcile_removed_paths(
            ids.into_iter().collect(),
            paths.into_iter().collect(),
            false,
        );
    }

    /// 仅基于最新恶意软件缓存同步刷新智能养护中的安全防护卡片与健康评分。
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

    /// 按条目标识与规范路径剪枝最新智能养护报告的清理与杂乱维度并同步更新评分。
    pub(crate) fn prune_smart_care_by_ids_and_paths(
        &self,
        removed_ids: &HashSet<String>,
        removed_paths: &HashSet<String>,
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
        let protect_card = self.rebuild_protect_card_if_enabled(&current.cards);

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

    /// 若安全防护维度处于启用态则基于当前恶意软件缓存与隔离区状态重建实时卡片。
    fn rebuild_protect_card_if_enabled(&self, cards: &[SmartCareCard]) -> Option<SmartCareCard> {
        if !card_is_enabled(cards, SmartCareDimension::Protect) {
            return None;
        }
        let overview = self.malware_status().ok()?;
        let live_scan = self.last_malware_scan_report();
        let outcome = ProtectCheckOutcome {
            overview,
            live_scan,
            scan_error: None,
        };
        Some(build_live_protect_card(&outcome))
    }

    /// 收集当前深度清理与智能养护缓存中所有清空废纸篓动作条目的唯一标识。
    fn collect_cached_trash_item_ids(&self, id_set: &mut HashSet<String>) {
        if let Some(report) = self.cleanup.cached_report() {
            for item in report.items {
                if item.action == CleanupActionKind::EmptyTrashVolume {
                    id_set.insert(item.id);
                }
            }
        }
        if let Ok(Some(smart)) = self.last_smart_care_report()
            && let Some(cleanup) = smart.cleanup_report
        {
            for item in cleanup.items {
                if item.action == CleanupActionKind::EmptyTrashVolume {
                    id_set.insert(item.id);
                }
            }
        }
    }

    /// 静默从活跃空间透镜内存目录树中剪枝外部已删除路径，不重复写入空间透镜活动日志。
    fn prune_space_lens_session_silently(&self, removed_paths: &HashSet<String>) {
        let mut session_guard = self
            .space_lens_session
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(index) = session_guard.as_mut() else {
            return;
        };
        let mut expanded: Vec<String> = Vec::with_capacity(removed_paths.len() * 2);
        for path in removed_paths {
            expanded.push(path.clone());
            if path.starts_with("/tmp/") || path.starts_with("/var/") {
                expanded.push(format!("/private{path}"));
            }
        }
        let _ = index.prune_paths(&expanded);
    }

    /// 从缓存的恶意软件扫描报告与实时告警中移除已被外部清理掉的威胁文件路径。
    fn prune_malware_for_removed_paths(&self, removed_paths: &HashSet<String>) {
        let Some(mut report) = self.last_malware_scan_report() else {
            return;
        };
        let mut removed_threats: Vec<(String, String)> = Vec::new();
        report.threats.retain(|threat| {
            let matched = path_matches_any_removed(&threat.file_path, removed_paths);
            if matched {
                removed_threats.push((threat.file_path.clone(), threat.sha256_hex.clone()));
            }
            !matched
        });
        if removed_threats.is_empty() {
            return;
        }
        self.store_malware_scan_report(&report);
        for (path, sha) in removed_threats {
            let _ = self
                .persistent_store
                .mark_realtime_alerts_resolved_for_target(&path, &sha, false);
            self.clear_realtime_dedup_for_target(&path, &sha);
        }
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

/// 判断已移除路径集合中是否包含浏览器缓存或最近记录等隐私相关路径。
fn touches_privacy_paths(removed_paths: &HashSet<String>) -> bool {
    removed_paths.iter().any(|path| {
        let lower = path.to_ascii_lowercase();
        PRIVACY_SENSITIVE_SUBSTRINGS
            .iter()
            .any(|needle| lower.contains(needle))
    })
}

/// 判断候选文件路径是否与任一已移除路径相等或位于其子目录内。
fn path_matches_any_removed(candidate_raw: &str, removed_paths: &HashSet<String>) -> bool {
    let candidate = normalize_reconcile_path(candidate_raw);
    if candidate.is_empty() {
        return false;
    }
    removed_paths.iter().any(|removed| {
        candidate == *removed
            || (removed != "/"
                && candidate.starts_with(removed.as_str())
                && candidate.as_bytes().get(removed.len()) == Some(&b'/'))
    })
}

/// 标准化用于跨模块比对的绝对路径字符串并统一 `/private/var` 与 `/private/tmp` 前缀。
pub(crate) fn normalize_reconcile_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if !Path::new(trimmed).is_absolute() {
        return String::new();
    }
    let stripped = trimmed.trim_end_matches('/');
    let base = if stripped.is_empty() { "/" } else { stripped };
    if let Some(rest) = base.strip_prefix("/private/var/") {
        return format!("/var/{rest}");
    }
    if base == "/private/var" {
        return "/var".to_string();
    }
    if let Some(rest) = base.strip_prefix("/private/tmp/") {
        return format!("/tmp/{rest}");
    }
    if base == "/private/tmp" {
        return "/tmp".to_string();
    }
    base.to_string()
}
