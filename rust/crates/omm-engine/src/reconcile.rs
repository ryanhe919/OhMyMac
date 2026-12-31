//! 提供跨模块文件移除缓存对账、智能养护多维实时刷新与失效协同编排。

use std::collections::HashSet;

use omm_cleanup::prune_report_by_ids_and_paths;
use omm_domain::{
    CleanupActionKind, CleanupActionRequest, DomainError, SmartCareReport, expand_leading_tilde,
    is_declutter_category, normalize_reconcile_path,
};

use crate::OhMyMacEngine;
use crate::smart_care::SNAPSHOT_KEY_OUTDATED_CACHE;

const REALTIME_ALERT_RECONCILE_LIMIT: u32 = 500; // 路径移除对账时拉取活跃实时恶意告警的最大条数
const TIMEMACHINE_THIN_DEFAULT_ID: &str = "tm:thin:default"; // 瘦身全部 Time Machine 快照条目固定标识
const TIMEMACHINE_DELETE_PREFIX: &str = "tm:delete:"; // 单个 Time Machine 快照删除条目标识前缀

const PRIVACY_SENSITIVE_SUBSTRINGS: [&str; 10] = [
    // 命中浏览器缓存、Cookie 或最近记录路径时触发隐私扫描缓存失效的目录特征集合
    "/library/caches/",
    "/library/application support/google/chrome",
    "/library/application support/microsoft edge",
    "/library/application support/firefox",
    "/library/application support/arc",
    "/library/application support/bravesoftware",
    "/library/safari/",
    "/library/containers/com.apple.safari",
    "/library/cookies/",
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
        self.reconcile_removed_paths_internal(removed_ids, removed_paths, trash_emptied, true)
    }

    /// 在空间透镜内部已剪枝目录树后复用统一物理删除对账，跳过重复锁定空间透镜会话。
    pub(crate) fn reconcile_removed_paths_without_space_lens(
        &self,
        removed_ids: Vec<String>,
        removed_paths: Vec<String>,
        trash_emptied: bool,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        self.reconcile_removed_paths_internal(removed_ids, removed_paths, trash_emptied, false)
    }

    /// 针对 iCloud 本地物理副本驱逐裁剪深度清理、智能养护与空间透镜缓存，不误触发恶意软件或隐私失效。
    pub fn reconcile_evicted_cloud_paths(
        &self,
        evicted_paths: Vec<String>,
    ) -> Result<Option<SmartCareReport>, DomainError> {
        let path_set: HashSet<String> = evicted_paths
            .into_iter()
            .map(|raw| normalize_reconcile_path(&raw))
            .filter(|path| !path.is_empty())
            .collect();
        if path_set.is_empty() {
            return self.last_smart_care_report();
        }
        let empty_ids = HashSet::new();
        self.prune_cleanup_memory_and_persisted(&empty_ids, &path_set);
        self.prune_space_lens_session_silently(&path_set);
        self.prune_smart_care_cleanup_only(&empty_ids, &path_set)
    }

    /// 执行跨模块物理删除缓存对账的核心实现，按调用方控制是否同步剪枝空间透镜目录树。
    fn reconcile_removed_paths_internal(
        &self,
        removed_ids: Vec<String>,
        removed_paths: Vec<String>,
        trash_emptied: bool,
        prune_space_lens: bool,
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

        if trash_emptied && id_set.is_empty() && path_set.is_empty() {
            self.collect_cached_trash_item_ids(&mut id_set);
        }

        if !id_set.is_empty() || !path_set.is_empty() {
            self.prune_cleanup_memory_and_persisted(&id_set, &path_set);
            if !path_set.is_empty() {
                if prune_space_lens {
                    self.prune_space_lens_session_silently(&path_set);
                }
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

    /// 根据已成功的深度清理动作语义执行精确缓存对账，避免单卷废纸篓或应用瘦身误伤无关状态。
    pub(crate) fn reconcile_cleanup_action_outcome(&self, request: &CleanupActionRequest) {
        match request.action {
            CleanupActionKind::EmptyTrashVolume => {
                let mut ids = Vec::new();
                if !request.item_id.trim().is_empty() {
                    ids.push(request.item_id.clone());
                }
                self.collect_matching_volume_trash_ids(&request.target_path, &mut ids);
                let _ = self.reconcile_removed_paths(ids, Vec::new(), true);
            }
            CleanupActionKind::ThinUniversalBinary | CleanupActionKind::RemoveAppLanguages => {
                self.prune_cleanup_and_smart_care_for_ignored_target(&request.item_id);
                self.invalidate_software_security_for_bundle(&request.target_path);
                self.invalidate_outdated_software_cache();
                self.invalidate_space_lens_for_mutated_path(&request.target_path);
            }
            CleanupActionKind::TimeMachineThinSnapshots => {
                let ids = self.collect_timemachine_prune_ids(request);
                self.invalidate_purgeable_metrics_cache();
                let _ = self.reconcile_removed_paths(ids, Vec::new(), false);
            }
            _ => {
                let mut ids = vec![request.item_id.clone()];
                if !request.resource_id.trim().is_empty() && request.resource_id != request.item_id
                {
                    ids.push(request.resource_id.clone());
                }
                let _ = self.reconcile_removed_paths(ids, Vec::new(), false);
            }
        }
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

    /// 清除指标采样器中的可清除 APFS 空间短期缓存以保证快照瘦身后实时刷新。
    pub(crate) fn invalidate_purgeable_metrics_cache(&self) {
        if let Ok(mut sampler) = self.metrics_sampler.lock() {
            sampler.invalidate_purgeable_cache();
        }
    }

    /// 在新增忽略规则后仅裁剪深度清理与智能养护缓存，绝不触碰空间透镜、安全告警、隐私或废纸篓指标。
    pub(crate) fn prune_cleanup_and_smart_care_for_ignored_target(&self, raw_target: &str) {
        self.prune_cleanup_and_smart_care_for_ignored_targets(&[raw_target.to_string()]);
    }

    /// 批量裁剪深度清理内存/持久化报告与智能养护中的清理和杂乱条目，不产生任何物理删除副作用。
    pub(crate) fn prune_cleanup_and_smart_care_for_ignored_targets(&self, raw_targets: &[String]) {
        let (id_set, path_set) = partition_ignored_targets(raw_targets);
        if id_set.is_empty() && path_set.is_empty() {
            return;
        }
        self.prune_cleanup_memory_and_persisted(&id_set, &path_set);
        let _ = self.prune_smart_care_cleanup_only(&id_set, &path_set);
    }

    /// 仅从智能养护报告的杂乱整理维度中裁剪命中 Clutter 忽略规则的条目，不影响清理维度与深度清理快照。
    pub(crate) fn prune_smart_care_declutter_for_ignored_target(&self, raw_target: &str) {
        let (id_set, path_set) = partition_ignored_targets(&[raw_target.to_string()]);
        if id_set.is_empty() && path_set.is_empty() {
            return;
        }
        let Ok(Some(current)) = self.last_smart_care_report() else {
            return;
        };
        let Some(ref report) = current.cleanup_report else {
            return;
        };
        let matched_ids: HashSet<String> = report
            .items
            .iter()
            .filter(|item| is_declutter_category(item.category))
            .filter(|item| {
                id_set.contains(&item.id)
                    || (!item.resource_id.is_empty() && id_set.contains(&item.resource_id))
                    || path_matches_any_removed(&item.target_path, &path_set)
            })
            .map(|item| item.id.clone())
            .collect();
        if !matched_ids.is_empty() {
            let _ = self.prune_smart_care_cleanup_only(&matched_ids, &HashSet::new());
        }
    }

    /// 优先裁剪深度清理内存缓存；冷启动内存为空时回退加载 SQLite 快照裁剪并写回持久化表。
    fn prune_cleanup_memory_and_persisted(
        &self,
        id_set: &HashSet<String>,
        path_set: &HashSet<String>,
    ) {
        if id_set.is_empty() && path_set.is_empty() {
            return;
        }
        if let Some(pruned_deep) = self.cleanup.prune_cached_by_ids_and_paths(id_set, path_set) {
            self.persist_cleanup_snapshot(&pruned_deep);
            return;
        }
        if self.cleanup.cached_report().is_some() {
            return;
        }
        if let Ok(Some(persisted)) = self.load_persisted_cleanup_report()
            && let Some(pruned) = prune_report_by_ids_and_paths(&persisted, id_set, path_set)
        {
            self.persist_cleanup_snapshot(&pruned);
        }
    }

    /// 收集当前深度清理（含冷启动快照）与智能养护缓存中所有清空废纸篓动作条目的唯一标识。
    fn collect_cached_trash_item_ids(&self, id_set: &mut HashSet<String>) {
        if let Some(report) = self
            .cleanup
            .cached_report()
            .or_else(|| self.load_persisted_cleanup_report().ok().flatten())
        {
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

    /// 收集与指定单卷废纸篓路径匹配的清理条目标识，避免误清其他卷的废纸篓缓存项。
    fn collect_matching_volume_trash_ids(&self, target_path: &str, ids: &mut Vec<String>) {
        let target_norm = normalize_reconcile_path(target_path);
        if target_norm.is_empty() {
            return;
        }
        let reports = [
            self.cleanup
                .cached_report()
                .or_else(|| self.load_persisted_cleanup_report().ok().flatten()),
            self.last_smart_care_report()
                .ok()
                .flatten()
                .and_then(|smart| smart.cleanup_report),
        ];
        for report in reports.into_iter().flatten() {
            for item in report.items {
                if item.action == CleanupActionKind::EmptyTrashVolume
                    && normalize_reconcile_path(&item.target_path) == target_norm
                    && !ids.contains(&item.id)
                {
                    ids.push(item.id);
                }
            }
        }
    }

    /// 收集执行 Time Machine 本地快照瘦身或删除后应同步剪枝的快照条目标识列表。
    fn collect_timemachine_prune_ids(&self, request: &CleanupActionRequest) -> Vec<String> {
        let mut ids: HashSet<String> = HashSet::new();
        if !request.item_id.trim().is_empty() {
            ids.insert(request.item_id.clone());
        }
        if !request.resource_id.trim().is_empty() {
            ids.insert(request.resource_id.clone());
        }
        let single_delete = request.resource_id.starts_with(TIMEMACHINE_DELETE_PREFIX)
            || request.item_id.starts_with(TIMEMACHINE_DELETE_PREFIX);
        let reports = [
            self.cleanup
                .cached_report()
                .or_else(|| self.load_persisted_cleanup_report().ok().flatten()),
            self.last_smart_care_report()
                .ok()
                .flatten()
                .and_then(|smart| smart.cleanup_report),
        ];
        let mut remaining_deletes = 0usize;
        for report in reports.into_iter().flatten() {
            for item in report.items {
                if item.id.starts_with(TIMEMACHINE_DELETE_PREFIX) {
                    if !single_delete {
                        ids.insert(item.id);
                    } else if !ids.contains(&item.id) {
                        remaining_deletes += 1;
                    }
                }
            }
        }
        if !single_delete || remaining_deletes == 0 {
            ids.insert(TIMEMACHINE_THIN_DEFAULT_ID.to_string());
        }
        ids.into_iter().collect()
    }

    /// 当应用包在原地瘦身变更体积时失效包含该路径的活跃空间透镜会话以防展示过期字节数。
    fn invalidate_space_lens_for_mutated_path(&self, mutated_path: &str) {
        let mutated_norm = normalize_reconcile_path(mutated_path);
        let mut session_guard = self
            .space_lens_session
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let should_clear = session_guard.as_ref().is_some_and(|index| {
            let root_norm = normalize_reconcile_path(&index.summary().root_path);
            mutated_norm.is_empty()
                || root_norm.is_empty()
                || root_norm == "/"
                || mutated_norm == root_norm
                || mutated_norm.starts_with(&format!("{root_norm}/"))
                || root_norm.starts_with(&format!("{mutated_norm}/"))
        });
        if should_clear {
            *session_guard = None;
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

    /// 从缓存的恶意软件扫描报告与持久化实时告警及去重缓存中统一清除已被移除的威胁路径。
    fn prune_malware_for_removed_paths(&self, removed_paths: &HashSet<String>) {
        if let Some(mut report) = self.last_malware_scan_report() {
            let mut removed_threats: Vec<(String, String)> = Vec::new();
            report.threats.retain(|threat| {
                let matched = path_matches_any_removed(&threat.file_path, removed_paths);
                if matched {
                    removed_threats.push((threat.file_path.clone(), threat.sha256_hex.clone()));
                }
                !matched
            });
            if !removed_threats.is_empty() {
                self.store_malware_scan_report(&report);
                for (path, sha) in removed_threats {
                    self.resolve_realtime_alert_and_dedup_variants(&path, &sha);
                }
            }
        }

        if let Ok(active_alerts) = self
            .persistent_store
            .list_realtime_alerts(REALTIME_ALERT_RECONCILE_LIMIT, true)
        {
            for alert in active_alerts {
                if path_matches_any_removed(&alert.threat.file_path, removed_paths) {
                    self.resolve_realtime_alert_and_dedup_variants(
                        &alert.threat.file_path,
                        &alert.threat.sha256_hex,
                    );
                }
            }
        }

        let batch_paths: Vec<String> = removed_paths.iter().cloned().collect();
        let _ = self
            .persistent_store
            .mark_realtime_alerts_resolved_for_targets(&batch_paths, false);
        for path in &batch_paths {
            self.clear_realtime_dedup_for_target(path, "");
            if path.starts_with("/tmp/") || path.starts_with("/var/") {
                self.clear_realtime_dedup_for_target(&format!("/private{path}"), "");
            }
        }
    }

    /// 按原始路径与 `/private` 规范变体一并消解持久化实时告警并清理活跃去重冷却表。
    fn resolve_realtime_alert_and_dedup_variants(&self, raw_path: &str, sha256_hex: &str) {
        let mut variants = Vec::with_capacity(3);
        let trimmed = raw_path.trim();
        if !trimmed.is_empty() {
            variants.push(trimmed.to_string());
        }
        let norm = normalize_reconcile_path(trimmed);
        if !norm.is_empty() && !variants.iter().any(|v| v == &norm) {
            variants.push(norm.clone());
        }
        if norm.starts_with("/tmp/") || norm.starts_with("/var/") {
            let priv_variant = format!("/private{norm}");
            if !variants.iter().any(|v| v == &priv_variant) {
                variants.push(priv_variant);
            }
        }
        for variant in variants {
            let _ = self
                .persistent_store
                .mark_realtime_alerts_resolved_for_target(&variant, sha256_hex, false);
            self.clear_realtime_dedup_for_target(&variant, sha256_hex);
        }
    }
}

/// 将原始忽略目标列表展开 `~/` 并拆分为精确标识集合与规范绝对路径集合。
fn partition_ignored_targets(raw_targets: &[String]) -> (HashSet<String>, HashSet<String>) {
    let mut ids = HashSet::new();
    let mut paths = HashSet::new();
    for raw in raw_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_leading_tilde(trimmed);
        if expanded.starts_with('/') {
            let norm = normalize_reconcile_path(&expanded);
            if !norm.is_empty() && norm != "/" {
                paths.insert(norm);
            }
        } else {
            ids.insert(trimmed.to_string());
        }
    }
    (ids, paths)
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

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::{
        CategorySummary, CleanupCategory, CleanupItem, CleanupRiskLevel, CleanupScanReport,
    };

    /// 构造单条测试用深度清理条目。
    fn test_item(id: &str, path: &str, action: CleanupActionKind) -> CleanupItem {
        CleanupItem {
            id: id.to_string(),
            category: CleanupCategory::SystemAndAppCaches,
            subcategory: "Test".to_string(),
            title: id.to_string(),
            target_path: path.to_string(),
            resource_id: id.to_string(),
            size_bytes: 1_024,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::ReviewRequired,
            action,
            recommended_selected: false,
            reason: "fixture".to_string(),
            rebuild_hint: None,
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: Vec::new(),
        }
    }

    /// 验证隐私敏感路径包含 Arc、Brave、Safari 容器与 Cookies 目录。
    #[test]
    fn privacy_sensitive_substrings_cover_arc_brave_safari_container_and_cookies() {
        for sample in [
            "/Users/demo/Library/Application Support/Arc/User Data/Default/History",
            "/Users/demo/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cache",
            "/Users/demo/Library/Containers/com.apple.Safari/Data/Library/Caches/WebKit",
            "/Users/demo/Library/Cookies/Cookies.binarycookies",
        ] {
            let mut set = HashSet::new();
            set.insert(sample.to_string());
            assert!(
                touches_privacy_paths(&set),
                "expected privacy invalidation for {sample}"
            );
        }
    }

    /// 验证 TimeMachine 瘦身同步清除全部 `tm:delete:*` 快照项，且 Homebrew 缓存清理剪枝缓存条目。
    #[test]
    fn timemachine_thin_and_homebrew_cleanup_reconcile_prune_matching_items()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;
        let report = CleanupScanReport {
            items: vec![
                test_item(
                    "tm:thin:default",
                    "timemachine://thin/default",
                    CleanupActionKind::TimeMachineThinSnapshots,
                ),
                test_item(
                    "tm:delete:2026-04-01-100000",
                    "timemachine://snapshot/2026-04-01-100000",
                    CleanupActionKind::TimeMachineThinSnapshots,
                ),
                test_item(
                    "tm:delete:2026-04-02-100000",
                    "timemachine://snapshot/2026-04-02-100000",
                    CleanupActionKind::TimeMachineThinSnapshots,
                ),
                test_item(
                    "devcache:homebrew_cache",
                    "/Users/demo/Library/Caches/Homebrew",
                    CleanupActionKind::MoveToTrash,
                ),
            ],
            category_summaries: CleanupCategory::all()
                .into_iter()
                .map(|category| CategorySummary {
                    category,
                    item_count: 0,
                    reclaimable_bytes: 0,
                    protected_count: 0,
                    status_note: None,
                })
                .collect(),
            total_reclaimable_bytes: 4_096,
            safe_reclaimable_bytes: 0,
            scanned_project_roots: Vec::new(),
            scanned_directories: Vec::new(),
            docker_runtime: None,
            docker_available: false,
            warnings: Vec::new(),
            duration_ms: 1,
        };
        engine.persist_cleanup_snapshot(&report);

        engine.reconcile_cleanup_action_outcome(&CleanupActionRequest {
            item_id: "tm:thin:default".to_string(),
            action: CleanupActionKind::TimeMachineThinSnapshots,
            resource_id: "tm:thin:default".to_string(),
            target_path: "timemachine://thin/default".to_string(),
        });
        let after_tm = engine
            .load_persisted_cleanup_report()?
            .ok_or("expected persisted cleanup report after tm thin")?;
        assert_eq!(after_tm.items.len(), 1);
        assert_eq!(after_tm.items[0].id, "devcache:homebrew_cache");

        engine.reconcile_homebrew_cache_cleanup();
        let after_brew = engine
            .load_persisted_cleanup_report()?
            .ok_or("expected persisted cleanup report after brew cleanup")?;
        assert!(after_brew.items.is_empty());
        Ok(())
    }
}
