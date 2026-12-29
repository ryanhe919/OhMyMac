//! 封装核心引擎对 SQLite 操作历史、跨模块忽略清单、扫描快照与智能养护偏好的编排接口。

use std::collections::BTreeSet;

use omm_domain::{
    ActivityEvent, ActivityModule, ActivitySummary, CleanupConfig, CleanupScanReport, DomainError,
    IgnoreMatchKind, IgnoreRule, IgnoreScope, NewActivityEvent, NewIgnoreRule,
    SmartCarePreferences, SoftwareItem, infer_ignore_match_kind, normalize_ignore_target,
};

use crate::OhMyMacEngine;

pub(crate) const SNAPSHOT_KEY_SOFTWARE: &str = "software_inventory"; // 已安装软件扫描结果持久化缓存键名
const SNAPSHOT_KEY_DEEP_CLEANUP: &str = "deep_cleanup_report"; // 深度清理扫描报告持久化缓存键名

impl OhMyMacEngine {
    /// 写入一条新的用户操作历史记录。
    pub fn record_activity(&self, event: NewActivityEvent) -> Result<ActivityEvent, DomainError> {
        self.persistent_store.record_activity(event)
    }

    /// 按时间倒序分页读取操作历史记录。
    pub fn list_activities(
        &self,
        limit: u32,
        module: Option<ActivityModule>,
    ) -> Result<Vec<ActivityEvent>, DomainError> {
        self.persistent_store.list_activities(limit, module)
    }

    /// 获取全部历史操作的累计统计与分模块汇总。
    pub fn activity_summary(&self) -> Result<ActivitySummary, DomainError> {
        self.persistent_store.activity_summary()
    }

    /// 清空全部持久化操作历史记录并返回移除条数。
    pub fn clear_activities(&self) -> Result<u64, DomainError> {
        self.persistent_store.clear_activities()
    }

    /// 查询全部或指定作用域的持久化忽略规则列表。
    pub fn list_ignore_rules(
        &self,
        scope: Option<IgnoreScope>,
    ) -> Result<Vec<IgnoreRule>, DomainError> {
        self.persistent_store.list_ignore_rules(scope)
    }

    /// 新增或更新一条跨模块忽略规则，按作用域同步兼容配置、清理缓存与软件更新缓存。
    pub fn add_ignore_rule(&self, rule: NewIgnoreRule) -> Result<IgnoreRule, DomainError> {
        let saved = self.persistent_store.add_ignore_rule(rule)?;
        match saved.scope {
            IgnoreScope::Cleanup => {
                let _ = self.cleanup.add_ignored_path(saved.target.clone(), false);
                self.prune_cleanup_and_smart_care_for_ignored_target(&saved.target);
            }
            IgnoreScope::Global => {
                self.prune_cleanup_and_smart_care_for_ignored_target(&saved.target);
            }
            IgnoreScope::Clutter => {
                self.prune_smart_care_declutter_for_ignored_target(&saved.target);
            }
            _ => {}
        }
        if matches!(saved.scope, IgnoreScope::Global | IgnoreScope::Applications) {
            self.invalidate_outdated_software_cache();
        }
        Ok(saved)
    }

    /// 按唯一标识删除指定忽略规则，在无其他规则覆盖时清理兼容配置并对称失效软件更新缓存。
    pub fn remove_ignore_rule(&self, id: &str) -> Result<bool, DomainError> {
        let existing_rule = self
            .persistent_store
            .list_ignore_rules(None)
            .ok()
            .and_then(|rules| rules.into_iter().find(|rule| rule.id == id));

        let removed = self.persistent_store.remove_ignore_rule(id)?;
        if removed && let Some(rule) = existing_rule {
            if matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Cleanup) {
                let target_canon = canonical_ignore_target(rule.match_kind, &rule.target);
                let remaining = self
                    .persistent_store
                    .list_ignore_rules(None)
                    .unwrap_or_default();
                let still_covered = remaining.iter().any(|other| {
                    matches!(other.scope, IgnoreScope::Global | IgnoreScope::Cleanup)
                        && (canonical_ignore_target(other.match_kind, &other.target)
                            == target_canon
                            || other.matches(IgnoreScope::Cleanup, &target_canon))
                });
                if !still_covered {
                    let mut cfg = self.cleanup.config();
                    let before_len = cfg.ignored_paths.len();
                    cfg.ignored_paths.retain(|entry| {
                        canonical_ignore_target(infer_ignore_match_kind(entry), entry)
                            != target_canon
                    });
                    if cfg.ignored_paths.len() != before_len {
                        let _ = self.cleanup.update_config(cfg, true);
                    }
                }
            }
            if matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Applications) {
                self.invalidate_outdated_software_cache();
            }
        }
        Ok(removed)
    }

    /// 判断候选路径或标识在指定作用域下是否被任意全局或模块忽略规则命中。
    pub fn is_ignored(&self, scope: IgnoreScope, candidate: &str) -> Result<bool, DomainError> {
        self.persistent_store.is_ignored(scope, candidate)
    }

    /// 读取持久化的智能养护扫描范围与深度偏好配置。
    pub fn smart_care_preferences(&self) -> Result<SmartCarePreferences, DomainError> {
        self.persistent_store.load_smart_care_preferences()
    }

    /// 保存更新后的智能养护扫描范围与深度偏好配置。
    pub fn save_smart_care_preferences(
        &self,
        prefs: SmartCarePreferences,
    ) -> Result<SmartCarePreferences, DomainError> {
        self.persistent_store.save_smart_care_preferences(prefs)
    }

    /// 从持久化快照缓存中读取最近一次已安装软件扫描结果。
    pub fn load_persisted_software_snapshot(
        &self,
    ) -> Result<Option<Vec<SoftwareItem>>, DomainError> {
        self.persistent_store
            .load_snapshot_value(SNAPSHOT_KEY_SOFTWARE)
    }

    /// 从持久化快照缓存中读取最近一次深度清理扫描报告。
    pub fn load_persisted_cleanup_report(&self) -> Result<Option<CleanupScanReport>, DomainError> {
        self.persistent_store
            .load_snapshot_value(SNAPSHOT_KEY_DEEP_CLEANUP)
    }

    /// 将最新已安装软件扫描结果异步落盘至快照缓存表。
    pub(crate) fn persist_software_snapshot(&self, items: &[SoftwareItem]) {
        if let Err(err) = self
            .persistent_store
            .save_snapshot_value(SNAPSHOT_KEY_SOFTWARE, &items)
        {
            tracing::warn!(error = %err, "failed to persist software inventory snapshot");
        }
    }

    /// 将最新深度清理扫描报告落盘至快照缓存表。
    pub(crate) fn persist_cleanup_snapshot(&self, report: &CleanupScanReport) {
        if let Err(err) = self
            .persistent_store
            .save_snapshot_value(SNAPSHOT_KEY_DEEP_CLEANUP, report)
        {
            tracing::warn!(error = %err, "failed to persist deep cleanup snapshot");
        }
    }

    /// 将旧版深度清理配置中非全局覆盖的忽略路径幂等迁移至数据库忽略规则表。
    pub(crate) fn migrate_legacy_cleanup_ignores(&self) {
        let legacy = self.cleanup.config().ignored_paths;
        if legacy.is_empty() {
            return;
        }
        let global_targets = self.collect_scope_targets(IgnoreScope::Global);
        let filtered: Vec<String> = legacy
            .into_iter()
            .filter(|raw| {
                let norm = canonical_ignore_target(infer_ignore_match_kind(raw), raw);
                !global_targets.contains(&norm)
            })
            .collect();
        if filtered.is_empty() {
            return;
        }
        if let Err(err) = self
            .persistent_store
            .migrate_legacy_cleanup_ignored_paths(&filtered)
        {
            tracing::warn!(error = %err, "failed to migrate legacy cleanup ignored paths");
        }
    }

    /// 将数据库中生效的全局与清理作用域忽略规则合并进深度清理配置副本。
    pub(crate) fn merge_persistent_ignores_into_cleanup(&self, config: &mut CleanupConfig) {
        self.merge_scopes_into_cleanup_config(config, false);
    }

    /// 将数据库中全局、清理与可选杂乱作用域的忽略规则规范化去重合并进清理配置副本。
    pub(crate) fn merge_scopes_into_cleanup_config(
        &self,
        config: &mut CleanupConfig,
        include_clutter: bool,
    ) {
        let Ok(rules) = self.persistent_store.list_ignore_rules(None) else {
            return;
        };
        let mut seen: BTreeSet<String> = config
            .ignored_paths
            .iter()
            .map(|item| canonical_ignore_target(infer_ignore_match_kind(item), item))
            .collect();

        for rule in rules {
            let matched_scope = matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Cleanup)
                || (include_clutter && rule.scope == IgnoreScope::Clutter);
            if !matched_scope {
                continue;
            }
            let canon = canonical_ignore_target(rule.match_kind, &rule.target);
            if seen.insert(canon.clone()) {
                config.ignored_paths.push(canon);
            }
        }
    }

    /// 从待持久化的清理配置中剥离仅归属全局作用域的忽略项，防止污染清理配置文件与清理作用域。
    pub(crate) fn strip_global_only_ignores_from_config(
        &self,
        mut config: CleanupConfig,
    ) -> CleanupConfig {
        let global_targets = self.collect_scope_targets(IgnoreScope::Global);
        let cleanup_targets = self.collect_scope_targets(IgnoreScope::Cleanup);
        config.ignored_paths.retain(|raw| {
            let norm = canonical_ignore_target(infer_ignore_match_kind(raw), raw);
            !global_targets.contains(&norm) || cleanup_targets.contains(&norm)
        });
        config
    }

    /// 差量同步深度清理配置中的忽略路径至清理作用域（绝不复制全局规则）并返回本次新增条目。
    pub(crate) fn sync_cleanup_ignores_to_storage(
        &self,
        previous: &[String],
        next: &[String],
    ) -> Vec<String> {
        let prev_set = normalize_ignore_entries(previous);
        let next_set = normalize_ignore_entries(next);
        let global_targets = self.collect_scope_targets(IgnoreScope::Global);
        let cleanup_targets = self.collect_scope_targets(IgnoreScope::Cleanup);

        for norm in prev_set.difference(&next_set) {
            if cleanup_targets.contains(norm) {
                let _ = self
                    .persistent_store
                    .remove_ignore_rule_by_target(IgnoreScope::Cleanup, norm);
            }
        }

        for target in &next_set {
            if global_targets.contains(target) || cleanup_targets.contains(target) {
                continue;
            }
            let match_kind = infer_ignore_match_kind(target);
            let _ = self.persistent_store.add_ignore_rule(NewIgnoreRule {
                scope: IgnoreScope::Cleanup,
                match_kind,
                target: target.clone(),
                note: None,
            });
        }

        next_set.difference(&prev_set).cloned().collect()
    }

    /// 将单条清理路径写入数据库清理作用域忽略规则（若已被全局规则覆盖则跳过重复写入）。
    pub(crate) fn persist_single_cleanup_ignore(&self, path_or_id: &str) {
        let match_kind: IgnoreMatchKind = infer_ignore_match_kind(path_or_id);
        let norm = canonical_ignore_target(match_kind, path_or_id);
        if self
            .collect_scope_targets(IgnoreScope::Global)
            .contains(&norm)
        {
            return;
        }
        let _ = self.persistent_store.add_ignore_rule(NewIgnoreRule {
            scope: IgnoreScope::Cleanup,
            match_kind,
            target: norm,
            note: None,
        });
    }

    /// 收集指定作用域下全部持久化忽略规则的规范化目标集合。
    fn collect_scope_targets(&self, scope: IgnoreScope) -> BTreeSet<String> {
        self.persistent_store
            .list_ignore_rules(Some(scope))
            .unwrap_or_default()
            .into_iter()
            .map(|rule| canonical_ignore_target(rule.match_kind, &rule.target))
            .collect()
    }
}

/// 将忽略规则目标按统一匹配规范归一化为可稳定比对的规范字符串。
fn canonical_ignore_target(match_kind: IgnoreMatchKind, raw: &str) -> String {
    normalize_ignore_target(match_kind, raw)
        .unwrap_or_else(|_| raw.trim().trim_end_matches('/').to_string())
}

/// 将原始忽略项列表规范化去重为有序目标集合。
fn normalize_ignore_entries(entries: &[String]) -> BTreeSet<String> {
    entries
        .iter()
        .filter_map(|raw| {
            let kind = infer_ignore_match_kind(raw);
            normalize_ignore_target(kind, raw).ok()
        })
        .collect()
}
