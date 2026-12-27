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

    /// 新增或更新一条跨模块忽略规则，并在清理作用域下同步兼容配置。
    pub fn add_ignore_rule(&self, rule: NewIgnoreRule) -> Result<IgnoreRule, DomainError> {
        let saved = self.persistent_store.add_ignore_rule(rule)?;
        if matches!(saved.scope, IgnoreScope::Global | IgnoreScope::Cleanup) {
            let _ = self.cleanup.add_ignored_path(saved.target.clone(), false);
            self.prune_caches_for_ignored_target(&saved.target);
        }
        if matches!(saved.scope, IgnoreScope::Global | IgnoreScope::Applications) {
            self.invalidate_outdated_software_cache();
        }
        Ok(saved)
    }

    /// 按唯一标识删除指定忽略规则并同步清理内存配置缓存。
    pub fn remove_ignore_rule(&self, id: &str) -> Result<bool, DomainError> {
        let existing_target = self
            .persistent_store
            .list_ignore_rules(None)
            .ok()
            .and_then(|rules| rules.into_iter().find(|rule| rule.id == id))
            .map(|rule| rule.target);

        let removed = self.persistent_store.remove_ignore_rule(id)?;
        if removed && let Some(target) = existing_target {
            let mut cfg = self.cleanup.config();
            let before_len = cfg.ignored_paths.len();
            cfg.ignored_paths
                .retain(|entry| entry.trim().trim_end_matches('/') != target);
            if cfg.ignored_paths.len() != before_len {
                let _ = self.cleanup.update_config(cfg, true);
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

    /// 将旧版深度清理配置中的忽略路径幂等迁移至数据库忽略规则表。
    pub(crate) fn migrate_legacy_cleanup_ignores(&self) {
        let legacy = self.cleanup.config().ignored_paths;
        if legacy.is_empty() {
            return;
        }
        if let Err(err) = self
            .persistent_store
            .migrate_legacy_cleanup_ignored_paths(&legacy)
        {
            tracing::warn!(error = %err, "failed to migrate legacy cleanup ignored paths");
        }
    }

    /// 将数据库中生效的全局与清理作用域忽略规则合并进深度清理配置副本。
    pub(crate) fn merge_persistent_ignores_into_cleanup(&self, config: &mut CleanupConfig) {
        let Ok(rules) = self.persistent_store.list_ignore_rules(None) else {
            return;
        };
        let mut seen: BTreeSet<String> = config
            .ignored_paths
            .iter()
            .map(|item| item.trim().trim_end_matches('/').to_string())
            .collect();

        for rule in rules {
            if !matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Cleanup) {
                continue;
            }
            if seen.insert(rule.target.clone()) {
                config.ignored_paths.push(rule.target);
            }
        }
    }

    /// 将深度清理配置中新增或移除的忽略路径同步至数据库清理作用域。
    pub(crate) fn sync_cleanup_ignores_to_storage(&self, previous: &[String], next: &[String]) {
        let next_set: BTreeSet<String> = next
            .iter()
            .filter_map(|raw| {
                let kind = infer_ignore_match_kind(raw);
                normalize_ignore_target(kind, raw).ok()
            })
            .collect();

        for raw in previous {
            let kind = infer_ignore_match_kind(raw);
            if let Ok(norm) = normalize_ignore_target(kind, raw)
                && !next_set.contains(&norm)
            {
                let _ = self
                    .persistent_store
                    .remove_ignore_rule_by_target(IgnoreScope::Cleanup, &norm);
            }
        }

        for target in next_set {
            let match_kind = infer_ignore_match_kind(&target);
            let _ = self.persistent_store.add_ignore_rule(NewIgnoreRule {
                scope: IgnoreScope::Cleanup,
                match_kind,
                target,
                note: None,
            });
        }
    }

    /// 将单条清理路径写入数据库清理作用域忽略规则。
    pub(crate) fn persist_single_cleanup_ignore(&self, path_or_id: &str) {
        let match_kind: IgnoreMatchKind = infer_ignore_match_kind(path_or_id);
        let _ = self.persistent_store.add_ignore_rule(NewIgnoreRule {
            scope: IgnoreScope::Cleanup,
            match_kind,
            target: path_or_id.to_string(),
            note: None,
        });
    }
}
