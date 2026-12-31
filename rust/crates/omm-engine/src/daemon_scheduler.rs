//! 实现严格只读的定时计划任务调度与执行器，确保无人值守巡检永不删除或修改任何用户文件。

use omm_domain::{
    ActivityModule, ActivityStatus, CleanupCategory, CleanupConfig, DomainError, NewActivityEvent,
    ScheduleFrequency, ScheduledTaskKind, ScheduledTaskRule, ScheduledTaskRunResult,
    SmartCarePreferences,
};

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

impl OhMyMacEngine {
    /// 查询全部持久化只读定时计划任务规则（默认补齐两条关闭状态内置规则）。
    pub fn list_scheduled_task_rules(&self) -> Result<Vec<ScheduledTaskRule>, DomainError> {
        self.persistent_store.list_scheduled_task_rules()
    }

    /// 强制固化只读标志、在频率或偏好小时变化时重算下一次执行时间并持久化保存单条计划任务规则。
    pub fn save_scheduled_task_rule(
        &self,
        rule: ScheduledTaskRule,
    ) -> Result<ScheduledTaskRule, DomainError> {
        let mut sanitized = rule.sanitized();
        let previous = self
            .persistent_store
            .list_scheduled_task_rules()?
            .into_iter()
            .find(|existing| existing.kind == sanitized.kind);
        let schedule_changed = previous.as_ref().is_some_and(|existing| {
            existing.enabled != sanitized.enabled
                || existing.frequency != sanitized.frequency
                || existing.preferred_hour != sanitized.preferred_hour
        });
        let caller_set_next_run = sanitized.next_run_epoch_secs.is_some()
            && previous.as_ref().is_none_or(|existing| {
                existing.next_run_epoch_secs != sanitized.next_run_epoch_secs
            });

        if sanitized.enabled && sanitized.frequency != ScheduleFrequency::Off {
            if sanitized.next_run_epoch_secs.is_none() || (schedule_changed && !caller_set_next_run)
            {
                sanitized.next_run_epoch_secs =
                    sanitized.compute_next_run_epoch_secs(now_epoch_secs());
            }
        } else {
            sanitized.next_run_epoch_secs = None;
        }
        self.persistent_store.save_scheduled_task_rule(sanitized)
    }

    /// 按执行开始时间倒序查询持久化保存的定时计划任务执行历史。
    pub fn list_scheduled_task_runs(
        &self,
        limit: u32,
    ) -> Result<Vec<ScheduledTaskRunResult>, DomainError> {
        self.persistent_store.list_scheduled_task_runs(limit)
    }

    /// 筛选在指定 Unix 秒级时间戳已到期且处于启用状态的只读计划任务规则列表。
    pub fn due_scheduled_tasks(
        &self,
        now_secs: i64,
    ) -> Result<Vec<ScheduledTaskRule>, DomainError> {
        let rules = self.persistent_store.list_scheduled_task_rules()?;
        Ok(rules
            .into_iter()
            .filter(|rule| rule.is_due_at(now_secs))
            .collect())
    }

    /// 以严格只读模式执行单次定时计划任务并更新规则时间线、运行历史与操作审计事件。
    pub async fn execute_scheduled_task(
        &self,
        kind: ScheduledTaskKind,
        now_secs: i64,
    ) -> Result<ScheduledTaskRunResult, DomainError> {
        self.execute_scheduled_task_with_cleanup_config(kind, now_secs, None)
            .await
    }

    /// 使用可选沙盒清理配置以严格只读模式执行定时计划任务，供安全对抗测试隔离宿主机目录。
    pub async fn execute_scheduled_task_with_cleanup_config(
        &self,
        kind: ScheduledTaskKind,
        now_secs: i64,
        cleanup_config_override: Option<CleanupConfig>,
    ) -> Result<ScheduledTaskRunResult, DomainError> {
        let rules = self.persistent_store.list_scheduled_task_rules()?;
        let mut rule = rules
            .into_iter()
            .find(|r| r.kind == kind)
            .unwrap_or_else(|| default_rule_for_kind(kind))
            .sanitized();

        let explicit_clock = now_secs > 0;
        let started_at = resolve_timestamp(now_secs);
        let outcome = match kind {
            ScheduledTaskKind::SmartCareSilentScan => {
                self.run_read_only_smart_care_task(
                    &rule.id,
                    started_at,
                    explicit_clock,
                    cleanup_config_override,
                )
                .await
            }
            ScheduledTaskKind::MalwareRuleDbCheck => {
                self.run_read_only_malware_rule_check_task(&rule.id, started_at, explicit_clock)
            }
        };

        let result = match outcome {
            Ok(res) => res,
            Err(err) => {
                let finished_at = if explicit_clock {
                    started_at.saturating_add(1)
                } else {
                    resolve_timestamp(0).max(started_at)
                };
                let failed = ScheduledTaskRunResult {
                    rule_id: rule.id.clone(),
                    kind,
                    started_at_epoch_secs: started_at,
                    finished_at_epoch_secs: finished_at,
                    status: "failed".to_string(),
                    summary: format!("定时只读巡检失败，已退避 15 分钟重试：{err}"),
                    findings_count: 0,
                    reclaimable_bytes: 0,
                    files_deleted_count: 0,
                };
                let _ = self.persistent_store.record_scheduled_task_run(&failed);
                rule.last_run_status = Some("failed".to_string());
                rule.last_run_summary = Some(failed.summary.clone());
                rule.read_only_enforced = true;
                rule.next_run_epoch_secs = Some(finished_at.saturating_add(900));
                let _ = self.persistent_store.save_scheduled_task_rule(rule);
                return Err(err);
            }
        };

        let persisted_run = self.persistent_store.record_scheduled_task_run(&result)?;
        rule.last_run_epoch_secs = Some(persisted_run.finished_at_epoch_secs);
        rule.last_run_status = Some(persisted_run.status.clone());
        rule.last_run_summary = Some(persisted_run.summary.clone());
        rule.read_only_enforced = true;
        rule.next_run_epoch_secs = if explicit_clock {
            rule.compute_next_run_epoch_secs(persisted_run.finished_at_epoch_secs)
        } else {
            rule.compute_next_run_epoch_secs_local(persisted_run.finished_at_epoch_secs)
        };
        let _ = self.persistent_store.save_scheduled_task_rule(rule)?;
        Ok(persisted_run)
    }

    /// 顺序执行当前已到期的全部只读定时计划任务并返回逐项执行结果。
    pub async fn run_due_scheduled_tasks(
        &self,
        now_secs: i64,
    ) -> Result<Vec<ScheduledTaskRunResult>, DomainError> {
        let due = self.due_scheduled_tasks(now_secs)?;
        let mut results = Vec::with_capacity(due.len());
        for rule in due {
            let outcome = self.execute_scheduled_task(rule.kind, now_secs).await?;
            results.push(outcome);
        }
        Ok(results)
    }

    /// 以严格只读模式运行智能养护静默巡检，记录发现数与可回收估算字节且恒保证零删除。
    async fn run_read_only_smart_care_task(
        &self,
        rule_id: &str,
        started_at: i64,
        explicit_clock: bool,
        cleanup_config_override: Option<CleanupConfig>,
    ) -> Result<ScheduledTaskRunResult, DomainError> {
        let (prefs_override, effective_cleanup_cfg) =
            self.resolve_scheduled_smart_care_scope(cleanup_config_override);

        let report = self
            .run_smart_care_scan_with_cleanup_config(
                None,
                prefs_override,
                effective_cleanup_cfg,
                |_| {},
            )
            .await?;
        let finished_at = if explicit_clock {
            started_at
        } else {
            started_at.max(now_epoch_secs())
        };
        let summary = format!(
            "Read-only Smart Care scan completed: health score {}/100, {} finding(s), {} bytes reclaimable (0 files deleted).",
            report.health_score.score, report.total_issue_count, report.total_reclaimable_bytes
        );

        let _ = self.persistent_store.record_activity(NewActivityEvent {
            module: ActivityModule::SmartCare,
            action: "scheduled_smart_care_scan".to_string(),
            title: "Scheduled Smart Care Silent Scan (Read-Only)".to_string(),
            detail: Some(summary.clone()),
            reclaimed_bytes: 0,
            item_count: report.total_issue_count,
            status: ActivityStatus::Succeeded,
        });

        Ok(ScheduledTaskRunResult {
            rule_id: rule_id.to_string(),
            kind: ScheduledTaskKind::SmartCareSilentScan,
            started_at_epoch_secs: started_at,
            finished_at_epoch_secs: finished_at,
            status: "succeeded".to_string(),
            summary,
            findings_count: report.total_issue_count,
            reclaimable_bytes: report.total_reclaimable_bytes,
            files_deleted_count: 0,
        })
    }

    /// 以严格只读模式检查本地恶意软件特征库版本、隔离区与白名单摘要且恒保证零删除。
    fn run_read_only_malware_rule_check_task(
        &self,
        rule_id: &str,
        started_at: i64,
        explicit_clock: bool,
    ) -> Result<ScheduledTaskRunResult, DomainError> {
        let overview = self.malware_status()?;
        let finished_at = if explicit_clock {
            started_at
        } else {
            started_at.max(now_epoch_secs())
        };
        let total_signatures = overview
            .rule_db
            .rule_count
            .saturating_add(overview.rule_db.hash_count);
        let summary = format!(
            "Read-only malware rule check completed: DB v{} ({} rules, {} hashes), {} quarantined, {} whitelisted (0 files deleted).",
            overview.rule_db.version,
            overview.rule_db.rule_count,
            overview.rule_db.hash_count,
            overview.quarantine_count,
            overview.whitelist_count
        );

        let _ = self.persistent_store.record_activity(NewActivityEvent {
            module: ActivityModule::Protection,
            action: "scheduled_malware_rule_check".to_string(),
            title: "Scheduled Malware Rule DB Check (Read-Only)".to_string(),
            detail: Some(summary.clone()),
            reclaimed_bytes: 0,
            item_count: total_signatures,
            status: ActivityStatus::Succeeded,
        });

        Ok(ScheduledTaskRunResult {
            rule_id: rule_id.to_string(),
            kind: ScheduledTaskKind::MalwareRuleDbCheck,
            started_at_epoch_secs: started_at,
            finished_at_epoch_secs: finished_at,
            status: "succeeded".to_string(),
            summary,
            findings_count: overview.last_threat_count,
            reclaimable_bytes: 0,
            files_deleted_count: 0,
        })
    }

    /// 决定定时智能养护巡检的偏好与清理配置，在沙盒引擎中严格隔离宿主机用户目录。
    fn resolve_scheduled_smart_care_scope(
        &self,
        cleanup_config_override: Option<CleanupConfig>,
    ) -> (Option<SmartCarePreferences>, Option<CleanupConfig>) {
        if let Some(cfg) = cleanup_config_override {
            let prefs = SmartCarePreferences {
                include_cleanup: false,
                include_protection: false,
                include_performance: false,
                include_updates: false,
                include_clutter: true,
                deep_scan_enabled: false,
            };
            return (Some(prefs), Some(cfg));
        }
        if let Some(ref sandbox) = self.malware_sandbox {
            let scan_root = sandbox.root_dir().join("scheduled_scan");
            let _ = std::fs::create_dir_all(&scan_root);
            let cfg = CleanupConfig {
                stale_project_days: 30,
                project_roots: Vec::new(),
                auto_detect_project_roots: false,
                scan_directories: vec![scan_root.to_string_lossy().to_string()],
                duplicate_min_bytes: 1,
                large_file_min_bytes: 1_048_576,
                large_file_inactive_days: 0,
                docker_unused_days: 30,
                xcode_derived_data_days: 14,
                enabled_categories: vec![
                    CleanupCategory::DuplicateFiles,
                    CleanupCategory::OldInstallers,
                    CleanupCategory::LargeOldFiles,
                ],
                ignored_paths: Vec::new(),
                enable_binary_slimming: false,
                preserved_languages: Vec::new(),
            };
            let prefs = SmartCarePreferences {
                include_cleanup: false,
                include_protection: false,
                include_performance: false,
                include_updates: false,
                include_clutter: true,
                deep_scan_enabled: false,
            };
            return (Some(prefs), Some(cfg));
        }
        (None, None)
    }
}

/// 按任务类型构造默认关闭的只读定时计划任务规则。
fn default_rule_for_kind(kind: ScheduledTaskKind) -> ScheduledTaskRule {
    match kind {
        ScheduledTaskKind::SmartCareSilentScan => ScheduledTaskRule::default_smart_care(),
        ScheduledTaskKind::MalwareRuleDbCheck => ScheduledTaskRule::default_malware_rule_check(),
    }
}

/// 规整执行时间戳，若传入非正值则回退至当前系统 Unix 秒级时间。
fn resolve_timestamp(candidate: i64) -> i64 {
    if candidate > 0 {
        candidate
    } else {
        now_epoch_secs()
    }
}
