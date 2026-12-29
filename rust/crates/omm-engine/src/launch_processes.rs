//! 编排全机登录与后台项扫描、实时进程采样以及带活动历史落盘与告警联动的进程终止。

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, GlobalStartupInventory, HealthAlertKind,
    NewActivityEvent, ProcessActionResult, ProcessSignalKind, ProcessSnapshot,
};
use omm_storage::MAX_HEALTH_ALERTS;

use crate::OhMyMacEngine;

impl OhMyMacEngine {
    /// 异步扫描全机登录项、后台启动代理、守护进程与 BTM 列表并关联单次进程指标。
    pub async fn scan_global_startup_items(&self) -> GlobalStartupInventory {
        omm_maintenance::scan_global_startup_items_async().await
    }

    /// 异步采集当前全机活跃进程快照及高 CPU 与高内存负载统计。
    pub async fn sample_running_processes(&self) -> Result<ProcessSnapshot, DomainError> {
        omm_maintenance::sample_running_processes_async().await
    }

    /// 在不可绕过系统保护护栏与预期身份防复用复验后发送终止信号，并同步清理对应无响应应用告警。
    pub async fn terminate_process(
        &self,
        pid: u32,
        signal: ProcessSignalKind,
        expected_name: Option<String>,
        expected_executable_path: Option<String>,
    ) -> Result<ProcessActionResult, DomainError> {
        let result = match omm_maintenance::terminate_process(
            pid,
            signal,
            expected_name.as_deref(),
            expected_executable_path.as_deref(),
        )
        .await
        {
            Ok(result) => result,
            Err(err) => {
                if is_process_exited_error(&err) {
                    self.acknowledge_hung_app_alerts_for_pid(pid, None);
                } else if is_process_reused_error(&err) {
                    self.acknowledge_hung_app_alerts_for_pid(pid, expected_name.as_deref());
                }
                return Err(err);
            }
        };
        let action_title = match signal {
            ProcessSignalKind::GracefulTerminate => {
                format!("优雅退出进程 {} (PID {})", result.process_name, result.pid)
            }
            ProcessSignalKind::ForceKill => {
                format!("强制终止进程 {} (PID {})", result.process_name, result.pid)
            }
        };
        let event = NewActivityEvent {
            module: ActivityModule::Performance,
            action: "terminate_process".to_string(),
            title: action_title,
            detail: Some(result.message.clone()),
            reclaimed_bytes: 0,
            item_count: 1,
            status: if result.succeeded {
                ActivityStatus::Succeeded
            } else {
                ActivityStatus::Failed
            },
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist process termination activity");
        }
        if result.succeeded {
            self.acknowledge_hung_app_alerts_for_pid(result.pid, None);
        }
        Ok(result)
    }

    /// 确认持久化告警表中匹配指定进程编号及可选进程名的活跃无响应应用告警。
    fn acknowledge_hung_app_alerts_for_pid(&self, pid: u32, expected_name: Option<&str>) {
        let Ok(active_alerts) = self
            .persistent_store
            .list_health_alerts(MAX_HEALTH_ALERTS as u32, true)
        else {
            return;
        };
        let prefix = format!("hung:{pid}:");
        let name_filter = expected_name.map(str::trim).filter(|s| !s.is_empty());
        for alert in active_alerts {
            if alert.kind != HealthAlertKind::HungApplication {
                continue;
            }
            let Some(alert_name) = alert.subject_key.strip_prefix(&prefix) else {
                continue;
            };
            let matches = name_filter.is_none_or(|exp| alert_name.eq_ignore_ascii_case(exp));
            if matches {
                let _ = self.persistent_store.acknowledge_health_alert(&alert.id);
            }
        }
    }
}

/// 判断进程终止错误是否表明目标进程在发送信号前已不存在或已退出。
fn is_process_exited_error(err: &DomainError) -> bool {
    matches!(err, DomainError::InvalidArgument(msg) if msg.contains("不存在或已退出"))
}

/// 判断进程终止错误是否表明目标 PID 已被操作系统复用于其他进程。
fn is_process_reused_error(err: &DomainError) -> bool {
    matches!(
        err,
        DomainError::InvalidArgument(msg) if msg.contains("身份已变化") || msg.contains("PID 复用")
    )
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use omm_domain::{
        BYTES_PER_DECIMAL_GB, CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel,
        CleanupScanReport, HealthAlertEvaluationInput, HungAppCandidate, MaintenanceRunReport,
        MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus, SmartCarePreferences,
    };

    use super::*;

    /// 向引擎注入指定无响应应用候选列表以生成持久化 `HungApplication` 活跃健康告警。
    fn seed_hung_alerts(
        engine: &OhMyMacEngine,
        apps: Vec<HungAppCandidate>,
        ts: i64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _ = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
            startup_disk_total_bytes: 500 * BYTES_PER_DECIMAL_GB,
            startup_disk_free_bytes: 250 * BYTES_PER_DECIMAL_GB,
            trash_total_bytes: 0,
            memory_used_percent: 40,
            hung_apps: apps,
            active_malware_alert_count: 0,
            now_epoch_secs: ts,
        })?;
        Ok(())
    }

    /// 构造带指定任务状态的 `FreeUpPurgeableSpace` 合成维护执行报告。
    fn sample_purgeable_report(status: MaintenanceTaskStatus) -> MaintenanceRunReport {
        let succeeded = u32::from(status == MaintenanceTaskStatus::Succeeded);
        let blocked = u32::from(status == MaintenanceTaskStatus::Blocked);
        MaintenanceRunReport {
            results: vec![MaintenanceTaskResult {
                task_id: MaintenanceTaskId::FreeUpPurgeableSpace,
                status,
                summary: "test".to_string(),
                detail: "test".to_string(),
                before_metric: None,
                after_metric: None,
                reclaimed_bytes: 0,
                duration_ms: 1,
                requires_admin_elevation: blocked > 0,
                logs: Vec::new(),
            }],
            succeeded_count: succeeded,
            failed_count: 0,
            blocked_count: blocked,
            total_reclaimed_bytes: 0,
            duration_ms: 1,
            completed_at_epoch_secs: 1_780_100_100,
        }
    }

    /// 构造用于验证 Time Machine 缓存剪枝的清理条目夹具。
    fn sample_tm_cleanup_item(id: &str, path: &str) -> CleanupItem {
        CleanupItem {
            id: id.to_string(),
            category: CleanupCategory::SystemAndAppCaches,
            subcategory: "Test".to_string(),
            title: id.to_string(),
            target_path: path.to_string(),
            resource_id: id.to_string(),
            size_bytes: 4096,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::ReviewRequired,
            action: CleanupActionKind::TimeMachineThinSnapshots,
            recommended_selected: false,
            reason: "test".to_string(),
            rebuild_hint: None,
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: Vec::new(),
        }
    }

    /// 验证进程终止成功或目标进程已提前退出时均立即确认对应无响应应用告警。
    #[tokio::test]
    async fn terminate_process_clears_hung_alert_on_success_and_exit()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;

        let mut live_kill = Command::new("/bin/sleep").arg("30").spawn()?;
        let kill_pid = live_kill.id();
        seed_hung_alerts(
            &engine,
            vec![HungAppCandidate {
                pid: kill_pid,
                name: "sleep".to_string(),
                bundle_id: None,
            }],
            1_780_100_000,
        )?;
        assert_eq!(engine.list_health_alerts(20, true)?.len(), 1);
        let outcome = engine
            .terminate_process(
                kill_pid,
                ProcessSignalKind::ForceKill,
                Some("sleep".to_string()),
                None,
            )
            .await?;
        let _ = live_kill.wait();
        assert!(outcome.succeeded);
        assert!(engine.list_health_alerts(20, true)?.is_empty());

        let mut exited_proc = Command::new("/usr/bin/true").spawn()?;
        let dead_pid = exited_proc.id();
        let _ = exited_proc.wait();
        seed_hung_alerts(
            &engine,
            vec![HungAppCandidate {
                pid: dead_pid,
                name: "ExitedDemo".to_string(),
                bundle_id: None,
            }],
            1_780_100_010,
        )?;
        assert_eq!(engine.list_health_alerts(20, true)?.len(), 1);
        let exited_res = engine
            .terminate_process(
                dead_pid,
                ProcessSignalKind::ForceKill,
                Some("ExitedDemo".to_string()),
                None,
            )
            .await;
        assert!(exited_res.is_err());
        assert!(engine.list_health_alerts(20, true)?.is_empty());
        Ok(())
    }

    /// 验证检测到 PID 复用时仅确认旧进程名匹配告警，而受保护系统进程被拒时不误清告警。
    #[tokio::test]
    async fn terminate_process_clears_hung_alert_on_reuse_but_not_protected()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;

        let mut reused_proc = Command::new("/bin/sleep").arg("30").spawn()?;
        let reused_pid = reused_proc.id();
        seed_hung_alerts(
            &engine,
            vec![
                HungAppCandidate {
                    pid: reused_pid,
                    name: "OldFrozenApp".to_string(),
                    bundle_id: None,
                },
                HungAppCandidate {
                    pid: reused_pid,
                    name: "sleep".to_string(),
                    bundle_id: None,
                },
            ],
            1_780_100_020,
        )?;
        assert_eq!(engine.list_health_alerts(20, true)?.len(), 2);
        let reuse_err = engine
            .terminate_process(
                reused_pid,
                ProcessSignalKind::ForceKill,
                Some("OldFrozenApp".to_string()),
                None,
            )
            .await;
        let _ = reused_proc.kill();
        let _ = reused_proc.wait();
        assert!(reuse_err.is_err());
        let remaining = engine.list_health_alerts(20, true)?;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].subject_key, format!("hung:{reused_pid}:sleep"));

        seed_hung_alerts(
            &engine,
            vec![HungAppCandidate {
                pid: 1,
                name: "launchd".to_string(),
                bundle_id: None,
            }],
            1_780_100_030,
        )?;
        let protected_err = engine
            .terminate_process(
                1,
                ProcessSignalKind::ForceKill,
                Some("launchd".to_string()),
                None,
            )
            .await;
        assert!(protected_err.is_err());
        assert!(
            engine
                .list_health_alerts(20, true)?
                .iter()
                .any(|a| a.subject_key == "hung:1:launchd")
        );
        Ok(())
    }

    /// 验证 `FreeUpPurgeableSpace` 成功后维护对账会剪枝智能养护缓存中的 `tm:thin:default` 与 `tm:delete:*` 快照项。
    #[tokio::test]
    async fn free_up_purgeable_space_reconcile_prunes_cached_timemachine_items()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;
        let prefs = SmartCarePreferences {
            include_cleanup: true,
            include_protection: false,
            include_performance: false,
            include_updates: false,
            include_clutter: false,
            deep_scan_enabled: false,
        };
        let mut smart = engine
            .run_smart_care_scan(None, Some(prefs), |_| {})
            .await?;
        let mut cleanup = smart.cleanup_report.unwrap_or(CleanupScanReport {
            items: Vec::new(),
            category_summaries: Vec::new(),
            total_reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            scanned_project_roots: Vec::new(),
            scanned_directories: Vec::new(),
            docker_runtime: None,
            docker_available: false,
            warnings: Vec::new(),
            duration_ms: 1,
        });
        for (id, path) in [
            ("tm:thin:default", "timemachine://thin/default"),
            (
                "tm:delete:2026-12-24-213045",
                "timemachine://snapshot/2026-12-24-213045",
            ),
            ("keep:cache:1", "/tmp/keep-cache-item"),
        ] {
            cleanup.items.push(sample_tm_cleanup_item(id, path));
        }
        smart.cleanup_report = Some(cleanup);
        engine.store_smart_care_report(&smart);

        let blocked_report = sample_purgeable_report(MaintenanceTaskStatus::Blocked);
        engine.reconcile_post_maintenance_caches(&blocked_report);
        let after_blocked = engine
            .last_smart_care_report()?
            .and_then(|r| r.cleanup_report)
            .ok_or("missing smart cleanup report")?;
        assert!(
            after_blocked
                .items
                .iter()
                .any(|i| i.id == "tm:thin:default")
        );

        let ok_report = sample_purgeable_report(MaintenanceTaskStatus::Succeeded);
        engine.reconcile_post_maintenance_caches(&ok_report);
        let after_ok = engine
            .last_smart_care_report()?
            .and_then(|r| r.cleanup_report)
            .ok_or("missing smart cleanup report after ok")?;
        assert!(after_ok.items.iter().all(|i| i.id != "tm:thin:default"));
        assert!(
            after_ok
                .items
                .iter()
                .all(|i| !i.id.starts_with("tm:delete:"))
        );
        assert!(after_ok.items.iter().any(|i| i.id == "keep:cache:1"));
        Ok(())
    }
}
