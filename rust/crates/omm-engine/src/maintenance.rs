//! 编排系统性能维护服务、取消守卫、操作历史落盘与智能养护加速卡片构造。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, MaintenanceLogEvent, MaintenanceOverview,
    MaintenanceRunReport, MaintenanceRunRequest, MaintenanceTaskId, MaintenanceTaskStatus,
    NewActivityEvent, OperationLogEvent, SmartCareCard, SmartCareDimension,
    SmartCareDimensionStatus,
};
use omm_maintenance::{MaintenanceCancelToken, MaintenanceElevationContext};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::askpass::{AskpassBridge, SudoAskpassCallback};
use crate::cancellation::CancellationSignal;
use crate::smart_care_prune::now_epoch_secs;
use crate::smart_care_score::format_memory_bytes_binary;

const RECENT_MAINTENANCE_DAYS: i64 = 14; // 认定系统维护仍处于近期有效窗口的天数阈值
const LOW_RAM_AVAILABLE_RATIO: f64 = 0.20; // 触发内存可用偏低维护提示的占比阈值
const SECS_PER_DAY: i64 = 86_400; // 每日秒数换算基准值
const ASKPASS_ATTEMPTS_PER_TASK: u32 = 3; // 单项可提权维护例程允许的最大密码交互次数

static MAINTENANCE_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 性能维护任务编号单调递增计数器

/// 在退出作用域时自动复位等待管理员密码输入标记的异常安全守卫。
struct AwaitingAskpassGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for AwaitingAskpassGuard {
    /// 复位等待密码输入标记以恢复子进程正常超时计时。
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// 封装批量维护执行期间的日志回调类型。
type MaintenanceLogFn = Arc<dyn Fn(MaintenanceLogEvent) + Send + Sync>;

/// 在作用域退出或任务被提前丢弃时自动注销取消令牌并终止桥接监听协程的守卫。
struct MaintenanceCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    bridge_task: JoinHandle<()>,
}

impl Drop for MaintenanceCancellationGuard<'_> {
    /// 清理引擎取消表登记并中止取消转发协程以防任务句柄泄漏。
    fn drop(&mut self) {
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

impl OhMyMacEngine {
    /// 异步采集系统性能维护任务目录、可选 Spotlight 卷、实时内存与上次维护时间概览。
    pub async fn maintenance_overview(&self) -> MaintenanceOverview {
        let last_run = self.last_performance_run_epoch_secs();
        self.maintenance.overview_async(last_run).await
    }

    /// 异步执行选定的系统维护任务集合，支持实时流式日志、取消控制与活动历史落盘。
    pub async fn run_maintenance_tasks<F>(
        &self,
        request: MaintenanceRunRequest,
        on_log: F,
    ) -> Result<MaintenanceRunReport, DomainError>
    where
        F: Fn(MaintenanceLogEvent) + Send + Sync + 'static,
    {
        self.run_maintenance_tasks_with_askpass(request, on_log, None)
            .await
    }

    /// 异步执行选定的系统维护任务集合，按需通过 Askpass 临时桥接服务完成管理员提权并记录活动历史。
    pub async fn run_maintenance_tasks_with_askpass<F>(
        &self,
        request: MaintenanceRunRequest,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<MaintenanceRunReport, DomainError>
    where
        F: Fn(MaintenanceLogEvent) + Send + Sync + 'static,
    {
        self.run_maintenance_tasks_with_elevation_options(request, on_log, askpass, None)
            .await
    }

    /// 支持注入可选测试用 sudo 二进制路径的系统维护批量执行内部入口。
    pub(crate) async fn run_maintenance_tasks_with_elevation_options<F>(
        &self,
        request: MaintenanceRunRequest,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
        sudo_bin_override: Option<PathBuf>,
    ) -> Result<MaintenanceRunReport, DomainError>
    where
        F: Fn(MaintenanceLogEvent) + Send + Sync + 'static,
    {
        if request.task_ids.is_empty() {
            return Err(DomainError::InvalidArgument(
                "at least one maintenance task must be specified".to_string(),
            ));
        }

        let op_id = request
            .operation_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(next_maintenance_operation_id);

        let cancel_signal = self.register_cancellation(&op_id);
        let cancel_token = MaintenanceCancelToken::new();
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_token = cancel_token.clone();
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_token.cancel();
        });
        let _guard = MaintenanceCancellationGuard {
            engine: self,
            operation_id: op_id.clone(),
            bridge_task,
        };

        let on_log_shared: MaintenanceLogFn = Arc::new(on_log);
        let active_task = Arc::new(Mutex::new(
            request
                .task_ids
                .iter()
                .copied()
                .find(|id| task_may_require_admin(*id))
                .unwrap_or(request.task_ids[0]),
        ));
        let (askpass_bridge, elevation) = prepare_maintenance_elevation(
            &op_id,
            &request.task_ids,
            askpass,
            &cancel_signal,
            &on_log_shared,
            &active_task,
        )?;
        let effective_elevation = MaintenanceElevationContext {
            sudo_bin: sudo_bin_override,
            ..elevation
        };

        let active_task_for_log = Arc::clone(&active_task);
        let log_for_runner = Arc::clone(&on_log_shared);
        let effective_request = MaintenanceRunRequest {
            task_ids: request.task_ids,
            target_volume: request.target_volume,
            operation_id: Some(op_id),
        };
        let report = self
            .maintenance
            .run_tasks_with_elevation(
                &effective_request,
                &effective_elevation,
                &cancel_token,
                move |event| {
                    if let Ok(mut guard) = active_task_for_log.lock() {
                        *guard = event.task_id;
                    }
                    log_for_runner(event);
                },
            )
            .await;

        drop(askpass_bridge);
        self.record_maintenance_activity(&report);
        self.reconcile_post_maintenance_caches(&report);
        let _ = self.sync_smart_care_live_dimensions(false, 0).await;
        Ok(report)
    }

    /// 在可清除空间释放成功后清空采样器缓存并剪枝缓存中的 Time Machine 本地快照项。
    pub(crate) fn reconcile_post_maintenance_caches(&self, report: &MaintenanceRunReport) {
        let thinned = report.results.iter().any(|item| {
            item.task_id == MaintenanceTaskId::FreeUpPurgeableSpace
                && item.status == MaintenanceTaskStatus::Succeeded
        });
        if !thinned {
            return;
        }
        if let Ok(mut sampler) = self.metrics_sampler.lock() {
            sampler.invalidate_purgeable_cache();
        }
        let is_tm = |s: &str| s == "tm:thin:default" || s.starts_with("tm:delete:");
        let tm_ids: Vec<String> = self
            .cleanup
            .cached_report()
            .into_iter()
            .flat_map(|r| r.items)
            .chain(
                self.last_smart_care_report()
                    .ok()
                    .flatten()
                    .and_then(|r| r.cleanup_report)
                    .into_iter()
                    .flat_map(|c| c.items),
            )
            .filter(|i| is_tm(&i.id) || is_tm(&i.resource_id))
            .map(|i| i.id)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        if !tm_ids.is_empty() {
            let _ = self.reconcile_removed_paths(tm_ids, Vec::new(), false);
        }
    }

    /// 查询持久化活动历史中最近一次成功或部分成功的系统维护例程时间戳（排除进程/启动项治理记录）。
    fn last_performance_run_epoch_secs(&self) -> Option<i64> {
        let events = self
            .list_activities(500, Some(ActivityModule::Performance))
            .ok()?;
        events
            .into_iter()
            .filter(|evt| {
                evt.action == "maintenance_run"
                    && matches!(
                        evt.status,
                        ActivityStatus::Succeeded | ActivityStatus::Partial
                    )
            })
            .map(|evt| evt.created_at_epoch_secs)
            .max()
    }

    /// 将批量性能维护执行结果持久化记录至操作历史数据库。
    fn record_maintenance_activity(&self, report: &MaintenanceRunReport) {
        let total = report.results.len() as u32;
        if total == 0 {
            return;
        }
        let cancelled_count = report
            .results
            .iter()
            .filter(|item| item.status == MaintenanceTaskStatus::Cancelled)
            .count() as u32;
        let has_partial = report
            .results
            .iter()
            .any(|item| item.status == MaintenanceTaskStatus::Partial);
        let cancelled_all = cancelled_count == total;
        let status = if cancelled_all {
            ActivityStatus::Cancelled
        } else if report.failed_count == 0
            && report.blocked_count == 0
            && cancelled_count == 0
            && !has_partial
        {
            ActivityStatus::Succeeded
        } else if report.succeeded_count > 0 {
            ActivityStatus::Partial
        } else {
            ActivityStatus::Failed
        };

        let detail = format!(
            "完成 {} 项，阻断 {} 项，取消 {} 项，失败 {} 项，耗时 {} ms",
            report.succeeded_count,
            report.blocked_count,
            cancelled_count,
            report.failed_count,
            report.duration_ms
        );
        let event = NewActivityEvent {
            module: ActivityModule::Performance,
            action: "maintenance_run".to_string(),
            title: format!("系统性能维护（{total} 项任务）"),
            detail: Some(detail),
            reclaimed_bytes: report.total_reclaimed_bytes,
            item_count: total,
            status,
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist performance maintenance activity");
        }
    }
}

/// 基于实时系统性能维护概览构造智能养护「性能优化」真实维度卡片。
pub(crate) fn build_live_speed_up_card(overview: &MaintenanceOverview) -> SmartCareCard {
    let now = now_epoch_secs();
    let recently_run = overview
        .last_run_epoch_secs
        .is_some_and(|ts| now.saturating_sub(ts) <= RECENT_MAINTENANCE_DAYS * SECS_PER_DAY);
    let ram_ratio = if overview.ram_total_bytes > 0 {
        (overview.ram_available_bytes as f64) / (overview.ram_total_bytes as f64)
    } else {
        1.0
    };
    let low_ram_pressure = overview.ram_total_bytes > 0 && ram_ratio < LOW_RAM_AVAILABLE_RATIO;
    let actionable = (!recently_run || low_ram_pressure) && overview.recommended_task_count > 0;

    let ram_note = if overview.ram_total_bytes > 0 {
        format!(
            "可用内存 {} / {}（约 {}%）",
            format_memory_bytes_binary(overview.ram_available_bytes),
            format_memory_bytes_binary(overview.ram_total_bytes),
            (ram_ratio.clamp(0.0, 1.0) * 100.0).round() as u32
        )
    } else {
        "实时内存指标暂不可用".to_string()
    };
    let recency_note = match overview.last_run_epoch_secs {
        Some(ts) => {
            let days = (now.saturating_sub(ts).max(0)) / SECS_PER_DAY;
            format!("最近维护：{days} 天前")
        }
        None => "尚未执行过系统维护".to_string(),
    };

    let (status, headline, issue_count) = if actionable {
        (
            SmartCareDimensionStatus::Actionable,
            format!("{} 项推荐安全维护待运行", overview.recommended_task_count),
            overview.recommended_task_count,
        )
    } else {
        (
            SmartCareDimensionStatus::Clean,
            "系统维护状态良好".to_string(),
            0,
        )
    };

    SmartCareCard {
        dimension: SmartCareDimension::SpeedUp,
        status,
        headline,
        detail: format!(
            "{ram_note}；{recency_note}；共提供 {} 项系统维护例程。",
            overview.tasks.len()
        ),
        reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        issue_count,
        safe_item_count: 0,
        target_section: SmartCareDimension::SpeedUp.target_section().to_string(),
    }
}

/// 判断单项维护任务在执行期间是否需要或可能触发管理员权限提升。
fn task_may_require_admin(task_id: MaintenanceTaskId) -> bool {
    matches!(
        task_id,
        MaintenanceTaskId::FreeUpRam
            | MaintenanceTaskId::FlushDnsCache
            | MaintenanceTaskId::ReindexSpotlight
            | MaintenanceTaskId::FreeUpPurgeableSpace
    )
}

/// 按待执行任务列表与可选密码回调按需启动 Askpass 临时桥接服务并构造提权上下文。
fn prepare_maintenance_elevation(
    operation_id: &str,
    task_ids: &[MaintenanceTaskId],
    askpass: Option<SudoAskpassCallback>,
    cancel_signal: &Arc<CancellationSignal>,
    on_log: &MaintenanceLogFn,
    active_task: &Arc<Mutex<MaintenanceTaskId>>,
) -> Result<(Option<AskpassBridge>, MaintenanceElevationContext), DomainError> {
    let elevatable_count = task_ids
        .iter()
        .filter(|id| task_may_require_admin(**id))
        .count() as u32;
    let Some(handler) = askpass else {
        return Ok((None, MaintenanceElevationContext::default()));
    };
    if elevatable_count == 0 {
        return Ok((None, MaintenanceElevationContext::default()));
    }

    let awaiting_askpass = Arc::new(AtomicBool::new(false));
    let awaiting_ref = Arc::clone(&awaiting_askpass);
    let wrapped_handler: SudoAskpassCallback = Arc::new(move |req| {
        awaiting_ref.store(true, Ordering::SeqCst);
        let _reset_guard = AwaitingAskpassGuard {
            flag: Arc::clone(&awaiting_ref),
        };
        handler(req)
    });

    let fallback_task = task_ids
        .iter()
        .copied()
        .find(|id| task_may_require_admin(*id))
        .unwrap_or(MaintenanceTaskId::FreeUpRam);
    let active_task_ref = Arc::clone(active_task);
    let log_sink = Arc::clone(on_log);
    let op_log_bridge: Arc<dyn Fn(OperationLogEvent) + Send + Sync> = Arc::new(move |evt| {
        let task_id = active_task_ref
            .lock()
            .map(|guard| *guard)
            .unwrap_or(fallback_task);
        log_sink(MaintenanceLogEvent {
            operation_id: evt.operation_id,
            task_id,
            stream: evt.stream,
            line: evt.line,
            timestamp_epoch_secs: now_epoch_secs(),
        });
    });

    let max_attempts = elevatable_count
        .saturating_mul(ASKPASS_ATTEMPTS_PER_TASK)
        .max(ASKPASS_ATTEMPTS_PER_TASK);
    let bridge = AskpassBridge::start_with_max_attempts(
        operation_id.to_string(),
        wrapped_handler,
        op_log_bridge,
        Arc::clone(cancel_signal),
        max_attempts,
    )?;
    let context = MaintenanceElevationContext {
        askpass_script: Some(bridge.script_path().to_path_buf()),
        awaiting_askpass: Some(awaiting_askpass),
        sudo_bin: None,
    };
    Ok((Some(bridge), context))
}

/// 生成进程内唯一且不会同秒碰撞的系统维护操作编号。
fn next_maintenance_operation_id() -> String {
    let seq = MAINTENANCE_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("maintenance:{}:{seq}", now_epoch_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证进程终止与启动项启停等性能治理事件不会污染系统维护最近运行时间及智能养护加速卡片。
    #[tokio::test]
    async fn process_and_startup_activities_do_not_corrupt_maintenance_last_run()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;
        assert_eq!(engine.last_performance_run_epoch_secs(), None);

        for action in [
            "terminate_process",
            "toggle_launch_item",
            "remove_startup_item",
        ] {
            let _ = engine.record_activity(NewActivityEvent {
                module: ActivityModule::Performance,
                action: action.to_string(),
                title: format!("governance {action}"),
                detail: None,
                reclaimed_bytes: 0,
                item_count: 1,
                status: ActivityStatus::Succeeded,
            })?;
        }

        let overview_before = engine.maintenance_overview().await;
        assert_eq!(overview_before.last_run_epoch_secs, None);
        let speed_up_card = build_live_speed_up_card(&overview_before);
        assert_eq!(speed_up_card.status, SmartCareDimensionStatus::Actionable);

        let saved_maint = engine.record_activity(NewActivityEvent {
            module: ActivityModule::Performance,
            action: "maintenance_run".to_string(),
            title: "系统性能维护（4 项任务）".to_string(),
            detail: None,
            reclaimed_bytes: 0,
            item_count: 4,
            status: ActivityStatus::Succeeded,
        })?;
        assert_eq!(
            engine.last_performance_run_epoch_secs(),
            Some(saved_maint.created_at_epoch_secs)
        );
        Ok(())
    }

    /// 生成用于单测验证 SUDO_ASKPASS 提权参数与密码校验的临时伪造 sudo 脚本。
    #[cfg(target_os = "macos")]
    fn write_fake_maintenance_sudo_script(
        dir: &std::path::Path,
        captured_args: &std::path::Path,
    ) -> std::io::Result<PathBuf> {
        use std::os::unix::fs::PermissionsExt;

        let fake_sudo = dir.join("fake-sudo.sh");
        let script = format!(
            "#!/bin/sh\n\
             [ -z \"$SUDO_ASKPASS\" ] && {{ echo 'sudo: a password is required' >&2; exit 1; }}\n\
             PW=\"$($SUDO_ASKPASS 'Password:')\"\n\
             [ -z \"$PW\" ] && {{ echo 'sudo: no password was provided' >&2; echo 'sudo: a password is required' >&2; exit 1; }}\n\
             [ \"$PW\" != 'maint-secret-77' ] && {{ echo 'sudo: 3 incorrect password attempts' >&2; exit 1; }}\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             exit 0\n",
            captured_args.display()
        );
        std::fs::write(&fake_sudo, script)?;
        std::fs::set_permissions(&fake_sudo, std::fs::Permissions::from_mode(0o700))?;
        Ok(fake_sudo)
    }

    /// 验证系统维护提权链路通过 Askpass 注入 sudo 授权、绝不泄露密码且在取消与 SIP 拦截下保持安全。
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn maintenance_with_askpass_elevates_via_sudo_and_blocks_safely_on_cancel()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let captured_args = tmp.path().join("sudo-args.log");
        let fake_sudo = write_fake_maintenance_sudo_script(tmp.path(), &captured_args)?;

        let engine = OhMyMacEngine::new_in_memory()?;
        let logged = Arc::new(Mutex::new(Vec::<String>::new()));
        let logged_ok = Arc::clone(&logged);
        let askpass_ok: SudoAskpassCallback = Arc::new(|req| {
            assert_eq!(req.operation_id, "maint-elev-ok");
            Some("maint-secret-77".to_string())
        });

        let report = engine
            .run_maintenance_tasks_with_elevation_options(
                MaintenanceRunRequest {
                    task_ids: vec![
                        MaintenanceTaskId::FreeUpRam,
                        MaintenanceTaskId::FlushDnsCache,
                        MaintenanceTaskId::ReindexSpotlight,
                    ],
                    target_volume: Some("/".to_string()),
                    operation_id: Some("maint-elev-ok".to_string()),
                },
                move |evt| {
                    if let Ok(mut guard) = logged_ok.lock() {
                        guard.push(evt.line);
                    }
                },
                Some(askpass_ok),
                Some(fake_sudo.clone()),
            )
            .await?;

        assert_eq!(report.succeeded_count, 3);
        assert_eq!(report.failed_count, 0);
        assert_eq!(report.blocked_count, 0);
        let calls = std::fs::read_to_string(&captured_args)?;
        assert!(calls.contains("-k -A -- /usr/sbin/purge"));
        assert!(calls.contains("-k -A -- /usr/bin/killall -u _mdnsresponder -HUP mDNSResponder"));
        assert!(calls.contains("-k -A -- /usr/bin/mdutil -E /"));
        let all_logs = logged.lock().map_err(|_| "lock logs")?.clone();
        assert!(
            all_logs
                .iter()
                .all(|line| !line.contains("maint-secret-77"))
        );

        let cancel_report = engine
            .run_maintenance_tasks_with_elevation_options(
                MaintenanceRunRequest {
                    task_ids: vec![MaintenanceTaskId::ReindexSpotlight],
                    target_volume: Some("/".to_string()),
                    operation_id: Some("maint-elev-cancel".to_string()),
                },
                |_| {},
                Some(Arc::new(|_| None)),
                Some(fake_sudo.clone()),
            )
            .await?;
        assert_eq!(cancel_report.failed_count, 0);
        assert_eq!(cancel_report.blocked_count, 1);
        assert!(cancel_report.results[0].requires_admin_elevation);

        let prompt_called = Arc::new(AtomicBool::new(false));
        let prompt_flag = Arc::clone(&prompt_called);
        let blocked_sip = engine
            .run_maintenance_tasks_with_elevation_options(
                MaintenanceRunRequest {
                    task_ids: vec![MaintenanceTaskId::ReindexSpotlight],
                    target_volume: Some("/System/Volumes/VM".to_string()),
                    operation_id: Some("maint-elev-sip".to_string()),
                },
                |_| {},
                Some(Arc::new(move |_| {
                    prompt_flag.store(true, Ordering::SeqCst);
                    Some("maint-secret-77".to_string())
                })),
                Some(fake_sudo),
            )
            .await?;
        assert_eq!(blocked_sip.blocked_count, 1);
        assert!(!prompt_called.load(Ordering::SeqCst));
        Ok(())
    }
}
