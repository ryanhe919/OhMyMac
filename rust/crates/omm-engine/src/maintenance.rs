//! 编排系统性能维护服务、取消守卫、操作历史落盘与智能养护加速卡片构造。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, MaintenanceLogEvent, MaintenanceOverview,
    MaintenanceRunReport, MaintenanceRunRequest, MaintenanceTaskStatus, NewActivityEvent,
    SmartCareCard, SmartCareDimension, SmartCareDimensionStatus,
};
use omm_maintenance::{MaintenanceCancelToken, format_bytes_compact};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

const RECENT_MAINTENANCE_DAYS: i64 = 14; // 认定系统维护仍处于近期有效窗口的天数阈值
const LOW_RAM_AVAILABLE_RATIO: f64 = 0.20; // 触发内存可用偏低维护提示的占比阈值
const SECS_PER_DAY: i64 = 86_400; // 每日秒数换算基准值

static MAINTENANCE_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 性能维护任务编号单调递增计数器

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
        F: Fn(MaintenanceLogEvent) + Send + Sync,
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

        let effective_request = MaintenanceRunRequest {
            task_ids: request.task_ids,
            target_volume: request.target_volume,
            operation_id: Some(op_id),
        };
        let report = self
            .maintenance
            .run_tasks(&effective_request, &cancel_token, on_log)
            .await;

        self.record_maintenance_activity(&report);
        Ok(report)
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
            format_bytes_compact(overview.ram_available_bytes),
            format_bytes_compact(overview.ram_total_bytes),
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
}
