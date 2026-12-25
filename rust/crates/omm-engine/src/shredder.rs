//! 编排文件粉碎机的异步预检、静默收尾取消、硬确认执行与全状态 SQLite 操作历史落盘。

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, NewActivityEvent, ScanProgressEvent,
    ShredExecutionReport, ShredOverwriteMode, ShredPlanReport,
};
use omm_space::{
    ShredBatchConfig, ShredLiveCounters, execute_shred_with_counters, inspect_shred_targets,
};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

static SHREDDER_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 文件粉碎操作编号单调递增计数器

/// 在作用域退出或异步任务被丢弃时自动置位取消令牌并清理取消表的 RAII 守卫。
struct ShredderCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for ShredderCancellationGuard<'_> {
    /// 立即通知阻塞粉碎线程停止、中止取消桥接任务并移除引擎取消表记录。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

/// 封装单次粉碎执行的内部参数载体，保持方法签名简洁清晰。
struct ShredRunOptions {
    paths: Vec<PathBuf>,
    mode: ShredOverwriteMode,
    dry_run: bool,
    confirmed_irreversible: bool,
    operation_id: Option<String>,
}

/// 封装粉碎任务异步取消令牌与 RAII 守卫的生命周期载体。
struct ShredderCancelBinding<'a> {
    cancel_flag: Arc<AtomicBool>,
    cancel_signal: Arc<crate::cancellation::CancellationSignal>,
    _guard: ShredderCancellationGuard<'a>,
}

impl OhMyMacEngine {
    /// 异步执行文件粉碎预检，取消时等待阻塞线程静默退出，返回安全判定与 APFS 限制说明。
    pub async fn inspect_shred_targets(
        &self,
        paths: Vec<PathBuf>,
    ) -> Result<ShredPlanReport, DomainError> {
        let op_id = next_shredder_op_id("inspect");
        let binding = self.bind_shredder_cancellation(op_id);
        let flag = Arc::clone(&binding.cancel_flag);
        let cancel_signal = Arc::clone(&binding.cancel_signal);

        let mut handle = tokio::task::spawn_blocking(move || inspect_shred_targets(&paths, &flag));
        tokio::select! {
            result = &mut handle => flatten_shredder_join(result),
            _ = cancel_signal.cancelled() => {
                binding.cancel_flag.store(true, Ordering::SeqCst);
                let _ = handle.await;
                Err(DomainError::ProviderFailure {
                    provider: "shredder".to_string(),
                    message: "Shredder inspection cancelled".to_string(),
                })
            }
        }
    }

    /// 异步执行正式不可逆文件粉碎（强制校验显式确认标志）并记录完整审计活动历史。
    pub async fn execute_shred_targets<F>(
        &self,
        paths: Vec<PathBuf>,
        mode: ShredOverwriteMode,
        confirmed_irreversible: bool,
        operation_id: Option<String>,
        on_progress: F,
    ) -> Result<ShredExecutionReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        self.run_shred_internal(
            ShredRunOptions {
                paths,
                mode,
                dry_run: false,
                confirmed_irreversible,
                operation_id,
            },
            on_progress,
        )
        .await
    }

    /// 异步执行无写入文件粉碎预演（供 CLI 默认 dry-run 复用相同校验路径）。
    pub async fn dry_run_shred_targets(
        &self,
        paths: Vec<PathBuf>,
        mode: ShredOverwriteMode,
    ) -> Result<ShredExecutionReport, DomainError> {
        self.run_shred_internal(
            ShredRunOptions {
                paths,
                mode,
                dry_run: true,
                confirmed_irreversible: false,
                operation_id: None,
            },
            |_| {},
        )
        .await
    }

    /// 统一调度阻塞线程池执行粉碎、取消时等待工作线程完全静止并落盘成功/失败/部分取消历史。
    async fn run_shred_internal<F>(
        &self,
        options: ShredRunOptions,
        on_progress: F,
    ) -> Result<ShredExecutionReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        if !options.dry_run && !options.confirmed_irreversible {
            return Err(DomainError::InvalidArgument(
                "explicit irreversible confirmation required before shredding files".to_string(),
            ));
        }

        let op_id = options
            .operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| next_shredder_op_id("exec"));
        let binding = self.bind_shredder_cancellation(op_id);
        let flag = Arc::clone(&binding.cancel_flag);
        let cancel_signal = Arc::clone(&binding.cancel_signal);
        let counters = Arc::new(ShredLiveCounters::default());
        let worker_counters = Arc::clone(&counters);
        let dry_run = options.dry_run;
        let mode = options.mode;

        let mut handle = tokio::task::spawn_blocking(move || {
            execute_shred_with_counters(
                &options.paths,
                ShredBatchConfig {
                    mode: options.mode,
                    dry_run: options.dry_run,
                    confirmed_irreversible: options.confirmed_irreversible,
                },
                &flag,
                &worker_counters,
                on_progress,
            )
        });

        let outcome = tokio::select! {
            result = &mut handle => flatten_shredder_join(result),
            _ = cancel_signal.cancelled() => {
                binding.cancel_flag.store(true, Ordering::SeqCst);
                let _ = handle.await;
                Err(DomainError::ProviderFailure {
                    provider: "shredder".to_string(),
                    message: "Shredder operation cancelled".to_string(),
                })
            }
        };

        match outcome {
            Ok(report) => {
                if !dry_run && (report.shredded_count > 0 || report.failed_count > 0) {
                    self.record_shred_activity(&report);
                }
                Ok(report)
            }
            Err(err) => {
                if !dry_run {
                    self.record_cancelled_shred_activity(mode, &counters);
                }
                Err(err)
            }
        }
    }

    /// 为单次粉碎任务注册取消信号、启动异步桥接任务并返回自动清理 RAII 绑定。
    fn bind_shredder_cancellation(&self, operation_id: String) -> ShredderCancelBinding<'_> {
        let cancel_signal = self.register_cancellation(&operation_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let guard = ShredderCancellationGuard {
            engine: self,
            operation_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };
        ShredderCancelBinding {
            cancel_flag,
            cancel_signal,
            _guard: guard,
        }
    }

    /// 将真实文件粉碎操作的成功、部分失败或全失败统计持久化写入 SQLite 活动历史表。
    fn record_shred_activity(&self, report: &ShredExecutionReport) {
        let status = if report.shredded_count == 0 && report.failed_count > 0 {
            ActivityStatus::Failed
        } else if report.failed_count > 0 {
            ActivityStatus::Partial
        } else {
            ActivityStatus::Succeeded
        };
        let passes = report.mode.pass_count();
        let detail = if report.shredded_count == 0 && report.failed_count > 0 {
            format!(
                "{passes} 轮随机覆写 · 全部失败（{} 项）",
                report.failed_count
            )
        } else if report.failed_count > 0 {
            format!(
                "{passes} 轮随机覆写 · 成功 {} 项，失败 {} 项",
                report.shredded_count, report.failed_count
            )
        } else {
            format!(
                "{passes} 轮随机覆写 · 永久抹除 {} 项",
                report.shredded_count
            )
        };
        let event = NewActivityEvent {
            module: ActivityModule::SpaceLens,
            action: "shred_files".to_string(),
            title: format!("文件粉碎（{} 项）", report.shredded_count),
            detail: Some(detail),
            reclaimed_bytes: report.total_shredded_bytes,
            item_count: report.shredded_count.saturating_add(report.failed_count),
            status,
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist shredder activity");
        }
    }

    /// 在批量粉碎中途被取消但前期已销毁至少一项文件时落盘已取消状态的部分审计记录。
    fn record_cancelled_shred_activity(
        &self,
        mode: ShredOverwriteMode,
        counters: &ShredLiveCounters,
    ) {
        let shredded = counters.shredded_count.load(Ordering::Relaxed);
        let failed = counters.failed_count.load(Ordering::Relaxed);
        let bytes = counters.total_shredded_bytes.load(Ordering::Relaxed);
        if shredded == 0 && failed == 0 {
            return;
        }
        let passes = mode.pass_count();
        let event = NewActivityEvent {
            module: ActivityModule::SpaceLens,
            action: "shred_files".to_string(),
            title: format!("文件粉碎已中止（已抹除 {shredded} 项）"),
            detail: Some(format!(
                "{passes} 轮随机覆写 · 中途取消前已完成 {shredded} 项，失败 {failed} 项"
            )),
            reclaimed_bytes: bytes,
            item_count: shredded.saturating_add(failed),
            status: ActivityStatus::Cancelled,
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist cancelled shredder activity");
        }
    }
}

/// 展平阻塞线程池任务句柄结果并将线程异常映射为领域错误。
fn flatten_shredder_join<T>(
    joined: Result<Result<T, DomainError>, tokio::task::JoinError>,
) -> Result<T, DomainError> {
    joined.map_err(|err| DomainError::ProviderFailure {
        provider: "shredder".to_string(),
        message: format!("shredder worker join error: {err}"),
    })?
}

/// 生成进程内单调递增的粉碎任务唯一操作编号。
fn next_shredder_op_id(kind: &str) -> String {
    let seq = SHREDDER_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("shredder:{kind}:{}:{seq}", now_epoch_secs())
}
