//! 核心引擎硬件与系统实时指标采样及可取消按需网络测速编排模块。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{DomainError, MetricsSamplingMode, NetworkSpeedTestResult, SystemMetricsSnapshot};
use omm_maintenance::{run_network_speed_test, sample_system_metrics_async};
use omm_scanner::now_epoch_secs;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;

static METRICS_SPEED_TEST_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 网络测速操作编号单调递增计数器

/// 在作用域退出或异步任务被取消丢弃时立即触发底层子进程终止并回收取消表项的 RAII 守卫。
struct MetricsSpeedTestCancelGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    bridge_task: JoinHandle<()>,
}

impl Drop for MetricsSpeedTestCancelGuard<'_> {
    /// 置位取消标记、唤醒子进程监控器、终止桥接任务并清理引擎取消表记录。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.cancel_notify.notify_waiters();
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

impl OhMyMacEngine {
    /// 异步采集磁盘、内存、CPU、网络、电池、废纸篓与外置设备的实时指标总快照。
    pub async fn sample_system_metrics(&self, mode: MetricsSamplingMode) -> SystemMetricsSnapshot {
        sample_system_metrics_async(Arc::clone(&self.metrics_sampler), mode).await
    }

    /// 异步触发可取消的按需网络测速（macOS networkQuality）并返回带宽与响应度结果。
    pub async fn run_network_speed_test(
        &self,
        operation_id: Option<String>,
    ) -> Result<NetworkSpeedTestResult, DomainError> {
        let op_id = operation_id
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .unwrap_or_else(next_speed_test_operation_id);
        let cancel_signal = self.register_cancellation(&op_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let cancel_notify = Arc::new(Notify::new());
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let watcher_notify = Arc::clone(&cancel_notify);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
            watcher_notify.notify_waiters();
        });
        let _guard = MetricsSpeedTestCancelGuard {
            engine: self,
            operation_id: op_id,
            cancel_flag: Arc::clone(&cancel_flag),
            cancel_notify: Arc::clone(&cancel_notify),
            bridge_task,
        };

        run_network_speed_test(cancel_flag, cancel_notify).await
    }
}

/// 生成进程内单调递增且同秒无冲突的网络测速操作追踪标识。
fn next_speed_test_operation_id() -> String {
    let seq = METRICS_SPEED_TEST_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("speedtest:{}:{seq}", now_epoch_secs())
}
