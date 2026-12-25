//! 编排云盘本地只读元数据扫描的异步线程池调度与 RAII 取消守卫。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{CloudScanReport, CloudScanRequest, DomainError};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

static CLOUD_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 云盘扫描操作编号单调递增计数器

/// 在作用域退出或异步任务被取消时自动置位取消标志并清理登记表的 RAII 守卫。
struct CloudCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for CloudCancellationGuard<'_> {
    /// 立即置位阻塞扫描线程取消标志、中止桥接任务并移除引擎取消表记录。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

/// 封装云盘扫描取消令牌与自动回收 RAII 守卫的生命周期绑定。
struct CloudCancelBinding<'a> {
    cancel_flag: Arc<AtomicBool>,
    cancel_signal: Arc<crate::cancellation::CancellationSignal>,
    _guard: CloudCancellationGuard<'a>,
}

impl OhMyMacEngine {
    /// 异步执行 iCloud Drive 与本地 FileProvider 云盘的零回拉只读元数据扫描。
    pub async fn scan_cloud_storage(
        &self,
        request: CloudScanRequest,
        operation_id: Option<String>,
    ) -> Result<CloudScanReport, DomainError> {
        let op_id = operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(next_cloud_op_id);
        let binding = self.bind_cloud_cancellation(op_id);
        if binding.cancel_flag.load(Ordering::SeqCst) {
            return Err(DomainError::ProviderFailure {
                provider: "cloud".to_string(),
                message: "Cloud storage scan cancelled".to_string(),
            });
        }
        let flag = Arc::clone(&binding.cancel_flag);
        let cancel_signal = Arc::clone(&binding.cancel_signal);

        let mut handle = tokio::task::spawn_blocking(move || {
            omm_cloud::scan_cloud_storage_default(&request, &flag)
        });

        tokio::select! {
            result = &mut handle => flatten_cloud_join(result),
            _ = cancel_signal.cancelled() => {
                binding.cancel_flag.store(true, Ordering::SeqCst);
                Err(DomainError::ProviderFailure {
                    provider: "cloud".to_string(),
                    message: "Cloud storage scan cancelled".to_string(),
                })
            }
        }
    }

    /// 为单次云盘扫描任务注册取消信号、启动监听桥接任务并返回 RAII 绑定。
    fn bind_cloud_cancellation(&self, operation_id: String) -> CloudCancelBinding<'_> {
        let cancel_signal = self.register_cancellation(&operation_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let guard = CloudCancellationGuard {
            engine: self,
            operation_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };
        CloudCancelBinding {
            cancel_flag,
            cancel_signal,
            _guard: guard,
        }
    }
}

/// 展平阻塞线程池任务句柄结果并将线程异常映射为标准领域错误。
fn flatten_cloud_join<T>(
    joined: Result<Result<T, DomainError>, tokio::task::JoinError>,
) -> Result<T, DomainError> {
    joined.map_err(|err| DomainError::ProviderFailure {
        provider: "cloud".to_string(),
        message: format!("cloud worker join error: {err}"),
    })?
}

/// 生成进程内单调递增的云盘扫描任务唯一操作编号。
fn next_cloud_op_id() -> String {
    let seq = CLOUD_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("cloud:scan:{}:{seq}", now_epoch_secs())
}
