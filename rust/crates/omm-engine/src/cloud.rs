//! 编排云盘本地只读元数据扫描的异步线程池调度与 RAII 取消守卫。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{CloudScanReport, CloudScanRequest, DomainError};

use crate::OhMyMacEngine;
use crate::cancellation::CancellationGuard;
use crate::smart_care_prune::now_epoch_secs;

static CLOUD_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 云盘扫描操作编号单调递增计数器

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
        let guard = CancellationGuard::register_with_flag(self, op_id);
        if guard.is_cancelled() {
            return Err(DomainError::ProviderFailure {
                provider: "cloud".to_string(),
                message: "Cloud storage scan cancelled".to_string(),
            });
        }
        let flag = guard.flag();
        let cancel_signal = Arc::clone(guard.signal());

        let mut handle = tokio::task::spawn_blocking(move || {
            omm_cloud::scan_cloud_storage_default(&request, &flag)
        });

        tokio::select! {
            result = &mut handle => flatten_cloud_join(result),
            _ = cancel_signal.cancelled() => {
                guard.mark_cancelled();
                Err(DomainError::ProviderFailure {
                    provider: "cloud".to_string(),
                    message: "Cloud storage scan cancelled".to_string(),
                })
            }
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
