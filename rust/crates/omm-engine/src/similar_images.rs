//! 编排相似图片第一阶段异步预扫描、RAII 取消守卫、跨模块忽略规则过滤与阻塞线程池调度。

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{
    DomainError, IgnoreRule, IgnoreScope, ScanProgressEvent, SimilarImagePreScanReport,
    SimilarImageScanRequest,
};
use omm_scanner::now_epoch_secs;
use omm_space::{SimilarImagesScanOptions, SimilarImagesService};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;

static SIMILAR_IMAGES_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 相似图片扫描任务编号单调递增计数器

/// 在作用域退出或异步任务被丢弃时立即置位取消标记并回收取消表登记的 RAII 守卫。
struct SimilarImagesCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for SimilarImagesCancellationGuard<'_> {
    /// 通知阻塞扫描线程池中止运行、终止取消桥接协程并清理引擎取消表项。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

impl OhMyMacEngine {
    /// 异步执行相似图片第一阶段并行解码、感知哈希分桶与忽略规则过滤，支持即时取消竞速。
    pub async fn prescan_similar_images<F>(
        &self,
        request: SimilarImageScanRequest,
        on_progress: F,
    ) -> Result<SimilarImagePreScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        let op_id = request
            .operation_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(next_similar_operation_id);
        let cancel_signal = self.register_cancellation(&op_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let _guard = SimilarImagesCancellationGuard {
            engine: self,
            operation_id: op_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };

        if cancel_flag.load(Ordering::SeqCst) {
            return Err(similar_scan_cancelled_error());
        }

        let ignore_rules = self.list_similar_images_ignore_rules();
        let options = SimilarImagesScanOptions {
            scan_roots: request.scan_roots.into_iter().map(PathBuf::from).collect(),
            time_window_secs: request.time_window_secs,
            max_hamming_distance: request.max_hamming_distance,
            cancel_flag: Arc::clone(&cancel_flag),
        };
        let mut blocking_task = tokio::task::spawn_blocking(move || {
            let mut report = SimilarImagesService::prescan_blocking(options, on_progress)?;
            apply_ignore_rules_to_similar_report(&mut report, &ignore_rules);
            Ok(report)
        });

        tokio::select! {
            _ = cancel_signal.cancelled() => {
                cancel_flag.store(true, Ordering::SeqCst);
                Err(similar_scan_cancelled_error())
            }
            joined = &mut blocking_task => {
                joined.map_err(|err| DomainError::ProviderFailure {
                    provider: "similar_images".to_string(),
                    message: format!("similar images blocking join error: {err}"),
                })?
            }
        }
    }

    /// 读取作用于相似图片模块的 Global 与 Clutter 持久化忽略规则列表。
    fn list_similar_images_ignore_rules(&self) -> Vec<IgnoreRule> {
        self.persistent_store
            .list_ignore_rules(None)
            .unwrap_or_default()
            .into_iter()
            .filter(|rule| matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Clutter))
            .collect()
    }
}

/// 按全局与杂乱整理忽略规则过滤相似图片候选条目并自动裁剪不足两张的伪分组。
fn apply_ignore_rules_to_similar_report(
    report: &mut SimilarImagePreScanReport,
    rules: &[IgnoreRule],
) {
    if rules.is_empty() {
        return;
    }
    for bucket in &mut report.buckets {
        bucket.candidates.retain(|candidate| {
            let canonical = fs::canonicalize(&candidate.path)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| candidate.path.clone());
            !rules.iter().any(|rule| {
                rule.matches(IgnoreScope::Clutter, &candidate.id)
                    || rule.matches(IgnoreScope::Clutter, &candidate.path)
                    || rule.matches(IgnoreScope::Clutter, &canonical)
            })
        });
    }
    report.buckets.retain(|bucket| bucket.candidates.len() >= 2);
}

/// 构造相似图片扫描被调用方取消时返回的统一领域错误。
fn similar_scan_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "similar_images".to_string(),
        message: "similar images scan cancelled".to_string(),
    }
}

/// 生成进程内单调递增且同秒无冲突的相似图片预扫描追踪编号。
fn next_similar_operation_id() -> String {
    let seq = SIMILAR_IMAGES_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("similar:{}:{seq}", now_epoch_secs())
}
