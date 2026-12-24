//! 编排空间透镜目录树会话扫描、取消守卫、单层懒加载查询、路径剪枝与活动历史落盘。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, NewActivityEvent, ScanProgressEvent,
    SpaceLensLevelView, SpaceLensSessionSummary,
};
use omm_space::{SpaceLensScanOptions, SpaceLensService};
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::smart_care_prune::now_epoch_secs;

static SPACE_LENS_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 空间透镜会话与操作编号单调递增计数器

/// 在作用域退出或异步 Future 被提前丢弃时自动置位取消标志并清理取消表的 RAII 守卫。
struct SpaceLensCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for SpaceLensCancellationGuard<'_> {
    /// 立即通知阻塞遍历线程中止、终止异步桥接任务并注销引擎取消表记录。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

impl OhMyMacEngine {
    /// 异步执行空间透镜并行目录树扫描、缓存最新会话索引并返回统计摘要。
    pub async fn scan_space_lens<F>(
        &self,
        root_path: PathBuf,
        operation_id: Option<String>,
        on_progress: F,
    ) -> Result<SpaceLensSessionSummary, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        let session_id = next_space_lens_session_id();
        let op_id = operation_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| session_id.clone());

        let cancel_signal = self.register_cancellation(&op_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let _guard = SpaceLensCancellationGuard {
            engine: self,
            operation_id: op_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };

        let index = SpaceLensService::scan_directory_async(
            SpaceLensScanOptions {
                root_path,
                session_id,
                cancel_flag,
            },
            on_progress,
        )
        .await?;

        let summary = index.summary().clone();
        let mut session_guard = self
            .space_lens_session
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *session_guard = Some(index);
        Ok(summary)
    }

    /// 按会话标识与目标目录路径懒加载单层 Top-N 节点及面包屑视图。
    pub fn query_space_lens_level(
        &self,
        session_id: &str,
        path: &Path,
        limit: usize,
    ) -> Result<SpaceLensLevelView, DomainError> {
        let session_guard = self
            .space_lens_session
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(index) = session_guard.as_ref() else {
            return Err(DomainError::InvalidArgument(
                "no active space lens session; run scan first".to_string(),
            ));
        };
        if index.session_id() != session_id {
            return Err(DomainError::InvalidArgument(format!(
                "stale or unknown space lens session id: {session_id}"
            )));
        }
        index.query_level(path, limit)
    }

    /// 将已安全移入废纸篓的路径从活跃目录树中剪枝，并按成功与失败数准确记录活动历史状态。
    pub fn prune_space_lens_paths(
        &self,
        session_id: &str,
        removed_paths: Vec<String>,
        failed_count: u32,
    ) -> Result<SpaceLensSessionSummary, DomainError> {
        let outcome = {
            let mut session_guard = self
                .space_lens_session
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(index) = session_guard.as_mut() else {
                return Err(DomainError::InvalidArgument(
                    "no active space lens session; run scan first".to_string(),
                ));
            };
            if index.session_id() != session_id {
                return Err(DomainError::InvalidArgument(format!(
                    "stale or unknown space lens session id: {session_id}"
                )));
            }
            index.prune_paths(&removed_paths)?
        };

        if outcome.pruned_count > 0 || failed_count > 0 {
            self.record_space_lens_trash_activity(
                &outcome.summary.root_path,
                outcome.pruned_count,
                failed_count,
                outcome.pruned_bytes,
            );
        }
        Ok(outcome.summary)
    }

    /// 将空间透镜批量移入废纸篓的成功与部分失败统计持久化写入活动历史表。
    fn record_space_lens_trash_activity(
        &self,
        root_path: &str,
        pruned_count: u32,
        failed_count: u32,
        pruned_bytes: u64,
    ) {
        let status = if failed_count == 0 {
            ActivityStatus::Succeeded
        } else if pruned_count > 0 {
            ActivityStatus::Partial
        } else {
            ActivityStatus::Failed
        };
        let detail = if failed_count > 0 {
            format!("根目录：{root_path}（成功 {pruned_count} 项，失败 {failed_count} 项）")
        } else {
            format!("根目录：{root_path}")
        };
        let event = NewActivityEvent {
            module: ActivityModule::SpaceLens,
            action: "space_lens_trash".to_string(),
            title: format!("空间透镜安全清理（{pruned_count} 项）"),
            detail: Some(detail),
            reclaimed_bytes: pruned_bytes,
            item_count: pruned_count.saturating_add(failed_count),
            status,
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist space lens trash activity");
        }
    }
}

/// 生成进程内单调递增且同秒不碰撞的空间透镜会话编号。
fn next_space_lens_session_id() -> String {
    let seq = SPACE_LENS_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("spacelens:{}:{seq}", now_epoch_secs())
}
