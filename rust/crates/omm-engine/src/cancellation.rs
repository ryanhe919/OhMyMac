//! 异步任务取消信号管理与跨模块共享 RAII 取消守卫。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;

/// 跨异步任务共享的取消状态与唤醒信号。
pub(crate) struct CancellationSignal {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancellationSignal {
    /// 创建初始未取消的取消信号实例。
    pub(crate) fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    /// 触发取消标记并唤醒全部等待方。
    pub(crate) fn trigger(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// 查询当前是否已处于取消状态。
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// 异步等待直至取消信号被触发。
    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// 在作用域退出或异步任务被提前丢弃时自动置位取消标志、中止桥接协程并清理取消表的共享 RAII 守卫。
pub(crate) struct CancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_signal: Arc<CancellationSignal>,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: Option<JoinHandle<()>>,
}

impl<'a> CancellationGuard<'a> {
    /// 为纯异步任务注册取消信号并构造自动注销的 RAII 守卫。
    pub(crate) fn register(engine: &'a OhMyMacEngine, operation_id: String) -> Self {
        let cancel_signal = engine.register_cancellation(&operation_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        Self {
            engine,
            operation_id,
            cancel_signal,
            cancel_flag,
            bridge_task: None,
        }
    }

    /// 为含阻塞线程池工作的任务注册取消信号、启动原子标志桥接协程并构造 RAII 守卫。
    pub(crate) fn register_with_flag(engine: &'a OhMyMacEngine, operation_id: String) -> Self {
        let cancel_signal = engine.register_cancellation(&operation_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        Self {
            engine,
            operation_id,
            cancel_signal,
            cancel_flag,
            bridge_task: Some(bridge_task),
        }
    }

    /// 返回关联的异步取消信号引用。
    pub(crate) fn signal(&self) -> &Arc<CancellationSignal> {
        &self.cancel_signal
    }

    /// 返回供阻塞工作线程轮询的共享原子取消标志克隆。
    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_flag)
    }

    /// 查询当前守卫对应的任务是否已触发取消。
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::SeqCst) || self.cancel_signal.is_cancelled()
    }

    /// 主动置位底层阻塞线程共享的原子取消标志。
    pub(crate) fn mark_cancelled(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }
}

impl Drop for CancellationGuard<'_> {
    /// 置位原子取消标志、中止桥接任务并移除引擎取消登记表记录。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        if let Some(ref task) = self.bridge_task {
            task.abort();
        }
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证共享取消守卫能桥接取消信号并在作用域退出时自动清理登记与置位标志。
    #[tokio::test]
    async fn shared_cancellation_guard_bridges_signal_and_cleans_up_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = OhMyMacEngine::new_in_memory()?;
        let op_id = "test-shared-cancel-guard".to_string();
        let leaked_flag = {
            let guard = CancellationGuard::register_with_flag(&engine, op_id.clone());
            assert!(!guard.is_cancelled());
            assert!(engine.cancel_operation(&op_id));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            assert!(guard.is_cancelled());
            guard.flag()
        };
        assert!(leaked_flag.load(Ordering::SeqCst));
        assert!(!engine.cancel_operation(&op_id));
        Ok(())
    }
}
