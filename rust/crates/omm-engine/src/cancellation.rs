//! 异步任务取消信号管理。

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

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
