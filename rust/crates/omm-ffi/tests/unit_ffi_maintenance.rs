//! 验证 FFI 核心引擎句柄的系统性能维护概览、流式日志回调、非法卷拦截与空任务校验契约。

use std::sync::{Arc, Mutex};

use omm_ffi::{
    FfiError, FfiMaintenanceLogEvent, FfiMaintenanceRunRequest, FfiMaintenanceTaskId,
    FfiMaintenanceTaskStatus, MaintenanceLogListener, OhMyMacCoreHandle,
};

/// 收集 FFI 回调推送的系统维护流式日志事件的测试监听器。
struct CollectingMaintenanceListener {
    events: Arc<Mutex<Vec<FfiMaintenanceLogEvent>>>,
}

impl MaintenanceLogListener for CollectingMaintenanceListener {
    /// 捕获单条系统维护日志事件写入共享测试集合。
    fn on_log(&self, event: FfiMaintenanceLogEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

/// 验证核心引擎句柄的系统维护概览、流式日志回调、非法卷拦截与空任务校验契约。
#[tokio::test]
async fn handle_maintenance_overview_and_run_tasks_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let overview = handle.maintenance_overview().await;
    assert_eq!(overview.tasks.len(), 8);
    assert_eq!(overview.recommended_task_count, 4);
    assert!(!overview.volumes.is_empty());

    assert!(matches!(
        handle
            .run_maintenance_tasks(
                FfiMaintenanceRunRequest {
                    task_ids: vec![],
                    target_volume: None,
                    operation_id: None,
                },
                None,
                None,
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));

    let captured = Arc::new(Mutex::new(Vec::new()));
    let listener = Box::new(CollectingMaintenanceListener {
        events: Arc::clone(&captured),
    });
    let report = handle
        .run_maintenance_tasks(
            FfiMaintenanceRunRequest {
                task_ids: vec![FfiMaintenanceTaskId::ReindexSpotlight],
                target_volume: Some("/System/Volumes/VM".to_string()),
                operation_id: Some("ffi-maint-op".to_string()),
            },
            Some(listener),
            None,
        )
        .await?;
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.blocked_count, 1);
    assert_eq!(report.results[0].status, FfiMaintenanceTaskStatus::Blocked);
    let logged = captured
        .lock()
        .map_err(|_| "failed to lock maintenance log buffer")?;
    assert!(!logged.is_empty());
    assert_eq!(logged[0].operation_id, "ffi-maint-op");
    assert_eq!(logged[0].task_id, FfiMaintenanceTaskId::ReindexSpotlight);
    Ok(())
}
