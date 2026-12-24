//! 验证 FFI 核心引擎句柄的全局启动项扫描、实时进程采样与受保护 PID 拦截契约。

use omm_ffi::{FfiError, FfiProcessSignalKind, OhMyMacCoreHandle};

/// 验证通过 FFI 句柄可采集全机启动项清单与实时进程快照，并拦截核心系统与自身 PID 终止。
#[tokio::test]
async fn handle_startup_items_and_process_governance_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let inventory = handle.scan_global_startup_items().await;
    assert!(inventory.scanned_at_epoch_secs > 0);
    let total_running = inventory
        .login_items
        .iter()
        .chain(inventory.background_items.iter())
        .filter(|item| item.is_running)
        .count() as u32;
    assert_eq!(inventory.running_count, total_running);

    let snapshot = handle.sample_running_processes().await?;
    assert!(snapshot.total_process_count > 0);
    assert_eq!(
        snapshot.total_process_count as usize,
        snapshot.processes.len()
    );
    assert!(
        snapshot
            .processes
            .iter()
            .any(|p| p.pid == std::process::id() && p.is_self_process && p.is_system_protected)
    );

    for blocked_pid in [0, 1, u32::MAX, std::process::id()] {
        assert!(matches!(
            handle
                .terminate_process(
                    blocked_pid,
                    FfiProcessSignalKind::GracefulTerminate,
                    None,
                    None
                )
                .await,
            Err(FfiError::ProtectedPath { .. })
        ));
        assert!(matches!(
            handle
                .terminate_process(blocked_pid, FfiProcessSignalKind::ForceKill, None, None)
                .await,
            Err(FfiError::ProtectedPath { .. })
        ));
    }
    Ok(())
}
