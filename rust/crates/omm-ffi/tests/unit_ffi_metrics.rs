//! 验证 FFI 核心引擎句柄的硬件实时指标采样与可取消按需网络测速桥接契约。

use std::error::Error;

use omm_ffi::{FfiMetricsSamplingMode, OhMyMacCoreHandle};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 FFI 句柄能完成 Background 与 ActivePopover 两种模式的实时指标采集且数据合理。
#[tokio::test]
async fn handle_sample_system_metrics_round_trip() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let bg = handle
        .sample_system_metrics(FfiMetricsSamplingMode::Background)
        .await;
    assert_eq!(bg.mode, FfiMetricsSamplingMode::Background);
    assert!(bg.disk.total_bytes > 0);
    assert!(bg.memory.total_bytes > 0);
    assert!(bg.cpu.core_count > 0);
    assert!(bg.cpu.top_processes.is_empty());
    assert!(bg.memory.top_processes.is_empty());

    let active = handle
        .sample_system_metrics(FfiMetricsSamplingMode::ActivePopover)
        .await;
    assert_eq!(active.mode, FfiMetricsSamplingMode::ActivePopover);
    assert!(active.disk.total_bytes > 0);
    assert!(active.memory.total_bytes > 0);
    assert!(active.cpu.core_count > 0);
    assert!((0.0..=100.0).contains(&active.cpu.total_usage_percent));
    assert!(!active.cpu.top_processes.is_empty());
    assert!(active.cpu.top_processes.len() <= 5);
    assert!(!active.memory.top_processes.is_empty());
    assert!(active.memory.top_processes.len() <= 5);
    Ok(())
}

/// 验证预先触发 cancel_operation 的按需网络测速会立即中止并返回错误且不阻塞。
#[tokio::test]
async fn handle_run_network_speed_test_respects_pre_cancellation() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let op_id = "ffi-speed-test-precancel".to_string();
    let _ = handle.cancel_operation(op_id.clone());

    let result = handle.run_network_speed_test(Some(op_id)).await;
    assert!(result.is_err());
    Ok(())
}
