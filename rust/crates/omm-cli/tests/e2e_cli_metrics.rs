//! 端到端黑盒验证 omm metrics 命令行子命令在后台模式、活跃模式、JSON 与非法参数下的行为契约。

use std::error::Error;
use std::process::Command;

use omm_domain::{MetricsSamplingMode, SystemMetricsSnapshot};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 omm metrics 支持 background/active 模式 JSON 输出、表格模式输出与非法模式报错。
#[test]
fn cli_metrics_json_table_and_invalid_mode_e2e() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_omm");

    let bg_out = Command::new(bin)
        .args(["metrics", "--mode", "background", "--json"])
        .output()?;
    assert!(
        bg_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bg_out.stderr)
    );
    let bg_snap: SystemMetricsSnapshot = serde_json::from_slice(&bg_out.stdout)?;
    assert_eq!(bg_snap.mode, MetricsSamplingMode::Background);
    assert!(bg_snap.memory.total_bytes > 0);
    assert!(bg_snap.cpu.core_count > 0);
    assert!(bg_snap.disk.total_bytes > 0);
    assert!(bg_snap.cpu.top_processes.is_empty());

    let active_out = Command::new(bin)
        .args(["metrics", "--mode", "active", "--json"])
        .output()?;
    assert!(
        active_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&active_out.stderr)
    );
    let active_snap: SystemMetricsSnapshot = serde_json::from_slice(&active_out.stdout)?;
    assert_eq!(active_snap.mode, MetricsSamplingMode::ActivePopover);
    assert!(!active_snap.cpu.top_processes.is_empty());
    assert!(active_snap.cpu.top_processes.len() <= 5);

    let table_out = Command::new(bin)
        .args(["metrics", "--mode", "active"])
        .output()?;
    assert!(table_out.status.success());
    let table_text = String::from_utf8_lossy(&table_out.stdout);
    assert!(table_text.contains("System Metrics Snapshot"));
    assert!(table_text.contains("Memory"));
    assert!(table_text.contains("CPU"));

    let invalid_out = Command::new(bin)
        .args(["metrics", "--mode", "invalid_mode"])
        .output()?;
    assert!(!invalid_out.status.success());
    Ok(())
}
