//! 实时硬件与系统监控指标采样及按需网络测速命令行子命令实现。

use std::process::ExitCode;

use omm_domain::{
    MetricsSamplingMode, NetworkSpeedTestResult, SystemMetricsSnapshot, TopConsumerEntry,
};
use omm_engine::OhMyMacEngine;

use crate::args::MetricsArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const METRICS_TABLE_WIDTH: usize = 88; // 硬件指标命令行表格分隔线宽度

/// 执行 omm metrics 子命令，支持 background/active 采样模式、按需测速与 JSON 输出。
pub async fn run_metrics(engine: &OhMyMacEngine, args: MetricsArgs, json: bool) -> ExitCode {
    if args.speed_test {
        return run_speed_test_command(engine, json).await;
    }

    let Some(mode) = parse_sampling_mode(&args.mode) else {
        eprintln!(
            "Error: invalid --mode '{}'; expected 'background' or 'active'",
            args.mode
        );
        return ExitCode::FAILURE;
    };

    let snapshot = engine.sample_system_metrics(mode).await;
    if json {
        return print_json_result(serde_json::to_string_pretty(&snapshot));
    }
    print_metrics_snapshot(&snapshot);
    ExitCode::SUCCESS
}

/// 将命令行采样模式字符串解析为对应的领域采样模式枚举。
pub(crate) fn parse_sampling_mode(raw: &str) -> Option<MetricsSamplingMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "background" => Some(MetricsSamplingMode::Background),
        "active" | "active_popover" => Some(MetricsSamplingMode::ActivePopover),
        _ => None,
    }
}

/// 执行按需网络测速子流程并按配置格式输出吞吐与响应度结果。
async fn run_speed_test_command(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    match engine.run_network_speed_test(None).await {
        Ok(result) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&result));
            }
            print_speed_test_result(&result);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以人类可读表格形式打印网络测速结果。
pub(crate) fn print_speed_test_result(result: &NetworkSpeedTestResult) {
    println!("Network Speed Test ({} ms)", result.duration_ms);
    println!("{}", "-".repeat(METRICS_TABLE_WIDTH));
    println!("  Download       : {:.2} Mbps", result.download_mbps);
    println!("  Upload         : {:.2} Mbps", result.upload_mbps);
    let rpm = result
        .responsiveness_rpm
        .map(|v| format!("{v} RPM"))
        .unwrap_or_else(|| "N/A".to_string());
    println!("  Responsiveness : {rpm}");
    let iface = result.interface_name.as_deref().unwrap_or("default");
    println!("  Interface      : {iface}");
}

/// 以结构化摘要与表格形式打印全机实时硬件指标快照。
pub(crate) fn print_metrics_snapshot(snapshot: &SystemMetricsSnapshot) {
    println!(
        "System Metrics Snapshot (mode={:?}, epoch={})",
        snapshot.mode, snapshot.sampled_at_epoch_secs
    );
    println!("{}", "-".repeat(METRICS_TABLE_WIDTH));
    println!(
        "Disk ({}) : used {} / total {} (avail {}, purgeable {}, SMART {:?}, temp {})",
        snapshot.disk.volume_name,
        format_bytes(snapshot.disk.used_bytes),
        format_bytes(snapshot.disk.total_bytes),
        format_bytes(snapshot.disk.available_bytes),
        format_bytes(snapshot.disk.purgeable_bytes),
        snapshot.disk.smart_status,
        format_optional_temp(snapshot.disk.temperature_celsius)
    );
    println!(
        "Memory     : used {} / total {} (active {}, wired {}, compressed {}, swap {}, pressure {:?})",
        format_bytes(snapshot.memory.used_bytes),
        format_bytes(snapshot.memory.total_bytes),
        format_bytes(snapshot.memory.active_bytes),
        format_bytes(snapshot.memory.wired_bytes),
        format_bytes(snapshot.memory.compressed_bytes),
        format_bytes(snapshot.memory.swap_used_bytes),
        snapshot.memory.pressure
    );
    println!(
        "CPU        : {:.1}% across {} cores (uptime {}s, temp {})",
        snapshot.cpu.total_usage_percent,
        snapshot.cpu.core_count,
        snapshot.cpu.uptime_secs,
        format_optional_temp(snapshot.cpu.temperature_celsius)
    );
    println!(
        "Network    : iface {} | up {}/s | down {}/s | local_ip {} | link_up {}",
        snapshot.network.interface_name.as_deref().unwrap_or("-"),
        format_bytes(snapshot.network.upload_bytes_per_sec),
        format_bytes(snapshot.network.download_bytes_per_sec),
        snapshot.network.local_ip.as_deref().unwrap_or("-"),
        snapshot.network.link_up
    );
    print_battery_summary(snapshot);
    println!(
        "Trash      : {} | External devices: {}",
        format_bytes(snapshot.trash_total_bytes),
        snapshot.external_devices.len()
    );
    print_top_consumers("Top CPU Processes", &snapshot.cpu.top_processes);
    print_top_consumers("Top Memory Processes", &snapshot.memory.top_processes);
}

/// 打印电池可用性、电量、健康度、循环次数与充放电功率摘要行。
fn print_battery_summary(snapshot: &SystemMetricsSnapshot) {
    let battery = &snapshot.battery;
    if !battery.is_available {
        println!("Battery    : unavailable (desktop Mac)");
        return;
    }
    let charge = battery
        .charge_percent
        .map(|p| format!("{p}%"))
        .unwrap_or_else(|| "N/A".to_string());
    let health = battery
        .max_capacity_percent
        .map(|h| format!("{h:.1}%"))
        .unwrap_or_else(|| "N/A".to_string());
    let cycles = battery
        .cycle_count
        .map(|c| c.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let watts = battery
        .power_watts
        .map(|w| format!("{w:.2} W"))
        .unwrap_or_else(|| "N/A".to_string());
    println!(
        "Battery    : {charge} (charging={}, plugged={}, health={health}, cycles={cycles}, power={watts}, temp={})",
        battery.is_charging,
        battery.is_plugged_in,
        format_optional_temp(battery.temperature_celsius)
    );
}

/// 在非空时打印 Top 高负载 CPU 或内存进程表格。
fn print_top_consumers(title: &str, entries: &[TopConsumerEntry]) {
    if entries.is_empty() {
        return;
    }
    println!("\n{title}:");
    println!("{:<8} {:<30} {:>8} {:>12}", "PID", "NAME", "CPU%", "MEMORY");
    for entry in entries {
        println!(
            "{:<8} {:<30} {:>7.1}% {:>12}",
            entry.pid,
            truncate(&entry.name, 30),
            entry.cpu_percent,
            format_bytes(entry.memory_bytes)
        );
    }
}

/// 将可选摄氏度温度读数格式化为展示文本。
fn format_optional_temp(temp: Option<f32>) -> String {
    temp.map(|v| format!("{v:.1}°C"))
        .unwrap_or_else(|| "N/A".to_string())
}
