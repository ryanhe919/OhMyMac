//! 全局登录项、后台启动项与实时高负载进程命令行子命令实现。

use std::process::ExitCode;

use omm_domain::{GlobalStartupInventory, GlobalStartupItem, ProcessSnapshot};
use omm_engine::OhMyMacEngine;

use crate::output::{format_bytes, print_json_result, truncate};

const STARTUP_TABLE_WIDTH: usize = 118; // 登录与后台启动项表格分隔线宽度
const PROCESS_TABLE_WIDTH: usize = 116; // 实时进程负载表格分隔线宽度

/// 执行 omm launch-items 子命令，按 JSON 或结构化表格输出全局登录项与后台项清单。
pub async fn run_launch_items(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let inventory = engine.scan_global_startup_items().await;
    if json {
        return print_json_result(serde_json::to_string_pretty(&inventory));
    }
    print_startup_inventory(&inventory);
    ExitCode::SUCCESS
}

/// 执行 omm processes 子命令，按 JSON 或表格输出按负载排序的高占用进程清单。
pub async fn run_processes(engine: &OhMyMacEngine, limit: usize, json: bool) -> ExitCode {
    match engine.sample_running_processes().await {
        Ok(snapshot) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&snapshot));
            }
            print_process_snapshot(&snapshot, limit);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以表格形式打印全机登录项与后台启动项的孤立、运行与系统保护状态摘要。
fn print_startup_inventory(inventory: &GlobalStartupInventory) {
    println!(
        "Global Startup Inventory — login items: {}, background items: {}, orphaned: {}, running: {}",
        inventory.login_items.len(),
        inventory.background_items.len(),
        inventory.orphaned_count,
        inventory.running_count
    );
    print_startup_section("Login Items", &inventory.login_items);
    print_startup_section("Background Items", &inventory.background_items);
}

/// 打印单个启动项分组（登录项或后台项）的格式化表格行。
fn print_startup_section(title: &str, items: &[GlobalStartupItem]) {
    println!("\n{title} ({}):", items.len());
    if items.is_empty() {
        println!("  (none)");
        return;
    }
    println!(
        "{:<22} {:<10} {:<10} {:<8} {:<10} {:<24} LABEL",
        "KIND", "STATE", "FLAGS", "CPU%", "RAM", "HOST APP"
    );
    println!("{}", "-".repeat(STARTUP_TABLE_WIDTH));
    for item in items {
        let state = if item.is_running {
            item.running_pid
                .map_or_else(|| "running".to_string(), |pid| format!("pid:{pid}"))
        } else if item.is_enabled {
            "enabled".to_string()
        } else {
            "disabled".to_string()
        };
        let flags = format_startup_flags(item);
        let cpu = format_cpu_tenths(item.cpu_percent_tenths);
        let ram = if item.memory_bytes > 0 {
            format_bytes(item.memory_bytes)
        } else {
            "-".to_string()
        };
        let host = item.host_app_name.as_deref().unwrap_or("-");
        println!(
            "{:<22} {:<10} {:<10} {:<8} {:<10} {:<24} {}",
            item.kind.id(),
            truncate(&state, 10),
            flags,
            cpu,
            ram,
            truncate(host, 24),
            truncate(&item.label, 38)
        );
    }
}

/// 生成单条启动项的紧凑状态标识（孤立、系统只读或提权）。
fn format_startup_flags(item: &GlobalStartupItem) -> &'static str {
    if item.is_orphaned {
        "ORPHAN"
    } else if item.is_apple_system {
        "SYSTEM"
    } else if item.requires_admin {
        "ADMIN"
    } else {
        "-"
    }
}

/// 以表格形式打印高负载活跃进程的 PID、CPU%、内存、累计耗时与保护标志。
fn print_process_snapshot(snapshot: &ProcessSnapshot, limit: usize) {
    println!(
        "Running Processes — total: {}, heavy CPU (>=25%): {}, heavy RAM (>=512 MiB): {}",
        snapshot.total_process_count, snapshot.heavy_cpu_count, snapshot.heavy_memory_count
    );
    println!(
        "\n{:<8} {:<8} {:<11} {:<10} {:<11} {:<24} PATH",
        "PID", "CPU%", "RAM", "CPU TIME", "GUARD", "NAME"
    );
    println!("{}", "-".repeat(PROCESS_TABLE_WIDTH));
    for proc in snapshot.processes.iter().take(limit) {
        let guard = if proc.is_self_process {
            "SELF"
        } else if proc.is_system_protected {
            "PROTECTED"
        } else {
            "USER"
        };
        let path = proc.executable_path.as_deref().unwrap_or("-");
        println!(
            "{:<8} {:<8} {:<11} {:<10} {:<11} {:<24} {}",
            proc.pid,
            format_cpu_tenths(proc.cpu_percent_tenths),
            format_bytes(proc.memory_bytes),
            format_cpu_time(proc.cpu_time_secs),
            guard,
            truncate(&proc.name, 24),
            truncate(path, 38)
        );
    }
}

/// 将十分之一百分点 CPU 占用值格式化为一位小数百分比文本。
fn format_cpu_tenths(tenths: u32) -> String {
    format!("{}.{}%", tenths / 10, tenths % 10)
}

/// 将累计 CPU 秒数格式化为易读的时分秒或分秒文本。
fn format_cpu_time(secs: u64) -> String {
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours}h{mins:02}m")
    } else {
        format!("{mins}m{rem:02}s")
    }
}
