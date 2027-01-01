//! 系统性能维护命令行子命令实现，支持列举八项维护例程与可选卷以及流式运行任务。

use std::process::ExitCode;

use omm_domain::{
    MaintenanceOverview, MaintenanceRunReport, MaintenanceRunRequest, MaintenanceTaskId,
};
use omm_engine::OhMyMacEngine;

use crate::args::{PerfCommand, PerfRunArgs};
use crate::output::{EXIT_CODE_REJECTED, format_bytes, print_json_result, truncate};

const PERF_TABLE_WIDTH: usize = 112; // 维护任务目录表格分隔线字符宽度

/// 分发执行性能维护列表查询或任务运行子命令。
pub async fn run_perf(engine: &OhMyMacEngine, action: PerfCommand, json: bool) -> ExitCode {
    match action {
        PerfCommand::List => run_perf_list(engine, json).await,
        PerfCommand::Run(args) => run_perf_run(engine, args, json).await,
    }
}

/// 输出系统性能维护任务目录、可选 Spotlight 挂载卷与实时内存概览。
async fn run_perf_list(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let overview = engine.maintenance_overview().await;
    if json {
        return print_json_result(serde_json::to_string_pretty(&overview));
    }
    print_overview_table(&overview);
    ExitCode::SUCCESS
}

/// 解析任务编号并异步执行选定系统维护例程，同时流式输出日志与前后对比报告。
async fn run_perf_run(engine: &OhMyMacEngine, args: PerfRunArgs, json: bool) -> ExitCode {
    let mut parsed_ids = Vec::with_capacity(args.task_ids.len());
    for raw in &args.task_ids {
        let Some(task_id) = MaintenanceTaskId::from_id(raw) else {
            eprintln!(
                "Unknown maintenance task '{raw}'. Valid IDs: {}",
                valid_task_ids()
            );
            return ExitCode::from(EXIT_CODE_REJECTED);
        };
        parsed_ids.push(task_id);
    }

    let request = MaintenanceRunRequest {
        task_ids: parsed_ids,
        target_volume: args.volume,
        operation_id: None,
    };

    let result = engine
        .run_maintenance_tasks(request, move |event| {
            if !json {
                eprintln!("[{}:{}] {}", event.task_id.id(), event.stream, event.line);
            }
        })
        .await;

    match result {
        Ok(report) => {
            if json {
                let code = print_json_result(serde_json::to_string_pretty(&report));
                if code != ExitCode::SUCCESS {
                    return code;
                }
            } else {
                print_run_report(&report);
            }
            if report.failed_count > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以表格形式打印八项维护任务元数据、内存概览与可选 Spotlight 卷。
fn print_overview_table(overview: &MaintenanceOverview) {
    println!(
        "Memory: {} available / {} total (recommended safe tasks: {})",
        format_bytes(overview.ram_available_bytes),
        format_bytes(overview.ram_total_bytes),
        overview.recommended_task_count
    );
    println!(
        "\n{:<44} {:<18} {:<6} {:<6} TITLE",
        "TASK ID", "RISK", "ADMIN", "SAFE*"
    );
    println!("{}", "-".repeat(PERF_TABLE_WIDTH));
    for task in &overview.tasks {
        println!(
            "{:<44} {:<18} {:<6} {:<6} {}",
            task.id.id(),
            task.risk.id(),
            if task.requires_admin { "yes" } else { "no" },
            if task.recommended_selected {
                "yes"
            } else {
                "no"
            },
            truncate(&task.title, 34)
        );
    }
    println!("\nSelectable Spotlight Volumes:");
    for vol in &overview.volumes {
        let marker = if vol.is_startup_disk {
            " (startup)"
        } else {
            ""
        };
        println!(
            "  - {:<28} {:<20} [{}]{marker}",
            vol.path, vol.name, vol.indexing_status
        );
    }
}

/// 以汇总与明细表形式打印批量系统维护执行回执。
pub(crate) fn print_run_report(report: &MaintenanceRunReport) {
    println!(
        "\nMaintenance completed in {} ms — succeeded: {}, blocked/cancelled: {}, failed: {}, reclaimed: {}",
        report.duration_ms,
        report.succeeded_count,
        report.blocked_count,
        report.failed_count,
        format_bytes(report.total_reclaimed_bytes)
    );
    println!(
        "\n{:<44} {:<12} {:<10} SUMMARY",
        "TASK ID", "STATUS", "RECLAIMED"
    );
    println!("{}", "-".repeat(PERF_TABLE_WIDTH));
    for item in &report.results {
        println!(
            "{:<44} {:<12} {:<10} {}",
            item.task_id.id(),
            item.status.id(),
            format_bytes(item.reclaimed_bytes),
            truncate(&item.summary, 42)
        );
    }
}

/// 生成逗号分隔的全部合法维护任务标识字符串列表。
fn valid_task_ids() -> String {
    MaintenanceTaskId::all()
        .into_iter()
        .map(MaintenanceTaskId::id)
        .collect::<Vec<_>>()
        .join(", ")
}
