//! 深度清理配置查看、忽略项管理与只读扫描命令实现。

use std::process::ExitCode;

use omm_domain::{
    CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel, CleanupScanReport,
};
use omm_engine::OhMyMacEngine;

use crate::args::{CleanupCommand, CleanupScanArgs};
use crate::output::{EXIT_CODE_REJECTED, format_bytes, print_json_result, truncate};

const CLEANUP_TABLE_RULE_WIDTH: usize = 118; // 清理候选表格分隔线字符宽度

/// 分发执行深度清理相关子命令。
pub async fn run_cleanup(engine: &OhMyMacEngine, action: CleanupCommand, json: bool) -> ExitCode {
    match action {
        CleanupCommand::Config => run_cleanup_config(engine),
        CleanupCommand::Ignore { path_or_id } => run_cleanup_ignore(engine, path_or_id, json),
        CleanupCommand::Scan(args) => run_cleanup_scan(engine, args, json).await,
    }
}

/// 输出当前持久化的深度清理 JSON 配置。
fn run_cleanup_config(engine: &OhMyMacEngine) -> ExitCode {
    let config = engine.cleanup_config();
    print_json_result(serde_json::to_string_pretty(&config))
}

/// 将指定路径或资源标识加入深度清理永久忽略列表。
fn run_cleanup_ignore(engine: &OhMyMacEngine, path_or_id: String, json: bool) -> ExitCode {
    match engine.add_cleanup_ignored_path(path_or_id) {
        Ok(config) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&config));
            }
            println!(
                "Updated ignore list ({} entries).",
                config.ignored_paths.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 执行只读深度清理扫描并按指定格式输出结果。
async fn run_cleanup_scan(engine: &OhMyMacEngine, args: CleanupScanArgs, json: bool) -> ExitCode {
    let config = match build_cleanup_config(engine, &args) {
        Ok(config) => config,
        Err(invalid_category) => {
            eprintln!(
                "Unknown category '{invalid_category}'. Valid IDs: {}",
                valid_category_ids()
            );
            return ExitCode::from(EXIT_CODE_REJECTED);
        }
    };

    let is_subset_scan =
        !args.categories.is_empty() || !args.scan_dirs.is_empty() || !args.project_roots.is_empty();
    let progress_cb = |event: omm_domain::ScanProgressEvent| {
        if !json {
            eprintln!(
                "[{}/{}] {} (items: {})",
                event.completed_steps, event.total_steps, event.message, event.discovered_count
            );
        }
    };
    let result = if is_subset_scan {
        engine
            .scan_deep_cleanup_isolated(Some(config), progress_cb)
            .await
    } else {
        engine.scan_deep_cleanup(Some(config), progress_cb).await
    };

    match result {
        Ok(report) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&report));
            }
            print_cleanup_report(&report, args.limit);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 合并持久化配置与命令行覆盖参数以生成本次扫描配置。
fn build_cleanup_config(
    engine: &OhMyMacEngine,
    args: &CleanupScanArgs,
) -> Result<CleanupConfig, String> {
    let mut config = engine.cleanup_config();
    if let Some(days) = args.stale_days {
        config.stale_project_days = days;
    }
    if !args.scan_dirs.is_empty() {
        config.scan_directories = args.scan_dirs.clone();
    }
    if !args.project_roots.is_empty() {
        config.project_roots = args.project_roots.clone();
        config.auto_detect_project_roots = false;
    }
    if !args.categories.is_empty() {
        let mut parsed = Vec::with_capacity(args.categories.len());
        for raw in &args.categories {
            let Some(category) = parse_category(raw) else {
                return Err(raw.clone());
            };
            parsed.push(category);
        }
        config.enabled_categories = parsed;
    }
    Ok(config)
}

/// 打印深度清理扫描汇总、分类统计与候选明细表。
pub(crate) fn print_cleanup_report(report: &CleanupScanReport, limit: usize) {
    println!(
        "\nDeep Cleanup Scan completed in {} ms — {} items found",
        report.duration_ms,
        report.items.len()
    );
    println!(
        "Reclaimable total: {} (Safe recommended: {})",
        format_bytes(report.total_reclaimable_bytes),
        format_bytes(report.safe_reclaimable_bytes)
    );
    if let Some(ref runtime) = report.docker_runtime {
        println!("Docker runtime   : {runtime} (connected)");
    }
    println!("\nCategory Breakdown:");
    for summary in &report.category_summaries {
        if summary.item_count == 0 && summary.status_note.is_none() {
            continue;
        }
        let note = summary
            .status_note
            .as_deref()
            .map(|text| format!(" [{text}]"))
            .unwrap_or_default();
        println!(
            "  - {:<24} {:>4} items  {:>10}{note}",
            summary.category.display_name(),
            summary.item_count,
            format_bytes(summary.reclaimable_bytes)
        );
    }
    print_cleanup_items_table(&report.items, limit);
}

/// 以表格形式打印受数量上限约束的清理候选条目明细。
fn print_cleanup_items_table(items: &[CleanupItem], limit: usize) {
    println!(
        "\n{:<12} {:<10} {:<26} {:<30} TARGET",
        "SIZE", "RISK", "CATEGORY", "TITLE"
    );
    println!("{}", "-".repeat(CLEANUP_TABLE_RULE_WIDTH));
    for item in items.iter().take(limit) {
        let risk_label = match item.risk {
            CleanupRiskLevel::Safe => "SAFE",
            CleanupRiskLevel::ReviewRequired => "REVIEW",
            CleanupRiskLevel::Protected => "PROTECTED",
        };
        println!(
            "{:<12} {:<10} {:<26} {:<30} {}",
            format_bytes(item.size_bytes),
            risk_label,
            truncate(item.category.id(), 24),
            truncate(&item.title, 28),
            truncate(&item.target_path, 48)
        );
    }
    if items.len() > limit {
        println!(
            "... and {} more (pass --limit or --json to view all)",
            items.len() - limit
        );
    }
}

/// 将用户输入的分类标识字符串解析为清理分类枚举。
fn parse_category(raw: &str) -> Option<CleanupCategory> {
    let lower = raw.trim().to_lowercase();
    CleanupCategory::all()
        .into_iter()
        .find(|category| category.id() == lower)
}

/// 生成逗号分隔的全部有效清理分类标识列表。
fn valid_category_ids() -> String {
    CleanupCategory::all()
        .into_iter()
        .map(|category| category.id())
        .collect::<Vec<_>>()
        .join(", ")
}
