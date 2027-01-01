//! 个人杂乱文件整理命令行子命令实现（支持自定义扫描路径、四种重复保留策略与 JSON 输出）。

use std::process::ExitCode;

use omm_domain::{ClutterScanReport, ClutterScanRequest, DuplicateRetentionPolicy};
use omm_engine::OhMyMacEngine;

use crate::args::ClutterArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const CLUTTER_TABLE_WIDTH: usize = 112; // 杂乱整理命令行表格分隔线宽度
const BYTES_PER_MB: u64 = 1_000_000; // 十进制兆字节换算系数（与 macOS Finder 一致）

/// 执行 omm clutter 子命令并按 JSON 或结构化摘要表格输出结果。
pub async fn run_clutter(engine: &OhMyMacEngine, args: ClutterArgs, json: bool) -> ExitCode {
    let Some(policy) = DuplicateRetentionPolicy::from_id(&args.policy) else {
        eprintln!(
            "Error: invalid duplicate retention policy '{}'; expected newest, oldest, shortest, or documents",
            args.policy
        );
        return ExitCode::FAILURE;
    };

    let scan_roots: Vec<String> = args
        .paths
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let request = ClutterScanRequest {
        scan_roots,
        include_downloads: true,
        include_duplicates: true,
        include_large_old: true,
        include_ai_clutter: true,
        duplicate_policy: policy,
        large_file_min_bytes: args.min_mb.saturating_mul(BYTES_PER_MB),
        large_file_min_days: args.min_days,
        operation_id: None,
    };

    match engine.scan_clutter(request, |_| {}).await {
        Ok(report) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&report));
            }
            print_clutter_report(&report, policy, args.limit);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以表格形式打印下载归类、重复文件、大旧文件与 AI 杂乱的四维扫描摘要。
pub(crate) fn print_clutter_report(
    report: &ClutterScanReport,
    policy: DuplicateRetentionPolicy,
    limit: usize,
) {
    println!(
        "My Clutter Scan ({} ms) — policy: {}, reclaimable: {}",
        report.duration_ms,
        policy.id(),
        format_bytes(report.total_reclaimable_bytes)
    );
    println!(
        "Counts — downloads: {}, duplicates: {}, large&old: {}, ai_clutter: {}, external_volumes: {}",
        report.downloads.len(),
        report.duplicates.len(),
        report.large_old_files.len(),
        report.ai_clutter.len(),
        report.available_volumes.len()
    );
    if !report.warnings.is_empty() {
        for warning in &report.warnings {
            println!("Warning: {warning}");
        }
    }

    print_downloads_section(report, limit);
    print_duplicates_section(report, limit);
    print_cleanup_items_section("Large & Old Files", &report.large_old_files, limit);
    print_cleanup_items_section("AI Models & Agent Caches", &report.ai_clutter, limit);
}

/// 打印下载目录来源归类结果表格。
fn print_downloads_section(report: &ClutterScanReport, limit: usize) {
    println!("\nDownloads ({}):", report.downloads.len());
    if report.downloads.is_empty() {
        println!("  (none)");
        return;
    }
    println!(
        "{:<16} {:<12} {:<11} {:<28} PATH",
        "SOURCE", "KIND", "SIZE", "TITLE"
    );
    println!("{}", "-".repeat(CLUTTER_TABLE_WIDTH));
    for item in report.downloads.iter().take(limit) {
        println!(
            "{:<16} {:<12} {:<11} {:<28} {}",
            truncate(&item.source_label, 16),
            item.item_kind.id(),
            format_bytes(item.size_bytes),
            truncate(&item.title, 28),
            truncate(&item.path, 40)
        );
    }
}

/// 打印重复文件分组、主副本保护标记与冗余副本表格。
fn print_duplicates_section(report: &ClutterScanReport, limit: usize) {
    println!("\nDuplicates ({}):", report.duplicates.len());
    if report.duplicates.is_empty() {
        println!("  (none)");
        return;
    }
    println!("{:<10} {:<11} {:<28} PATH", "ROLE", "SIZE", "TITLE");
    println!("{}", "-".repeat(CLUTTER_TABLE_WIDTH));
    for item in report.duplicates.iter().take(limit) {
        let role = if item.is_group_primary {
            "PRIMARY"
        } else {
            "DUPLICATE"
        };
        println!(
            "{:<10} {:<11} {:<28} {}",
            role,
            format_bytes(item.size_bytes),
            truncate(&item.title, 28),
            truncate(&item.target_path, 54)
        );
    }
}

/// 打印大旧文件或 AI 杂乱清理项表格。
fn print_cleanup_items_section(heading: &str, items: &[omm_domain::CleanupItem], limit: usize) {
    println!("\n{heading} ({}):", items.len());
    if items.is_empty() {
        println!("  (none)");
        return;
    }
    println!("{:<18} {:<11} {:<28} PATH", "SUBCATEGORY", "SIZE", "TITLE");
    println!("{}", "-".repeat(CLUTTER_TABLE_WIDTH));
    for item in items.iter().take(limit) {
        println!(
            "{:<18} {:<11} {:<28} {}",
            truncate(&item.subcategory, 18),
            format_bytes(item.size_bytes),
            truncate(&item.title, 28),
            truncate(&item.target_path, 48)
        );
    }
}
