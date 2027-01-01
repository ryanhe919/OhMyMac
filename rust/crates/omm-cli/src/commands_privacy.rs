//! 隐私痕迹扫描、选择性清理与持久化 Cookie 站点白名单管理命令行子命令实现。

use std::process::ExitCode;

use omm_domain::{PrivacyCleanReport, PrivacyScanReport};
use omm_engine::OhMyMacEngine;
use serde::Serialize;

use crate::args::{PrivacyCleanArgs, PrivacyCommand, PrivacyWhitelistCommand};
use crate::output::{format_bytes, print_json_result, truncate};

const PRIVACY_TABLE_WIDTH: usize = 112; // 隐私痕迹扫描结果表格分隔线宽度

/// 面向 `--json` 输出的 Cookie 白名单变更响应载荷。
#[derive(Debug, Serialize)]
struct WhitelistPayload {
    domains: Vec<String>,
}

/// 路由执行 `omm privacy scan|clean|whitelist` 子命令。
pub async fn run_privacy(engine: &OhMyMacEngine, action: PrivacyCommand, json: bool) -> ExitCode {
    match action {
        PrivacyCommand::Scan => run_privacy_scan(engine, json).await,
        PrivacyCommand::Clean(args) => run_privacy_clean(engine, args, json).await,
        PrivacyCommand::Whitelist { action } => run_privacy_whitelist(engine, action, json),
    }
}

/// 执行 `omm privacy scan [--json]` 只读扫描并输出结构化或表格视图。
async fn run_privacy_scan(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let report = match engine.scan_privacy_traces(None).await {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&report));
    }
    print_scan_table(&report);
    ExitCode::SUCCESS
}

/// 执行 `omm privacy clean --ids ... [--dry-run] [--json]` 选择性隐私清理。
async fn run_privacy_clean(engine: &OhMyMacEngine, args: PrivacyCleanArgs, json: bool) -> ExitCode {
    let report = match engine
        .clean_privacy_traces(args.ids, args.dry_run, None)
        .await
    {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let exit_code = if report.failed_count > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    if json {
        let code = print_json_result(serde_json::to_string_pretty(&report));
        return if exit_code != ExitCode::SUCCESS {
            exit_code
        } else {
            code
        };
    }
    print_clean_table(&report);
    exit_code
}

/// 执行 `omm privacy whitelist list|add|remove [--json]` 持久化 Cookie 白名单管理。
fn run_privacy_whitelist(
    engine: &OhMyMacEngine,
    action: PrivacyWhitelistCommand,
    json: bool,
) -> ExitCode {
    let result = match action {
        PrivacyWhitelistCommand::List => engine.list_cookie_whitelist(),
        PrivacyWhitelistCommand::Add { domain } => engine.add_cookie_whitelist_domain(&domain),
        PrivacyWhitelistCommand::Remove { domain } => {
            engine.remove_cookie_whitelist_domain(&domain)
        }
    };
    let domains = match result {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&WhitelistPayload { domains }));
    }
    if domains.is_empty() {
        println!("Cookie whitelist is empty.");
    } else {
        println!("Cookie whitelist ({} domain(s)):", domains.len());
        for domain in domains {
            println!("  - {domain}");
        }
    }
    ExitCode::SUCCESS
}

/// 以清晰表格格式打印隐私扫描汇总、运行中浏览器告警及明细条目。
pub(crate) fn print_scan_table(report: &PrivacyScanReport) {
    println!(
        "Privacy Traces Scan — {} finding(s), {} items, {}, {} ms",
        report.findings.len(),
        report.total_item_count,
        format_bytes(report.total_size_bytes),
        report.duration_ms
    );
    if !report.running_browsers.is_empty() {
        let names: Vec<&str> = report
            .running_browsers
            .iter()
            .map(|b| b.display_name())
            .collect();
        println!("Running browsers (guarded/locked): {}", names.join(", "));
    }
    if report.safari_fda_restricted {
        println!("Notice: Safari privacy data requires Full Disk Access (gracefully degraded).");
    }
    if !report.cookie_whitelist.is_empty() {
        println!("Cookie whitelist: {}", report.cookie_whitelist.join(", "));
    }
    println!(
        "\n{:<10} {:<10} {:<8} {:<10} {:<32} ID",
        "STATUS", "SIZE", "ITEMS", "PROTECTED", "TITLE"
    );
    println!("{}", "-".repeat(PRIVACY_TABLE_WIDTH));
    for item in &report.findings {
        let status = if item.browser_running {
            "RUNNING"
        } else if item.is_selectable {
            "READY"
        } else {
            "LOCKED"
        };
        println!(
            "{:<10} {:<10} {:<8} {:<10} {:<32} {}",
            status,
            format_bytes(item.size_bytes),
            item.item_count,
            item.whitelisted_cookie_count,
            truncate(&item.title, 32),
            item.id
        );
    }
}

/// 以简洁表格格式打印隐私清理或预演执行的汇总及逐项回执。
pub(crate) fn print_clean_table(report: &PrivacyCleanReport) {
    let mode = if report.dry_run { "DRY-RUN" } else { "CLEAN" };
    println!(
        "Privacy Cleanup [{mode}] — cleaned: {}, skipped: {}, failed: {}, reclaimed: {}, {} ms",
        report.cleaned_count,
        report.skipped_count,
        report.failed_count,
        format_bytes(report.total_reclaimed_bytes),
        report.duration_ms
    );
    for outcome in &report.outcomes {
        if outcome.succeeded {
            println!(
                "  [OK]   {} — removed {} item(s), reclaimed {}, preserved {} whitelisted cookie(s)",
                outcome.finding_id,
                outcome.items_removed,
                format_bytes(outcome.bytes_reclaimed),
                outcome.preserved_whitelisted_cookies
            );
        } else if let Some(ref reason) = outcome.skipped_reason {
            println!("  [SKIP] {} — {reason}", outcome.finding_id);
        } else if let Some(ref err) = outcome.error {
            eprintln!("  [FAIL] {} — {err}", outcome.finding_id);
        }
    }
}
