//! 智能养护五合一命令行子命令实现，展示五维卡片、健康评分因子与智能建议。

use std::process::ExitCode;

use omm_domain::{SmartCarePreferences, SmartCareReport};
use omm_engine::OhMyMacEngine;

use crate::args::SmartCareArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const CARDS_TABLE_WIDTH: usize = 104; // 智能养护五维卡片表格分隔线字符宽度
const FACTORS_TABLE_WIDTH: usize = 96; // 健康评分因子表格分隔线字符宽度

/// 执行智能养护五合一编排体检并以表格或 JSON 格式输出结果。
pub async fn run_smart_care(engine: &OhMyMacEngine, args: SmartCareArgs, json: bool) -> ExitCode {
    let prefs_override = resolve_preferences_override(engine, &args);
    let report = engine
        .run_smart_care_scan(None, prefs_override, |event| {
            if !json {
                eprintln!(
                    "[{}/{}] {}",
                    event.completed_steps, event.total_steps, event.message
                );
            }
        })
        .await;

    match report {
        Ok(report) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&report));
            }
            print_smart_care_report(&report);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 根据命令行可选开关合并持久化偏好配置生成本次执行的扫描偏好。
fn resolve_preferences_override(
    engine: &OhMyMacEngine,
    args: &SmartCareArgs,
) -> Option<SmartCarePreferences> {
    if !args.deep && !args.skip_cleanup && !args.skip_updates && !args.skip_clutter {
        return None;
    }
    let mut prefs = engine.smart_care_preferences().unwrap_or_default();
    if args.deep {
        prefs.deep_scan_enabled = true;
    }
    if args.skip_cleanup {
        prefs.include_cleanup = false;
    }
    if args.skip_updates {
        prefs.include_updates = false;
    }
    if args.skip_clutter {
        prefs.include_clutter = false;
    }
    Some(prefs)
}

/// 以结构化可读表格打印智能养护健康评分、五维卡片与可执行建议。
fn print_smart_care_report(report: &SmartCareReport) {
    println!(
        "Mac Health Score: {}/100 ({})",
        report.health_score.score,
        report.health_score.grade.id()
    );
    println!("  Summary         : {}", report.health_score.summary);
    println!(
        "  Reclaimable     : {} (Safe one-click: {})",
        format_bytes(report.total_reclaimable_bytes),
        format_bytes(report.safe_reclaimable_bytes)
    );
    println!(
        "  Actionable items: {} (duration {} ms)",
        report.total_issue_count, report.duration_ms
    );

    println!("\nHealth Score Factors:");
    println!("{:<22} {:<8} {:<18} DETAIL", "KEY", "IMPACT", "TITLE");
    println!("{}", "-".repeat(FACTORS_TABLE_WIDTH));
    for factor in &report.health_score.factors {
        println!(
            "{:<22} {:>+7}  {:<18} {}",
            truncate(&factor.key, 20),
            factor.impact,
            truncate(&factor.title, 16),
            truncate(&factor.detail, 46)
        );
    }

    println!("\nSmart Care Dimensions:");
    println!(
        "{:<12} {:<14} {:<12} {:<8} HEADLINE",
        "DIMENSION", "STATUS", "RECLAIMABLE", "ISSUES"
    );
    println!("{}", "-".repeat(CARDS_TABLE_WIDTH));
    for card in &report.cards {
        println!(
            "{:<12} {:<14} {:<12} {:<8} {}",
            card.dimension.id(),
            card.status.id(),
            format_bytes(card.reclaimable_bytes),
            card.issue_count,
            truncate(&card.headline, 50)
        );
    }

    if !report.recommendations.is_empty() {
        println!("\nAssistant Recommendations:");
        for rec in &report.recommendations {
            println!(
                "  - [{}] {} -> {} ({})",
                rec.priority.id(),
                rec.title,
                rec.target_section,
                truncate(&rec.detail, 72)
            );
        }
    }
}
