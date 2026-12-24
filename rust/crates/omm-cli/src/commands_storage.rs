//! 操作历史查看与跨模块全局忽略清单管理命令行子命令实现。

use std::process::ExitCode;

use omm_domain::{
    ActivityEvent, ActivityModule, ActivitySummary, IgnoreMatchKind, IgnoreRule, IgnoreScope,
    NewIgnoreRule, infer_ignore_match_kind,
};
use omm_engine::OhMyMacEngine;

use crate::args::{HistoryArgs, IgnoreAddArgs, IgnoreCommand};
use crate::output::{EXIT_CODE_REJECTED, format_bytes, print_json_result, truncate};

const HISTORY_TABLE_WIDTH: usize = 112; // 活动历史输出表格分隔线字符宽度
const IGNORE_TABLE_WIDTH: usize = 114; // 忽略规则输出表格分隔线字符宽度

/// 执行操作历史列表或汇总统计子命令。
pub fn run_history(engine: &OhMyMacEngine, args: HistoryArgs, json: bool) -> ExitCode {
    if args.summary {
        return run_history_summary(engine, json);
    }

    let module_filter = match args.module.as_deref() {
        Some(raw) => match ActivityModule::from_id(raw) {
            Some(parsed) => Some(parsed),
            None => {
                eprintln!(
                    "Unknown module '{raw}'. Valid IDs: {}",
                    valid_activity_module_ids()
                );
                return ExitCode::from(EXIT_CODE_REJECTED);
            }
        },
        None => None,
    };

    match engine.list_activities(args.limit, module_filter) {
        Ok(events) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&events));
            }
            print_history_table(&events);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 分发执行全局忽略清单的列表、新增与移除子命令。
pub fn run_ignore(engine: &OhMyMacEngine, action: IgnoreCommand, json: bool) -> ExitCode {
    match action {
        IgnoreCommand::List { scope } => run_ignore_list(engine, scope.as_deref(), json),
        IgnoreCommand::Add(args) => run_ignore_add(engine, args, json),
        IgnoreCommand::Remove { id } => run_ignore_remove(engine, &id, json),
    }
}

/// 输出全部持久化活动历史的聚合统计摘要。
fn run_history_summary(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    match engine.activity_summary() {
        Ok(summary) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&summary));
            }
            print_history_summary(&summary);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 查询并输出全局或指定作用域的忽略规则列表。
fn run_ignore_list(engine: &OhMyMacEngine, scope_raw: Option<&str>, json: bool) -> ExitCode {
    let scope_filter = match scope_raw {
        Some(raw) => match IgnoreScope::from_id(raw) {
            Some(parsed) => Some(parsed),
            None => {
                eprintln!(
                    "Unknown scope '{raw}'. Valid IDs: {}",
                    valid_ignore_scope_ids()
                );
                return ExitCode::from(EXIT_CODE_REJECTED);
            }
        },
        None => None,
    };

    match engine.list_ignore_rules(scope_filter) {
        Ok(rules) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&rules));
            }
            print_ignore_table(&rules);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 解析参数并新增一条跨模块忽略规则。
fn run_ignore_add(engine: &OhMyMacEngine, args: IgnoreAddArgs, json: bool) -> ExitCode {
    let Some(scope) = IgnoreScope::from_id(&args.scope) else {
        eprintln!(
            "Unknown scope '{}'. Valid IDs: {}",
            args.scope,
            valid_ignore_scope_ids()
        );
        return ExitCode::from(EXIT_CODE_REJECTED);
    };

    let match_kind = match args.match_kind.as_deref() {
        Some(raw) => match IgnoreMatchKind::from_id(raw) {
            Some(parsed) => parsed,
            None => {
                eprintln!("Unknown match kind '{raw}'. Valid IDs: path_prefix, exact_id");
                return ExitCode::from(EXIT_CODE_REJECTED);
            }
        },
        None => infer_ignore_match_kind(&args.target),
    };

    let request = NewIgnoreRule {
        scope,
        match_kind,
        target: args.target,
        note: args.note,
    };

    match engine.add_ignore_rule(request) {
        Ok(rule) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&rule));
            }
            println!(
                "Added ignore rule {} [{} / {}]: {}",
                rule.id,
                rule.scope.id(),
                rule.match_kind.id(),
                rule.target
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(EXIT_CODE_REJECTED)
        }
    }
}

/// 按唯一标识移除指定的全局忽略规则。
fn run_ignore_remove(engine: &OhMyMacEngine, id: &str, json: bool) -> ExitCode {
    match engine.remove_ignore_rule(id) {
        Ok(removed) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&serde_json::json!({
                    "id": id,
                    "removed": removed,
                })));
            }
            if removed {
                println!("Removed ignore rule {id}.");
                ExitCode::SUCCESS
            } else {
                eprintln!("Ignore rule '{id}' not found.");
                ExitCode::from(EXIT_CODE_REJECTED)
            }
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(EXIT_CODE_REJECTED)
        }
    }
}

/// 以表格形式打印操作历史记录列表。
fn print_history_table(events: &[ActivityEvent]) {
    if events.is_empty() {
        println!("No activity history recorded yet.");
        return;
    }
    println!(
        "{:<24} {:<14} {:<10} {:<10} {:<6} TITLE",
        "ID", "MODULE", "STATUS", "FREED", "ITEMS"
    );
    println!("{}", "-".repeat(HISTORY_TABLE_WIDTH));
    for event in events {
        println!(
            "{:<24} {:<14} {:<10} {:<10} {:<6} {}",
            truncate(&event.id, 22),
            event.module.id(),
            event.status.id(),
            format_bytes(event.reclaimed_bytes),
            event.item_count,
            truncate(&event.title, 44)
        );
    }
}

/// 打印历史活动累计释放空间及模块明细摘要。
fn print_history_summary(summary: &ActivitySummary) {
    println!("Activity History Summary");
    println!("  Total events    : {}", summary.total_events);
    println!(
        "  Total reclaimed : {}",
        format_bytes(summary.total_reclaimed_bytes)
    );
    println!("  Items processed : {}", summary.total_items_processed);
    if !summary.module_totals.is_empty() {
        println!("\nBy Module:");
        for total in &summary.module_totals {
            println!(
                "  - {:<14} {:>4} events  {:>10}",
                total.module.id(),
                total.event_count,
                format_bytes(total.reclaimed_bytes)
            );
        }
    }
}

/// 以表格形式打印全局忽略规则列表。
fn print_ignore_table(rules: &[IgnoreRule]) {
    if rules.is_empty() {
        println!("Ignore list is empty.");
        return;
    }
    println!("{:<24} {:<14} {:<12} TARGET", "ID", "SCOPE", "MATCH_KIND");
    println!("{}", "-".repeat(IGNORE_TABLE_WIDTH));
    for rule in rules {
        println!(
            "{:<24} {:<14} {:<12} {}",
            truncate(&rule.id, 22),
            rule.scope.id(),
            rule.match_kind.id(),
            truncate(&rule.target, 56)
        );
    }
}

/// 生成逗号分隔的全部合法活动模块标识文本。
fn valid_activity_module_ids() -> String {
    ActivityModule::all()
        .into_iter()
        .map(ActivityModule::id)
        .collect::<Vec<_>>()
        .join(", ")
}

/// 生成逗号分隔的全部合法忽略作用域标识文本。
fn valid_ignore_scope_ids() -> String {
    IgnoreScope::all()
        .into_iter()
        .map(IgnoreScope::id)
        .collect::<Vec<_>>()
        .join(", ")
}
