//! 系统扩展、插件与浏览器扩展盘点命令行子命令实现。

use std::process::ExitCode;

use omm_domain::{ExtensionCategory, ExtensionInventory};
use omm_engine::OhMyMacEngine;

use crate::args::{ExtensionsCommand, ExtensionsListArgs};
use crate::output::{EXIT_CODE_REJECTED, format_bytes, print_json_result, truncate};

const EXTENSIONS_TABLE_WIDTH: usize = 114; // 扩展清单表格分隔线字符宽度

/// 分发执行扩展与插件管理子命令。
pub async fn run_extensions(
    engine: &OhMyMacEngine,
    action: ExtensionsCommand,
    json: bool,
) -> ExitCode {
    match action {
        ExtensionsCommand::List(args) => run_extensions_list(engine, args, json).await,
    }
}

/// 扫描并按可选分类过滤输出系统扩展、传统插件、音频插件与浏览器扩展清单。
async fn run_extensions_list(
    engine: &OhMyMacEngine,
    args: ExtensionsListArgs,
    json: bool,
) -> ExitCode {
    let filter_category = match args.category.as_deref() {
        Some(raw) => match ExtensionCategory::from_id(raw) {
            Some(cat) => Some(cat),
            None => {
                eprintln!(
                    "Unknown extension category '{raw}'. Valid categories: {}",
                    valid_category_ids()
                );
                return ExitCode::from(EXIT_CODE_REJECTED);
            }
        },
        None => None,
    };

    let mut inventory = match engine.scan_extensions().await {
        Ok(inv) => inv,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(target_cat) = filter_category {
        apply_category_filter(&mut inventory, target_cat);
    }

    if json {
        return print_json_result(serde_json::to_string_pretty(&inventory));
    }

    print_extensions_table(&inventory);
    ExitCode::SUCCESS
}

/// 按目标分类过滤扩展清单并重算汇总统计计数与体积。
fn apply_category_filter(inventory: &mut ExtensionInventory, target: ExtensionCategory) {
    inventory.items.retain(|item| item.category == target);
    inventory.total_size_bytes = inventory
        .items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    inventory.enabled_count = inventory
        .items
        .iter()
        .filter(|item| item.is_enabled)
        .count() as u32;
    inventory.removable_count = inventory
        .items
        .iter()
        .filter(|item| item.can_remove && !item.is_protected)
        .count() as u32;
}

/// 以表格格式输出扩展清单汇总统计、明细行与扫描告警。
pub(crate) fn print_extensions_table(inventory: &ExtensionInventory) {
    println!(
        "Extensions: {} total, {} enabled, {} removable ({})",
        inventory.items.len(),
        inventory.enabled_count,
        inventory.removable_count,
        format_bytes(inventory.total_size_bytes)
    );
    println!(
        "\n{:<25} {:<15} {:<9} {:<10} NAME / HOST",
        "CATEGORY", "SCOPE", "STATE", "SIZE"
    );
    println!("{}", "-".repeat(EXTENSIONS_TABLE_WIDTH));
    for item in &inventory.items {
        let state = if item.is_protected {
            "locked"
        } else if item.is_enabled {
            "enabled"
        } else {
            "disabled"
        };
        let suffix = item
            .browser_name
            .as_deref()
            .or(item.host_app_name.as_deref())
            .map(|host| format!(" ({host})"))
            .unwrap_or_default();
        let label = format!("{}{suffix}", item.name);
        println!(
            "{:<25} {:<15} {:<9} {:<10} {}",
            item.category.id(),
            item.scope.id(),
            state,
            format_bytes(item.size_bytes),
            truncate(&label, 48)
        );
    }
    if !inventory.warnings.is_empty() {
        println!("\nWarnings:");
        for warning in &inventory.warnings {
            println!("  - {warning}");
        }
    }
}

/// 生成逗号分隔的全部合法扩展分类标识字符串列表。
fn valid_category_ids() -> String {
    ExtensionCategory::all()
        .into_iter()
        .map(ExtensionCategory::id)
        .collect::<Vec<_>>()
        .join(", ")
}
