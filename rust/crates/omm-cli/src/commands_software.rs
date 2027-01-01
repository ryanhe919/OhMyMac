//! 软件资产扫描、空间检查、更新检测、Cask 接管与路径安全校验命令实现。

use std::path::Path;
use std::process::ExitCode;

use omm_domain::{
    AppStorageBreakdown, BrewOutdatedEntry, GlobalSpaceReport, InstallSource, SoftwareItem,
};
use omm_engine::{BrewAdoptCaskRequest, OhMyMacEngine};

use crate::args::AdoptCaskArgs;
use crate::output::{EXIT_CODE_REJECTED, format_bytes, print_json_result, truncate};

const SCAN_TABLE_RULE_WIDTH: usize = 104; // 软件列表表格分隔线字符宽度
const SPACE_TOP_LIMIT: usize = 10; // 全局空间摘要各分组展示条目上限

/// 输出核心引擎健康状态与已注册提供者信息。
pub fn run_ping(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let health = engine.health();
    if json {
        return print_json_result(serde_json::to_string_pretty(&health));
    }
    println!("OhMyMac Core v{}", health.engine_version);
    println!("Target    : {}", health.rust_target);
    println!("Providers : {}", health.registered_providers.join(", "));
    ExitCode::SUCCESS
}

/// 扫描本机已安装应用与 Homebrew 软件包并输出结果。
pub async fn run_scan(engine: &OhMyMacEngine, limit: usize, json: bool) -> ExitCode {
    let result = engine
        .scan_all(|event| {
            if !json {
                eprintln!(
                    "[{}/{}] {} (discovered: {})",
                    event.completed_steps, event.total_steps, event.message, event.discovered_count
                );
            }
        })
        .await;

    match result {
        Ok(items) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&items));
            }
            print_scan_table(&items, limit);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以表格形式打印已安装软件汇总与明细行。
pub(crate) fn print_scan_table(items: &[SoftwareItem], limit: usize) {
    let independent = count_by_source(items, InstallSource::AppBundle);
    let mas = count_by_source(items, InstallSource::AppStore);
    let system = count_by_source(items, InstallSource::System);
    let formula = count_by_source(items, InstallSource::HomebrewFormula);
    let formula_req = items
        .iter()
        .filter(|item| {
            item.source == InstallSource::HomebrewFormula && item.installed_on_request == Some(true)
        })
        .count();
    let cask = count_by_source(items, InstallSource::HomebrewCask);

    println!(
        "\nSummary: {} total (independent: {}, App Store: {}, System: {}, Brew Cask: {}, Formula: {} [{} explicit])",
        items.len(),
        independent,
        mas,
        system,
        cask,
        formula,
        formula_req
    );
    println!(
        "{:<28} {:<16} {:<14} {:<10} PATH",
        "NAME", "SOURCE", "VERSION", "SIZE"
    );
    println!("{}", "-".repeat(SCAN_TABLE_RULE_WIDTH));
    for item in items.iter().take(limit) {
        println!(
            "{:<28} {:<16} {:<14} {:<10} {}",
            truncate(&item.name, 26),
            format!("{:?}", item.source),
            truncate(item.version.as_deref().unwrap_or("-"), 12),
            format_bytes(item.disk_bytes.unwrap_or(0)),
            item.install_path
        );
    }
    if items.len() > limit {
        println!(
            "... and {} more (pass --limit or --json to view all)",
            items.len() - limit
        );
    }
}

/// 统计软件列表中属于指定安装来源的条目数量。
fn count_by_source(items: &[SoftwareItem], source: InstallSource) -> usize {
    items.iter().filter(|item| item.source == source).count()
}

/// 按关键字查找应用并检查其关联目录与存储明细。
pub async fn run_inspect(engine: &OhMyMacEngine, query: String, json: bool) -> ExitCode {
    let Ok(items) = engine.scan_all(|_| {}).await else {
        eprintln!("Error: failed to scan installed software");
        return ExitCode::FAILURE;
    };
    let Some(target) = find_matching_software(items, &query) else {
        eprintln!("No software matched '{query}'");
        return ExitCode::from(EXIT_CODE_REJECTED);
    };

    match engine.inspect_app_storage(&target.id).await {
        Ok(breakdown) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&breakdown));
            }
            print_storage_breakdown(&target, &breakdown);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 在已安装软件列表中按标识、名称或 Bundle ID 模糊匹配目标条目。
pub(crate) fn find_matching_software(
    items: Vec<SoftwareItem>,
    query: &str,
) -> Option<SoftwareItem> {
    let lowered = query.to_ascii_lowercase();
    items.into_iter().find(|item| {
        item.id.to_ascii_lowercase() == lowered
            || item.name.to_ascii_lowercase().contains(&lowered)
            || item
                .bundle_id
                .as_deref()
                .is_some_and(|bundle_id| bundle_id.to_ascii_lowercase().contains(&lowered))
    })
}

/// 打印单个应用的存储占用分类与全部关联产物路径。
pub(crate) fn print_storage_breakdown(target: &SoftwareItem, breakdown: &AppStorageBreakdown) {
    println!(
        "{} ({:?}, v{})",
        target.name,
        target.source,
        target.version.as_deref().unwrap_or("-")
    );
    println!(
        "Binary: {} | Caches: {} | UserData: {} | Other: {} | Restricted skipped: {}",
        format_bytes(breakdown.binary_bytes),
        format_bytes(breakdown.cache_bytes),
        format_bytes(breakdown.user_data_bytes),
        format_bytes(breakdown.other_bytes),
        breakdown.restricted_dir_count
    );
    for artifact in &breakdown.artifacts {
        println!(
            "  [{:?}/{:?}] {:<10} {} ({})",
            artifact.confidence,
            artifact.category,
            format_bytes(artifact.size_bytes.unwrap_or(0)),
            artifact.path,
            artifact.reason
        );
    }
}

/// 扫描全局应用缓存、快捷清理项与孤立残留并输出结果。
pub async fn run_space(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    match engine.scan_global_space().await {
        Ok(report) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&report));
            }
            print_space_report(&report);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以分区摘要形式打印全局可回收空间扫描报告。
pub(crate) fn print_space_report(report: &GlobalSpaceReport) {
    println!(
        "Reclaimable Summary: App Caches {} ({} apps) | Quick Clean (ShipIt/Brew) {} ({} items) | Orphan Leftovers {} ({} groups) | Restricted skipped: {}",
        format_bytes(report.total_cache_bytes),
        report.app_cache_summaries.len(),
        format_bytes(report.total_quick_clean_bytes),
        report.quick_clean_items.len(),
        format_bytes(report.total_orphan_bytes),
        report.orphan_groups.len(),
        report.restricted_dir_count
    );
    println!("\nTop App Caches:");
    for summary in report.app_cache_summaries.iter().take(SPACE_TOP_LIMIT) {
        println!(
            "  {:<26} {:<10} ({} items · {})",
            truncate(&summary.app_name, 24),
            format_bytes(summary.cache_bytes),
            summary.artifact_count,
            summary.categories_summary
        );
    }
    println!("\nQuick Clean (ShipIt / Homebrew Cache):");
    for item in report.quick_clean_items.iter().take(SPACE_TOP_LIMIT) {
        println!(
            "  {:<34} {:<10} {}",
            truncate(&item.display_name, 32),
            format_bytes(item.size_bytes.unwrap_or(0)),
            item.path
        );
    }
    println!("\nOrphan Leftovers:");
    for group in report.orphan_groups.iter().take(SPACE_TOP_LIMIT) {
        println!(
            "  [{:?}] {:<24} {:<10} ({} items)",
            group.confidence,
            truncate(&group.inferred_name, 22),
            format_bytes(group.total_bytes),
            group.artifacts.len()
        );
    }
}

/// 检查可更新的 Homebrew Formula 与 Cask 软件包并输出结果。
pub async fn run_brew_outdated(engine: &OhMyMacEngine, greedy: bool, json: bool) -> ExitCode {
    let _ = engine.scan_all(|_| {}).await;
    match engine.check_brew_outdated(greedy).await {
        Ok(entries) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&entries));
            }
            print_brew_outdated(&entries);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 打印可更新的 Homebrew 软件包清单。
pub(crate) fn print_brew_outdated(entries: &[BrewOutdatedEntry]) {
    println!("Found {} outdated Homebrew entries:", entries.len());
    for entry in entries {
        let kind = if entry.is_cask {
            "Cask"
        } else if entry.installed_on_request {
            "Formula (explicit)"
        } else {
            "Formula (dep)"
        };
        println!(
            "  {:<26} {:<20} {} -> {}",
            entry.token,
            kind,
            entry.installed_versions.join(","),
            entry.current_version
        );
    }
}

/// 通过 Homebrew Cask 接管或强制覆写现有独立应用。
pub async fn run_adopt_cask(engine: &OhMyMacEngine, args: AdoptCaskArgs) -> ExitCode {
    if args.force && !args.yes && !confirm_force_adopt(&args.token) {
        eprintln!("已取消。");
        return ExitCode::SUCCESS;
    }
    let request = BrewAdoptCaskRequest {
        operation_id: format!("cli-adopt-{}", args.token),
        token: args.token,
        appdir: args.appdir,
        force_overwrite: args.force,
    };
    let result = engine
        .run_brew_adopt_cask_with_askpass(
            request,
            |event| {
                if event.stream == "stderr" {
                    eprintln!("{}", event.line);
                } else {
                    println!("{}", event.line);
                }
            },
            None,
        )
        .await;

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 在执行强制覆写安装前通过交互式提示请求用户确认。
fn confirm_force_adopt(token: &str) -> bool {
    eprint!(
        "高危操作确认：将执行 `brew install --cask --force {token}` 覆盖现有 .app 本体，确认继续？[y/N] "
    );
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok()
        && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// 评估目标路径是否通过删除安全守卫并返回对应退出码。
pub fn run_check_safety(engine: &OhMyMacEngine, path: &Path, json: bool) -> ExitCode {
    match engine.validate_removable_path(path) {
        Ok(()) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "path": path.display().to_string(),
                        "removable": true,
                    })
                );
            } else {
                println!("ALLOWED: {} passed safety checks", path.display());
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "path": path.display().to_string(),
                        "removable": false,
                        "reason": err.to_string(),
                    })
                );
            } else {
                eprintln!("BLOCKED: {err}");
            }
            ExitCode::from(EXIT_CODE_REJECTED)
        }
    }
}
