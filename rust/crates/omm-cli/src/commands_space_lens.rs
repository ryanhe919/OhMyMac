//! 空间透镜命令行子命令实现，支持多层级展开、Top-N 汇总表格与 JSON 输出。

use std::path::PathBuf;
use std::process::ExitCode;

use omm_domain::{SpaceLensLevelView, SpaceLensNode, SpaceLensSessionSummary, SpaceNodeKind};
use omm_engine::{OhMyMacEngine, SPACE_LENS_MAX_LEVEL_LIMIT};
use serde::Serialize;

use crate::args::SpaceLensArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const MAX_CLI_DEPTH: usize = 8; // 命令行树形展开允许的最大层级深度
const TABLE_RULE_WIDTH: usize = 104; // 命令行空间透镜表格分隔线宽度

/// 面向 `--json` 输出的空间透镜命令行结构化响应载体。
#[derive(Debug, Serialize)]
struct SpaceLensCliReport {
    summary: SpaceLensSessionSummary,
    depth: usize,
    limit: usize,
    levels: Vec<SpaceLensLevelView>,
}

/// 执行 `omm space-lens <path> [--depth N] [--limit N] [--json]` 子命令。
pub async fn run_space_lens(engine: &OhMyMacEngine, args: SpaceLensArgs, json: bool) -> ExitCode {
    let target_path = match resolve_target_path(args.path) {
        Ok(path) => path,
        Err(message) => {
            eprintln!("Error: {message}");
            return ExitCode::FAILURE;
        }
    };
    let effective_depth = args.depth.clamp(1, MAX_CLI_DEPTH);
    let effective_limit = args.limit.clamp(1, SPACE_LENS_MAX_LEVEL_LIMIT);

    let summary = match engine.scan_space_lens(target_path, None, |_| {}).await {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let levels = collect_expanded_levels(
        engine,
        &summary.session_id,
        &summary.root_path,
        effective_depth,
        effective_limit,
    );

    if json {
        let report = SpaceLensCliReport {
            summary,
            depth: effective_depth,
            limit: effective_limit,
            levels,
        };
        return print_json_result(serde_json::to_string_pretty(&report));
    }

    print_space_lens_table(&summary, &levels, effective_depth);
    ExitCode::SUCCESS
}

/// 解析目标目录路径，未提供参数时默认使用当前用户主目录。
fn resolve_target_path(raw: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = raw {
        return Ok(path);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is not set; pass an explicit path".to_string())
}

/// 按深度优先方式展开并懒加载指定层数内的所有目录层级视图。
fn collect_expanded_levels(
    engine: &OhMyMacEngine,
    session_id: &str,
    root_path: &str,
    max_depth: usize,
    limit: usize,
) -> Vec<SpaceLensLevelView> {
    let mut levels = Vec::new();
    let mut stack: Vec<(String, usize)> = vec![(root_path.to_string(), 1)];

    while let Some((dir_path, depth)) = stack.pop() {
        let Ok(level) =
            engine.query_space_lens_level(session_id, PathBuf::from(&dir_path).as_path(), limit)
        else {
            continue;
        };
        if depth < max_depth {
            let child_dirs: Vec<String> = level
                .nodes
                .iter()
                .filter(|node| node.kind == SpaceNodeKind::Directory && node.has_children)
                .map(|node| node.path.clone())
                .collect();
            for child in child_dirs.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        levels.push(level);
    }
    levels
}

/// 以清晰的分层缩进表格形式输出空间透镜扫描摘要与各级占用排行。
fn print_space_lens_table(
    summary: &SpaceLensSessionSummary,
    levels: &[SpaceLensLevelView],
    depth: usize,
) {
    println!(
        "Space Lens — {} (total: {}, files: {}, dirs: {}, hardlinks deduped: {}, restricted: {}, {} ms)",
        summary.root_path,
        format_bytes(summary.total_scanned_bytes),
        summary.total_files,
        summary.total_directories,
        summary.hardlink_dedup_count,
        summary.restricted_dir_count,
        summary.duration_ms
    );
    println!(
        "Volume {} — used: {} / {} (available: {}, purgeable: {})",
        summary.volume_breakdown.volume_path,
        format_bytes(summary.volume_breakdown.used_bytes),
        format_bytes(summary.volume_breakdown.total_bytes),
        format_bytes(summary.volume_breakdown.available_bytes),
        format_bytes(summary.volume_breakdown.purgeable_bytes)
    );
    println!(
        "\n{:<11} {:<7} {:<10} {:<12} NAME (depth={})",
        "SIZE", "SHARE", "ITEMS", "KIND/FLAGS", depth
    );
    println!("{}", "-".repeat(TABLE_RULE_WIDTH));

    for level in levels {
        let indent_level = level.breadcrumbs.len().saturating_sub(1);
        let indent = "  ".repeat(indent_level);
        if indent_level > 0 {
            println!("{indent}▸ {}", level.current_path);
        }
        for node in &level.nodes {
            print_level_node_row(node, &indent);
        }
    }
}

/// 打印单条空间透镜节点的占用大小、占比、条目数、类型标志与截断名称。
fn print_level_node_row(node: &SpaceLensNode, indent: &str) {
    let kind_flag = format_node_kind_flag(node);
    let share_pct = format!("{:5.1}%", node.share_of_parent * 100.0);
    println!(
        "{:<11} {:<7} {:<10} {:<12} {}{}",
        format_bytes(node.size_bytes),
        share_pct,
        node.item_count,
        kind_flag,
        indent,
        truncate(&node.name, 48)
    );
}

/// 生成单条节点的紧凑类型与只读/受限状态标志文本。
pub(crate) fn format_node_kind_flag(node: &SpaceLensNode) -> &'static str {
    if node.is_protected {
        "PROTECTED"
    } else if node.is_restricted {
        "RESTRICTED"
    } else {
        match node.kind {
            SpaceNodeKind::Directory => "DIR",
            SpaceNodeKind::File => "FILE",
            SpaceNodeKind::AppBundle => "APP",
            SpaceNodeKind::OtherAggregated => "OTHER",
        }
    }
}
