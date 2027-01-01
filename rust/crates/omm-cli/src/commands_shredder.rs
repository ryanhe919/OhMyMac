//! 文件粉碎命令行子命令实现，默认无写入 dry-run 预演，仅在显式传递 `--force` 时执行不可逆覆写删除。

use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;

use omm_domain::{
    ShredExecutionReport, ShredOverwriteMode, ShredPlanReport, ShredTargetInspection,
    ShredTargetKind, ShredTargetSafety,
};
use omm_engine::OhMyMacEngine;
use serde::Serialize;

use crate::args::ShredArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const TABLE_RULE_WIDTH: usize = 104; // 命令行粉碎计划表格分隔线宽度

/// 面向 `--json` 输出的文件粉碎命令行结构化响应载体。
#[derive(Debug, Serialize)]
struct ShredCliPayload {
    dry_run: bool,
    mode: ShredOverwriteMode,
    plan: ShredPlanReport,
    execution: ShredExecutionReport,
}

/// 执行 `omm shred <paths...> [--passes 1|3] [--force] [--json]` 子命令。
pub async fn run_shred(engine: &OhMyMacEngine, args: ShredArgs, json: bool) -> ExitCode {
    let mode = match ShredOverwriteMode::from_passes(args.passes) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let deduped_paths = deduplicate_cli_paths(args.paths);

    let plan = match engine.inspect_shred_targets(deduped_paths.clone()).await {
        Ok(plan) => plan,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let execution = if args.force {
        match engine
            .execute_shred_targets(deduped_paths, mode, true, None, |_| {})
            .await
        {
            Ok(report) => report,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match engine.dry_run_shred_targets(deduped_paths, mode).await {
            Ok(report) => report,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    };

    let has_failures = plan.blocked_count > 0 || execution.failed_count > 0;
    if json {
        let payload = ShredCliPayload {
            dry_run: !args.force,
            mode,
            plan,
            execution,
        };
        let code = print_json_result(serde_json::to_string_pretty(&payload));
        return if has_failures {
            ExitCode::FAILURE
        } else {
            code
        };
    }

    print_shred_report(&plan, &execution, args.force);
    if has_failures {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// 以清晰易读的表格形式输出粉碎预检计划、APFS 限制声明与执行结果摘要。
fn print_shred_report(plan: &ShredPlanReport, execution: &ShredExecutionReport, force: bool) {
    let mode_label = if force { "FORCE SHRED" } else { "DRY-RUN" };
    println!(
        "Shredder [{mode_label}] — passes: {}, allowed: {}, blocked: {}, total allowed: {}",
        execution.mode.pass_count(),
        plan.allowed_count,
        plan.blocked_count,
        format_bytes(plan.total_allowed_bytes)
    );
    println!("Notice: {}", plan.apfs_cow_notice);
    if !force {
        println!("Dry-run only: no files were modified. Pass --force to permanently shred.");
    }
    println!(
        "\n{:<10} {:<10} {:<8} {:<10} TARGET",
        "STATUS", "KIND", "SIZE", "FLAGS"
    );
    println!("{}", "-".repeat(TABLE_RULE_WIDTH));
    for target in &plan.targets {
        print_plan_row(target);
    }

    if force {
        println!(
            "\nResult: shredded {} item(s) ({}) in {} ms, failed: {}",
            execution.shredded_count,
            format_bytes(execution.total_shredded_bytes),
            execution.duration_ms,
            execution.failed_count
        );
        for outcome in &execution.outcomes {
            if let Some(ref err) = outcome.error {
                eprintln!("  [FAIL] {}: {err}", outcome.path);
            }
        }
    }
}

/// 打印单条待粉碎目标的准入状态、类别、大小、锁定标志与路径说明。
pub(crate) fn print_plan_row(target: &ShredTargetInspection) {
    let status = match target.safety {
        ShredTargetSafety::Allowed => "ALLOWED",
        ShredTargetSafety::Blocked(_) => "BLOCKED",
    };
    let kind = match target.kind {
        ShredTargetKind::File => "FILE",
        ShredTargetKind::Directory => "DIR",
        ShredTargetKind::Symlink => "SYMLINK",
    };
    let flags = format_target_flags(target);
    println!(
        "{:<10} {:<10} {:<8} {:<10} {}",
        status,
        kind,
        format_bytes(target.size_bytes),
        flags,
        truncate(&target.path, 58)
    );
    if let ShredTargetSafety::Blocked(ref reason) = target.safety {
        println!("           reason: {reason}");
    }
    if !target.occupying_processes.is_empty() {
        println!(
            "           in-use: {}",
            target.occupying_processes.join(", ")
        );
    }
}

/// 生成单条待粉碎目标的紧凑锁定与占用状态标志。
pub(crate) fn format_target_flags(target: &ShredTargetInspection) -> &'static str {
    if target.is_system_immutable {
        "SCHG"
    } else if target.is_user_immutable && !target.occupying_processes.is_empty() {
        "UCHG,BUSY"
    } else if target.is_user_immutable {
        "UCHG"
    } else if !target.occupying_processes.is_empty() {
        "BUSY"
    } else {
        "-"
    }
}

/// 按尾部斜杠规整后的原始字节去重命令行传入的重复路径，防止同文件重复粉碎误报不存在错误。
fn deduplicate_cli_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(paths.len());
    let mut unique = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        let key = bytes[..end].to_vec();
        if seen.insert(key) {
            unique.push(PathBuf::from(OsStr::from_bytes(&bytes[..end])));
        }
    }
    unique
}
