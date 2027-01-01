//! 实现 `omm protect` 与 `omm quarantine` 恶意软件查杀、规则更新与隔离区命令行子命令。

use std::process::ExitCode;

use omm_domain::{
    MalwareScanMode, MalwareScanReport, MalwareScanRequest, MalwareSeverity, MalwareStatusOverview,
    MalwareWhitelistMatchKind, QuarantineEntry,
};
use omm_engine::{OhMyMacEngine, QuarantineFileRequest};
use serde::Serialize;

use crate::args_protect::{
    ProtectCommand, ProtectScanArgs, ProtectUpdateRulesArgs, QuarantineCommand,
    QuarantineDeleteArgs, QuarantineIsolateArgs, QuarantineRestoreArgs, QuarantineWhitelistCommand,
};
use crate::commands_protect_realtime::{run_protect_realtime, run_protect_scan_incremental};
use crate::output::{format_bytes, print_json_result, truncate};

const PROTECT_TABLE_WIDTH: usize = 112; // 查杀与隔离区表格分隔线宽度

/// 面向 `--json` 输出的白名单删除回执载荷。
#[derive(Debug, Serialize)]
struct WhitelistRemovePayload {
    id: String,
    removed: bool,
}

/// 路由执行 `omm protect scan|status|update-rules|realtime|scan-incremental` 子命令。
pub async fn run_protect(engine: &OhMyMacEngine, action: ProtectCommand, json: bool) -> ExitCode {
    match action {
        ProtectCommand::Scan(args) => run_protect_scan(engine, args, json).await,
        ProtectCommand::Status => run_protect_status(engine, json),
        ProtectCommand::UpdateRules(args) => run_protect_update_rules(engine, args, json).await,
        ProtectCommand::Realtime { action } => run_protect_realtime(engine, action, json),
        ProtectCommand::ScanIncremental(args) => {
            run_protect_scan_incremental(engine, args, json).await
        }
    }
}

/// 路由执行 `omm quarantine list|isolate|restore|delete|whitelist` 子命令。
pub fn run_quarantine(engine: &OhMyMacEngine, action: QuarantineCommand, json: bool) -> ExitCode {
    match action {
        QuarantineCommand::List => run_quarantine_list(engine, json),
        QuarantineCommand::Isolate(args) => run_quarantine_isolate(engine, args, json),
        QuarantineCommand::Restore(args) => run_quarantine_restore(engine, args, json),
        QuarantineCommand::Delete(args) => run_quarantine_delete(engine, args, json),
        QuarantineCommand::Whitelist { action } => run_quarantine_whitelist(engine, action, json),
    }
}

/// 执行 `omm protect scan [--mode ...] [--path ...] [--json]` 恶意软件扫描。
async fn run_protect_scan(engine: &OhMyMacEngine, args: ProtectScanArgs, json: bool) -> ExitCode {
    let mode = match MalwareScanMode::from_id(&args.mode) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let custom_paths: Vec<String> = args
        .paths
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let include_default_targets = custom_paths.is_empty();
    let request = MalwareScanRequest {
        mode,
        custom_paths,
        include_default_targets,
    };

    let report = match engine.scan_malware(request, None, |_| {}).await {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&report));
    }
    print_malware_scan_table(&report);
    ExitCode::SUCCESS
}

/// 执行 `omm protect status [--json]` 查看规则库版本与隔离区状态总览。
fn run_protect_status(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let overview = match engine.malware_status() {
        Ok(overview) => overview,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&overview));
    }
    print_status_summary(&overview);
    ExitCode::SUCCESS
}

/// 执行 `omm protect update-rules [--bundle-file <path> | --url <https://...>] [--json]`。
async fn run_protect_update_rules(
    engine: &OhMyMacEngine,
    args: ProtectUpdateRulesArgs,
    json: bool,
) -> ExitCode {
    let outcome = match (args.bundle_file, args.url) {
        (Some(path), None) => engine.import_malware_rule_bundle_file(&path),
        (None, Some(url)) => engine.update_malware_rules_from_url(url).await,
        _ => {
            eprintln!("Error: specify exactly one of --bundle-file <path> or --url <https://...>");
            return ExitCode::FAILURE;
        }
    };
    let result = match outcome {
        Ok(res) => res,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&result));
    }
    println!(
        "Rule DB updated: v{} -> v{} ({} rules, {} hashes, key={})",
        result.previous_version,
        result.active_version,
        result.rule_count,
        result.hash_count,
        result.key_id
    );
    ExitCode::SUCCESS
}

/// 执行 `omm quarantine list [--json]` 列出当前 0700 隔离区全部条目。
fn run_quarantine_list(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let entries = match engine.list_quarantine_entries() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&entries));
    }
    print_quarantine_table(&entries);
    ExitCode::SUCCESS
}

/// 执行 `omm quarantine isolate <path> [--reason ...] [--json]` 手动隔离单个常规文件。
fn run_quarantine_isolate(
    engine: &OhMyMacEngine,
    args: QuarantineIsolateArgs,
    json: bool,
) -> ExitCode {
    let request = QuarantineFileRequest {
        file_path: args.path.to_string_lossy().to_string(),
        rule_id: "MANUAL_CLI_ISOLATION".to_string(),
        rule_name: "Manual Quarantine Isolation".to_string(),
        family: "Manual".to_string(),
        severity: MalwareSeverity::High,
        reason: args.reason,
        expected_sha256_hex: None,
    };
    let entry = match engine.quarantine_malware_file(request) {
        Ok(entry) => entry,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&entry));
    }
    println!(
        "Quarantined {} -> id={} (sha256={})",
        entry.original_path, entry.id, entry.sha256_hex
    );
    ExitCode::SUCCESS
}

/// 执行 `omm quarantine restore <id> [--whitelist] [--json]` 安全还原隔离文件。
fn run_quarantine_restore(
    engine: &OhMyMacEngine,
    args: QuarantineRestoreArgs,
    json: bool,
) -> ExitCode {
    let outcome = match engine.restore_quarantine_entry(&args.id, args.whitelist) {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&outcome));
    }
    println!(
        "Restored {} -> {} (whitelisted={})",
        outcome.entry_id, outcome.original_path, outcome.added_to_whitelist
    );
    ExitCode::SUCCESS
}

/// 执行 `omm quarantine delete <id> --force [--json]`，未传 `--force` 时强制拒绝销毁。
fn run_quarantine_delete(
    engine: &OhMyMacEngine,
    args: QuarantineDeleteArgs,
    json: bool,
) -> ExitCode {
    if !args.force {
        eprintln!(
            "Error: permanent quarantine deletion is irreversible; pass --force to confirm destroying '{}'",
            args.id
        );
        return ExitCode::FAILURE;
    }
    let outcome = match engine.destroy_quarantine_entry(&args.id, true) {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&outcome));
    }
    println!(
        "Permanently destroyed quarantine entry {} ({})",
        outcome.entry_id, outcome.original_path
    );
    ExitCode::SUCCESS
}

/// 执行 `omm quarantine whitelist list|add|remove [--json]` 恶意软件白名单管理。
fn run_quarantine_whitelist(
    engine: &OhMyMacEngine,
    action: QuarantineWhitelistCommand,
    json: bool,
) -> ExitCode {
    match action {
        QuarantineWhitelistCommand::List => match engine.list_malware_whitelist() {
            Ok(entries) => {
                if json {
                    return print_json_result(serde_json::to_string_pretty(&entries));
                }
                if entries.is_empty() {
                    println!("Malware whitelist is empty.");
                } else {
                    for entry in entries {
                        println!("  {} [{}] {}", entry.id, entry.match_kind.id(), entry.value);
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        QuarantineWhitelistCommand::Add { target, note } => {
            let trimmed = target.trim();
            let match_kind =
                if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    MalwareWhitelistMatchKind::Sha256
                } else {
                    MalwareWhitelistMatchKind::CanonicalPath
                };
            match engine.add_malware_whitelist(match_kind, trimmed, note) {
                Ok(entry) => {
                    if json {
                        return print_json_result(serde_json::to_string_pretty(&entry));
                    }
                    println!(
                        "Added whitelist {} [{}] {}",
                        entry.id,
                        entry.match_kind.id(),
                        entry.value
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        QuarantineWhitelistCommand::Remove { id } => match engine.remove_malware_whitelist(&id) {
            Ok(removed) => {
                if json {
                    return print_json_result(serde_json::to_string_pretty(
                        &WhitelistRemovePayload { id, removed },
                    ));
                }
                println!("Removed whitelist {id}: {removed}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

/// 以表格格式输出恶意软件扫描摘要与检出威胁明细。
pub(crate) fn print_malware_scan_table(report: &MalwareScanReport) {
    println!(
        "Malware Scan [{}] — {} threat(s), {} files, {} archive members, {} whitelisted skipped, {} ms (Rule DB v{})",
        report.mode.id(),
        report.threats.len(),
        report.scanned_file_count,
        report.scanned_archive_entries,
        report.skipped_whitelisted_count,
        report.duration_ms,
        report.rule_db.version
    );
    if report.threats.is_empty() {
        println!("No malware threats detected.");
        return;
    }
    println!("\n{:<10} {:<24} {:<22} PATH", "SEVERITY", "FAMILY", "RULE");
    println!("{}", "-".repeat(PROTECT_TABLE_WIDTH));
    for threat in &report.threats {
        println!(
            "{:<10} {:<24} {:<22} {}",
            threat.severity.id().to_uppercase(),
            truncate(&threat.family, 24),
            truncate(&threat.rule_id, 22),
            threat.file_path
        );
    }
}

/// 打印恶意软件防护规则库、隔离区与白名单状态总览。
pub(crate) fn print_status_summary(overview: &MalwareStatusOverview) {
    println!(
        "Malware Protection Status — Rule DB v{} ({}, {} rules, {} hashes)",
        overview.rule_db.version,
        overview.rule_db.source,
        overview.rule_db.rule_count,
        overview.rule_db.hash_count
    );
    println!(
        "Quarantine: {} item(s) ({}), Whitelist: {} entry(ies)",
        overview.quarantine_count,
        format_bytes(overview.quarantine_total_bytes),
        overview.whitelist_count
    );
    if let Some(ts) = overview.last_scan_epoch_secs {
        println!(
            "Last Scan: epoch={}, files={}, threats={}",
            ts, overview.last_scanned_file_count, overview.last_threat_count
        );
    }
}

/// 以表格格式输出 0700 安全隔离区中的全部已隔离文件条目。
pub(crate) fn print_quarantine_table(entries: &[QuarantineEntry]) {
    if entries.is_empty() {
        println!("Quarantine vault is empty.");
        return;
    }
    println!(
        "{:<26} {:<10} {:<10} {:<22} ORIGINAL PATH",
        "ID", "SEVERITY", "SIZE", "FAMILY"
    );
    println!("{}", "-".repeat(PROTECT_TABLE_WIDTH));
    for entry in entries {
        println!(
            "{:<26} {:<10} {:<10} {:<22} {}",
            truncate(&entry.id, 26),
            entry.severity.id().to_uppercase(),
            format_bytes(entry.file_size_bytes),
            truncate(&entry.family, 22),
            entry.original_path
        );
    }
}
