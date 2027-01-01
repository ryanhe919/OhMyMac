//! 实现 `omm protect realtime status|config` 与 `omm protect scan-incremental` 命令行子命令。

use std::process::ExitCode;

use omm_domain::{
    IncrementalScanReport, IncrementalScanRequest, PeriodicScanFrequency, RealtimeProtectionConfig,
    RealtimeProtectionStatus,
};
use omm_engine::OhMyMacEngine;

use crate::args_protect::{
    ProtectIncrementalScanArgs, ProtectRealtimeCommand, ProtectRealtimeConfigArgs,
};
use crate::output::{print_json_result, truncate};

const REALTIME_TABLE_WIDTH: usize = 112; // 增量扫描结果表格分隔线宽度

/// 路由执行 `omm protect realtime status|config` 子命令。
pub fn run_protect_realtime(
    engine: &OhMyMacEngine,
    action: ProtectRealtimeCommand,
    json: bool,
) -> ExitCode {
    match action {
        ProtectRealtimeCommand::Status => run_realtime_status(engine, json),
        ProtectRealtimeCommand::Config(args) => run_realtime_config(engine, args, json),
    }
}

/// 执行 `omm protect scan-incremental [--path <dir>] [--json]` 增量恶意软件扫描。
pub async fn run_protect_scan_incremental(
    engine: &OhMyMacEngine,
    args: ProtectIncrementalScanArgs,
    json: bool,
) -> ExitCode {
    let custom_paths: Vec<String> = args
        .paths
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let include_default_targets = custom_paths.is_empty();
    let request = IncrementalScanRequest {
        custom_paths,
        include_default_targets,
    };

    let report = match engine.scan_malware_incremental(request, None).await {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&report));
    }
    print_incremental_scan_table(&report);
    ExitCode::SUCCESS
}

/// 执行 `omm protect realtime status [--json]` 输出实时监控运行状态与增量扫描摘要。
fn run_realtime_status(engine: &OhMyMacEngine, json: bool) -> ExitCode {
    let status = match engine.realtime_protection_status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        return print_json_result(serde_json::to_string_pretty(&status));
    }
    print_realtime_status(&status);
    ExitCode::SUCCESS
}

/// 执行 `omm protect realtime config [...] [--json]` 查看或更新持久化实时防护配置。
fn run_realtime_config(
    engine: &OhMyMacEngine,
    args: ProtectRealtimeConfigArgs,
    json: bool,
) -> ExitCode {
    let mut cfg = match engine.realtime_protection_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut changed = false;
    if let Some(enabled) = args.enabled {
        cfg.enabled = enabled;
        changed = true;
    }
    if let Some(ref freq_raw) = args.frequency {
        match PeriodicScanFrequency::from_id(freq_raw) {
            Ok(freq) => {
                cfg.periodic_frequency = freq;
                changed = true;
            }
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(debounce_ms) = args.debounce_ms {
        cfg.debounce_ms = debounce_ms;
        changed = true;
    }
    if let Some(max_fps) = args.max_files_per_sec {
        cfg.max_files_per_sec = max_fps;
        changed = true;
    }
    if let Some(auto_notify) = args.auto_notify {
        cfg.auto_notify = auto_notify;
        changed = true;
    }

    let final_cfg = if changed {
        match engine.save_realtime_protection_config(cfg) {
            Ok(saved) => saved,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        cfg
    };

    if json {
        return print_json_result(serde_json::to_string_pretty(&final_cfg));
    }
    print_realtime_config(&final_cfg);
    ExitCode::SUCCESS
}

/// 以表格摘要格式输出当前实时防护状态与最近增量扫描指标。
pub(crate) fn print_realtime_status(status: &RealtimeProtectionStatus) {
    println!(
        "Real-Time Malware Monitor — {} (backend={}, watched_paths={}, active_alerts={})",
        if status.is_running {
            "RUNNING"
        } else {
            "PAUSED"
        },
        status.backend_name,
        status.watched_path_count,
        status.active_alert_count
    );
    println!(
        "Events: received={}, debounced={}, excluded={}, rate_limited={}, scanned={}, threats={}",
        status.events_received,
        status.events_debounced,
        status.events_excluded,
        status.events_rate_limited,
        status.files_scanned,
        status.threats_detected
    );
    if let Some(ts) = status.last_incremental_scan_epoch_secs {
        println!(
            "Last Incremental Scan: epoch={}, skipped_unmodified={}",
            ts, status.last_incremental_skipped_unmodified
        );
    }
}

/// 以可读键值对格式输出持久化实时防护配置参数。
pub(crate) fn print_realtime_config(cfg: &RealtimeProtectionConfig) {
    println!(
        "Real-Time Protection Config — enabled={}, periodic_frequency={}, debounce_ms={}, max_files_per_sec={}, auto_notify={}",
        cfg.enabled,
        cfg.periodic_frequency.id(),
        cfg.debounce_ms,
        cfg.max_files_per_sec,
        cfg.auto_notify
    );
}

/// 以表格格式输出增量恶意软件扫描的检出明细、未改跳过统计与缓存总量。
pub(crate) fn print_incremental_scan_table(report: &IncrementalScanReport) {
    println!(
        "Incremental Malware Scan — {} threat(s), {} scanned, {} unmodified skipped, {} cached, reindexed={}, {} ms (Rule DB v{})",
        report.scan_report.threats.len(),
        report.scan_report.scanned_file_count,
        report.skipped_unmodified_count,
        report.cache_entries_count,
        report.reindexed_due_to_rule_update,
        report.scan_report.duration_ms,
        report.scan_report.rule_db.version
    );
    if report.scan_report.threats.is_empty() {
        println!("No malware threats detected.");
        return;
    }
    println!("\n{:<10} {:<24} {:<22} PATH", "SEVERITY", "FAMILY", "RULE");
    println!("{}", "-".repeat(REALTIME_TABLE_WIDTH));
    for threat in &report.scan_report.threats {
        println!(
            "{:<10} {:<24} {:<22} {}",
            threat.severity.id().to_uppercase(),
            truncate(&threat.family, 24),
            truncate(&threat.rule_id, 22),
            threat.file_path
        );
    }
}
