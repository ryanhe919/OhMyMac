//! 云盘本地零回拉只读元数据扫描命令行子命令实现。

use std::process::ExitCode;

use omm_domain::{CloudProviderKind, CloudScanReport, CloudScanRequest};
use omm_engine::OhMyMacEngine;

use crate::args::{CloudCommand, CloudScanArgs};
use crate::commands_remote_cloud::{run_cloud_analyze_remote, run_cloud_oauth_providers};
use crate::output::{format_bytes, print_json_result, truncate};

const CLOUD_TABLE_WIDTH: usize = 112; // 云盘扫描结果表格分隔线宽度
const BYTES_PER_MIB: u64 = 1024 * 1024; // 兆字节换算为字节的乘数

/// 路由执行 `omm cloud` 各类本地扫描与第三方云盘直连分析子命令。
pub async fn run_cloud(engine: &OhMyMacEngine, action: CloudCommand, json: bool) -> ExitCode {
    match action {
        CloudCommand::Scan(args) => run_cloud_scan(engine, args, json).await,
        CloudCommand::OauthProviders => run_cloud_oauth_providers(engine, json),
        CloudCommand::AnalyzeRemote(args) => run_cloud_analyze_remote(engine, args, json).await,
    }
}

/// 解析云盘扫描过滤参数、调用核心引擎并输出 JSON 或表格结果。
async fn run_cloud_scan(engine: &OhMyMacEngine, args: CloudScanArgs, json: bool) -> ExitCode {
    let provider_filter = match args.provider {
        Some(ref raw) => match CloudProviderKind::from_id(raw) {
            Some(kind) => Some(kind),
            None => {
                eprintln!(
                    "Error: unknown cloud provider '{raw}'. Expected one of: icloud_drive, google_drive, onedrive, dropbox, box, other"
                );
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let request = CloudScanRequest {
        provider_filter,
        min_size_bytes: args.min_size_mb.saturating_mul(BYTES_PER_MIB),
        min_age_days: args.min_age_days,
        include_dataless: !args.downloaded_only,
        max_items: args.limit,
    };

    let report = match engine.scan_cloud_storage(request, None).await {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if json {
        return print_json_result(serde_json::to_string_pretty(&report));
    }
    print_cloud_table(&report);
    ExitCode::SUCCESS
}

/// 以清晰表格格式打印云盘挂载卷汇总与按本地物理占用排序的文件明细。
pub(crate) fn print_cloud_table(report: &CloudScanReport) {
    println!(
        "Cloud Storage Scan (metadata-only, zero hydration) — {} provider(s), {} local ({} files), {} cloud-only ({} placeholders), {} ms",
        report.providers.len(),
        format_bytes(report.total_local_physical_bytes),
        report.total_downloaded_files,
        format_bytes(report.total_cloud_only_logical_bytes),
        report.total_dataless_files,
        report.duration_ms
    );
    if report.restricted_dir_count > 0 {
        println!(
            "Notice: skipped {} restricted directory(s) without Full Disk Access.",
            report.restricted_dir_count
        );
    }
    if !report.providers.is_empty() {
        println!(
            "\n{:<28} {:<12} {:<12} {:<10} {:<10} MODE",
            "PROVIDER", "LOCAL SSD", "CLOUD-ONLY", "LOCAL#", "CLOUD#",
        );
        println!("{}", "-".repeat(CLOUD_TABLE_WIDTH));
        for provider in &report.providers {
            let mode = if provider.supports_safe_eviction {
                "SAFE-EVICT"
            } else {
                "READ-ONLY"
            };
            println!(
                "{:<28} {:<12} {:<12} {:<10} {:<10} {}",
                truncate(&provider.display_name, 28),
                format_bytes(provider.local_physical_bytes),
                format_bytes(provider.cloud_only_logical_bytes),
                provider.downloaded_file_count,
                provider.dataless_file_count,
                mode
            );
        }
    }
    println!(
        "\n{:<11} {:<11} {:<11} {:<15} {:<8} PATH",
        "STATE", "PHYSICAL", "LOGICAL", "PROVIDER", "AGE"
    );
    println!("{}", "-".repeat(CLOUD_TABLE_WIDTH));
    for item in &report.items {
        let state = if item.is_dataless {
            "CLOUD-ONLY"
        } else if item.supports_safe_eviction {
            "EVICTABLE"
        } else {
            "LOCAL"
        };
        println!(
            "{:<11} {:<11} {:<11} {:<15} {:<8} {}",
            state,
            format_bytes(item.physical_bytes),
            format_bytes(item.logical_bytes),
            truncate(item.provider.display_name(), 15),
            format!("{}d", item.age_days),
            truncate(&item.relative_path, 52)
        );
    }
}
