//! 相似图片第一阶段预扫描命令行子命令实现（支持汉明距离阈值、拍摄时间窗口与 JSON 输出）。

use std::process::ExitCode;

use omm_domain::{SimilarImagePreScanReport, SimilarImageScanRequest};
use omm_engine::OhMyMacEngine;

use crate::args::SimilarImagesArgs;
use crate::output::{format_bytes, print_json_result, truncate};

const SIMILAR_TABLE_WIDTH: usize = 108; // 相似图片命令行表格分隔线宽度
const SECONDS_PER_HOUR: u64 = 3_600; // 小时换算为秒的时间系数

/// 执行 omm similar-images 子命令并输出 JSON 或结构化候选桶摘要表格。
pub async fn run_similar_images(
    engine: &OhMyMacEngine,
    args: SimilarImagesArgs,
    json: bool,
) -> ExitCode {
    let scan_roots = match args.path {
        Some(path) => vec![path.to_string_lossy().to_string()],
        None => Vec::new(),
    };
    let request = SimilarImageScanRequest {
        scan_roots,
        time_window_secs: args.window_hours.saturating_mul(SECONDS_PER_HOUR),
        max_hamming_distance: args.max_distance,
        operation_id: None,
    };

    match engine.prescan_similar_images(request, |_| {}).await {
        Ok(report) => {
            if json {
                return print_json_result(serde_json::to_string_pretty(&report));
            }
            print_similar_images_report(&report, args.limit);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 以表格形式打印第一阶段相似图片预扫描统计与每个候选桶的明细列表。
fn print_similar_images_report(report: &SimilarImagePreScanReport, limit: usize) {
    println!(
        "Similar Images Pre-Scan ({} ms) — scanned: {}, buckets: {}, skipped: {}",
        report.duration_ms,
        report.total_images_scanned,
        report.buckets.len(),
        report.skipped_unreadable_count
    );
    for warning in &report.warnings {
        println!("Warning: {warning}");
    }
    if report.buckets.is_empty() {
        println!("  (no similar image candidate buckets found)");
        return;
    }
    for bucket in report.buckets.iter().take(limit) {
        println!(
            "\nBucket {} ({} images):",
            bucket.bucket_id,
            bucket.candidates.len()
        );
        println!(
            "{:<8} {:<13} {:<11} {:<26} PATH",
            "FORMAT", "RESOLUTION", "SIZE", "FILE"
        );
        println!("{}", "-".repeat(SIMILAR_TABLE_WIDTH));
        for item in &bucket.candidates {
            let resolution = format!("{}x{}", item.width, item.height);
            println!(
                "{:<8} {:<13} {:<11} {:<26} {}",
                item.format,
                resolution,
                format_bytes(item.size_bytes),
                truncate(&item.file_name, 26),
                truncate(&item.path, 46)
            );
        }
    }
}
