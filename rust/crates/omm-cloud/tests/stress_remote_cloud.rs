//! 验证第三方云盘分析器在 12,000+ 文件高容量输入下的有界耗时、重复分组性能与硬上限截断。

use std::time::Instant;

use omm_cloud::analyze_remote_cloud_files;
use omm_domain::{
    HARD_REMOTE_CLOUD_MAX_ITEMS, RemoteCloudFile, RemoteCloudProvider, RemoteCloudQuota,
    RemoteCloudScanConfig,
};

const STRESS_INPUT_COUNT: usize = 12_500; // 压力测试生成的合成云端文件总数（超过 10,000 硬上限）
const STRESS_NOW_EPOCH: i64 = 1_766_550_000; // 压力测试固定基准时间戳
const MAX_ALLOWED_MS: u128 = 3_000; // 万级云端文件分析允许的最大耗时预算（毫秒）

/// 验证分析 12,500 条云端文件可在有界时间内完成、强制截断至 10,000 硬上限且重复排序准确。
#[test]
fn stress_remote_cloud_analysis_caps_and_completes_within_budget() {
    let quota = RemoteCloudQuota {
        provider: RemoteCloudProvider::Dropbox,
        account_email: "stress@example.com".to_string(),
        account_display_name: "Stress".to_string(),
        used_bytes: 500_000_000_000,
        total_bytes: 2_000_000_000_000,
        trash_bytes: 1_000_000_000,
    };
    let mut files = Vec::with_capacity(STRESS_INPUT_COUNT);
    for idx in 0..STRESS_INPUT_COUNT {
        let bucket = idx / 2;
        let is_trashed = idx % 50 == 0;
        let size_bytes = if idx % 10 == 0 {
            150_000_000 + (idx as u64 * 1024)
        } else {
            5_000_000 + (bucket as u64 * 100)
        };
        let hash = if idx % 3 == 0 {
            None
        } else {
            Some(format!("hash_{:06}", idx / 2))
        };
        files.push(RemoteCloudFile {
            remote_id: format!("id:stress_{idx:06}"),
            provider: RemoteCloudProvider::Dropbox,
            name: format!("asset_{:05}.bin", idx / 2),
            path_display: format!("/Assets/asset_{:05}_{idx}.bin", idx / 2),
            size_bytes,
            modified_epoch_secs: STRESS_NOW_EPOCH - ((idx % 400) as i64 * 86_400),
            age_days: 0,
            content_hash: hash,
            mime_type: Some("application/octet-stream".to_string()),
            is_trashed,
            web_url: None,
        });
    }

    let config = RemoteCloudScanConfig {
        large_file_min_bytes: 100_000_000,
        stale_min_age_days: 180,
        max_items: 99_999,
        now_epoch_secs: STRESS_NOW_EPOCH,
    };

    let started = Instant::now();
    let report = analyze_remote_cloud_files(RemoteCloudProvider::Dropbox, quota, files, &config);
    let elapsed_ms = started.elapsed().as_millis();

    assert!(
        elapsed_ms < MAX_ALLOWED_MS,
        "remote cloud analysis took {elapsed_ms} ms (budget {MAX_ALLOWED_MS} ms)"
    );
    assert!(report.truncated);
    assert_eq!(
        report.total_scanned_files,
        u64::from(HARD_REMOTE_CLOUD_MAX_ITEMS)
    );
    assert!(!report.warnings.is_empty());
    assert!(!report.large_files.is_empty());
    assert!(!report.stale_files.is_empty());
    assert!(!report.duplicate_groups.is_empty());
    assert!(!report.trashed_files.is_empty());
    assert!(
        report.duplicate_groups.iter().all(|g| g.files.len() >= 2
            && g.files[0].modified_epoch_secs >= g.files[1].modified_epoch_secs)
    );
}
