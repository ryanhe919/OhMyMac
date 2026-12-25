//! 验证 omm-cloud 在五千余云盘条目下的有界扫描耗时与遍历中途并发取消能力。

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use omm_cloud::scan_cloud_storage_in_home;
use omm_domain::CloudScanRequest;

type TestResult = Result<(), Box<dyn Error>>;

const STRESS_ENTRY_COUNT: usize = 5_200; // 压力测试生成的合成云盘条目总数
const STRESS_BUCKET_COUNT: usize = 52; // 压力测试用于分散目录扇出的子目录桶数量
const MAX_SCAN_DURATION_SECS: u64 = 15; // 五千级合成云盘目录树扫描的上限耗时（秒）
const MID_WALK_CANCEL_ATTEMPTS: usize = 20; // 遍历中途并发触发取消验证的最大尝试轮次

/// 从并发后台线程在遍历进行中翻转取消标志并验证显式栈扫描能够中途响应中断。
fn verify_mid_walk_cancellation(home: &Path, request: &CloudScanRequest) -> bool {
    for attempt in 0..MID_WALK_CANCEL_ATTEMPTS {
        let live_cancel = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&live_cancel);
        let delay_us = u64::try_from(attempt).unwrap_or(0).saturating_mul(250);
        let handle = thread::spawn(move || {
            if delay_us > 0 {
                thread::sleep(Duration::from_micros(delay_us));
            }
            trigger.store(true, Ordering::SeqCst);
        });
        let outcome = scan_cloud_storage_in_home(home, request, &live_cancel);
        let _ = handle.join();
        if outcome.is_err() {
            return true;
        }
    }
    false
}

/// 验证扫描 5,200 个混合本地文件与云端占位文件在有界时间内准确完成并支持中途并发取消。
#[test]
fn stress_scan_five_thousand_entries_bounded_time_and_cancellation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs/Bulk");
    let gdrive = home.join("Library/CloudStorage/GoogleDrive-stress@example.com/Bulk");

    for bucket in 0..STRESS_BUCKET_COUNT {
        fs::create_dir_all(icloud.join(format!("b{bucket:02}")))?;
        fs::create_dir_all(gdrive.join(format!("b{bucket:02}")))?;
    }

    let payload = [0x3Cu8; 4096];
    let mut expected_downloaded = 0u64;
    let mut expected_dataless = 0u64;

    for idx in 0..STRESS_ENTRY_COUNT {
        let bucket = idx % STRESS_BUCKET_COUNT;
        if idx % 2 == 0 {
            if idx % 4 == 0 {
                let path = icloud.join(format!("b{bucket:02}/local_{idx:05}.bin"));
                let mut f = File::create(path)?;
                f.write_all(&payload)?;
                expected_downloaded += 1;
            } else {
                let path = icloud.join(format!("b{bucket:02}/.stub_{idx:05}.mov.icloud"));
                let mut f = File::create(path)?;
                f.write_all(b"stub")?;
                expected_dataless += 1;
            }
        } else if idx % 3 == 0 {
            let path = gdrive.join(format!("b{bucket:02}/sparse_{idx:05}.iso"));
            let f = File::create(path)?;
            f.set_len(1024 * 1024)?;
            expected_dataless += 1;
        } else {
            let path = gdrive.join(format!("b{bucket:02}/doc_{idx:05}.dat"));
            let mut f = File::create(path)?;
            f.write_all(&payload)?;
            expected_downloaded += 1;
        }
    }

    let cancel = AtomicBool::new(false);
    let started = Instant::now();
    let request = CloudScanRequest {
        max_items: 500,
        ..CloudScanRequest::default()
    };
    let report = scan_cloud_storage_in_home(home, &request, &cancel)?;
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_secs() < MAX_SCAN_DURATION_SECS,
        "cloud scan of {STRESS_ENTRY_COUNT} entries took {:?}",
        elapsed
    );
    assert_eq!(report.total_downloaded_files, expected_downloaded);
    assert_eq!(report.total_dataless_files, expected_dataless);
    assert_eq!(report.items.len(), 500);
    assert_eq!(report.providers.len(), 2);

    let pre_cancelled = AtomicBool::new(true);
    assert!(scan_cloud_storage_in_home(home, &request, &pre_cancelled).is_err());
    assert!(verify_mid_walk_cancellation(home, &request));
    Ok(())
}
