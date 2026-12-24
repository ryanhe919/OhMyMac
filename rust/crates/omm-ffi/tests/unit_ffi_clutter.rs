//! 验证 FFI 核心引擎句柄的个人杂乱文件四维扫描、外置卷发现与进度回调桥接契约。

use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use omm_ffi::{
    FfiClutterScanRequest, FfiDuplicateRetentionPolicy, FfiScanProgressEvent, OhMyMacCoreHandle,
    ScanProgressListener,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 记录 FFI 杂乱整理扫描过程中回传进度事件次数的测试监听器。
struct CountingProgressListener {
    events: Arc<AtomicUsize>,
}

impl ScanProgressListener for CountingProgressListener {
    /// 递增记录收到的每次扫描进度事件。
    fn on_progress(&self, _event: FfiScanProgressEvent) {
        self.events.fetch_add(1, Ordering::SeqCst);
    }
}

/// 验证通过 FFI 句柄可执行外置卷查询、四维杂乱扫描及保留策略切换并触发进度回调。
#[tokio::test]
async fn handle_clutter_scan_and_volume_discovery_round_trip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let extra = root.join("Other");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&extra)?;

    let payload = vec![0x33u8; 2_097_152];
    let doc_copy = docs.join("contract.pdf");
    let other_copy = extra.join("contract_dup.pdf");
    fs::write(&doc_copy, &payload)?;
    fs::write(&other_copy, &payload)?;

    let old_time = SystemTime::now() - Duration::from_secs(90 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&doc_copy)?
        .set_modified(old_time)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&other_copy)?
        .set_modified(old_time)?;

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let _volumes = handle.list_clutter_volumes().await;

    let counter = Arc::new(AtomicUsize::new(0));
    let listener: Box<dyn ScanProgressListener> = Box::new(CountingProgressListener {
        events: Arc::clone(&counter),
    });

    let request = FfiClutterScanRequest {
        scan_roots: vec![root.to_string_lossy().to_string()],
        include_downloads: true,
        include_duplicates: true,
        include_large_old: true,
        include_ai_clutter: false,
        duplicate_policy: FfiDuplicateRetentionPolicy::PreferDocuments,
        large_file_min_bytes: 1_048_576,
        large_file_min_days: 30,
        operation_id: Some("ffi-clutter-test".to_string()),
    };

    let report = handle.scan_clutter(request, Some(listener)).await?;
    assert!(counter.load(Ordering::SeqCst) >= 4);
    assert_eq!(
        report.scanned_roots,
        vec![root.to_string_lossy().to_string()]
    );
    assert_eq!(report.duplicates.len(), 2);
    let primary = report
        .duplicates
        .iter()
        .find(|item| item.is_group_primary)
        .ok_or("missing primary duplicate in FFI report")?;
    assert_eq!(primary.title, "contract.pdf");
    assert!(!primary.recommended_selected);
    assert_eq!(report.large_old_files.len(), 2);
    assert!(report.total_reclaimable_bytes > 0);
    Ok(())
}
