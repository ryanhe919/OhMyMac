//! 验证 FFI 句柄的实时防护配置持久化、监控启停、增量扫描未改跳过及告警一键隔离全流程。

use std::error::Error;
use std::fs;

use omm_ffi::{
    FfiError, FfiIncrementalScanRequest, FfiPeriodicScanFrequency, FfiRealtimeProtectionConfig,
    OhMyMacCoreHandle,
};

type TestResult = Result<(), Box<dyn Error>>;

const EICAR_FFI_RT_HEX: [&str; 4] = [
    // FFI 实时防护单测使用的标准 EICAR 68 字节样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
];

/// 解码偶数长度十六进制字符串为原始测试字节序列。
fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2])?;
        out.push(u8::from_str_radix(pair, 16)?);
        i += 2;
    }
    Ok(out)
}

/// 验证 FFI 实时防护配置校验钳位、监控启停生命周期、增量扫描未改跳过与告警一键隔离闭环。
#[tokio::test]
async fn ffi_realtime_config_monitor_incremental_scan_and_alert_quarantine() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let clean_file = downloads.join("report.txt");
    let threat_file = downloads.join("eicar_rt.com");
    fs::write(&clean_file, b"benign user document")?;
    fs::write(&threat_file, decode_hex_bytes(&EICAR_FFI_RT_HEX.concat())?)?;

    let initial_status = handle.get_realtime_protection_status()?;
    assert!(!initial_status.is_running);

    let saved_cfg = handle.save_realtime_protection_config(FfiRealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: FfiPeriodicScanFrequency::Every6Hours,
        watch_paths: vec![downloads.to_string_lossy().to_string()],
        excluded_dir_names: vec!["custom_cache".to_string()],
        debounce_ms: 5,
        max_files_per_sec: 9_999,
        auto_notify: true,
    })?;
    assert_eq!(saved_cfg.debounce_ms, 50);
    assert_eq!(saved_cfg.max_files_per_sec, 500);
    assert_eq!(handle.get_realtime_protection_config()?, saved_cfg);

    let invalid_cfg = handle.save_realtime_protection_config(FfiRealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: FfiPeriodicScanFrequency::Daily,
        watch_paths: vec!["/Users/demo/../etc".to_string()],
        excluded_dir_names: Vec::new(),
        debounce_ms: 400,
        max_files_per_sec: 20,
        auto_notify: true,
    });
    assert!(matches!(invalid_cfg, Err(FfiError::InvalidArgument { .. })));

    let started = handle.start_realtime_protection()?;
    assert!(started.is_running);
    let stopped = handle.stop_realtime_protection()?;
    assert!(!stopped.is_running);

    let inc_req = FfiIncrementalScanRequest {
        custom_paths: vec![downloads.to_string_lossy().to_string()],
        include_default_targets: false,
    };
    let pass1 = handle
        .scan_malware_incremental(inc_req.clone(), Some("ffi-inc-1".to_string()))
        .await?;
    assert_eq!(pass1.scan_report.scanned_file_count, 2);
    assert_eq!(pass1.skipped_unmodified_count, 0);
    assert_eq!(pass1.new_alerts.len(), 1);
    assert_eq!(pass1.cache_entries_count, 1);

    let pass2 = handle
        .scan_malware_incremental(inc_req, Some("ffi-inc-2".to_string()))
        .await?;
    assert_eq!(pass2.skipped_unmodified_count, 1);
    assert_eq!(pass2.scan_report.scanned_file_count, 1);

    let active_alerts = handle.list_realtime_alerts(50, true)?;
    assert_eq!(active_alerts.len(), 1);
    let alert_id = active_alerts[0].id.clone();

    let quarantined = handle.quarantine_realtime_alert(alert_id)?;
    assert!(!threat_file.exists());
    assert_eq!(quarantined.original_path, threat_file.to_string_lossy());
    assert!(handle.list_realtime_alerts(50, true)?.is_empty());

    let post_status = handle.get_realtime_protection_status()?;
    assert_eq!(post_status.active_alert_count, 0);
    assert!(post_status.last_incremental_scan_epoch_secs.is_some());
    assert_eq!(post_status.last_incremental_skipped_unmodified, 1);

    let cleared = handle.clear_incremental_scan_cache()?;
    assert_eq!(cleared, 1);
    Ok(())
}
