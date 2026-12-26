//! 验证核心引擎实时监控热重载、非监听配置保存不重置计数、隔离后重投再次告警与沙盒默认路径隔离。

use std::error::Error;
use std::fs;
use std::time::Duration;

use omm_domain::{MalwareWhitelistMatchKind, PeriodicScanFrequency, RealtimeProtectionConfig};
use omm_engine::OhMyMacEngine;
use omm_protection::hex_decode;

type TestResult = Result<(), Box<dyn Error>>;

const EICAR_ENG_HEX: [&str; 4] = [
    // 引擎实时监控集成测试使用的标准 EICAR 68 字节样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
];

/// 验证修改非监听选项不重置实时计数、隔离后重投样本触发新告警，且加白自动重载活跃监控会话。
#[test]
fn unit_engine_realtime_config_preservation_redrop_and_whitelist_reload() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let eicar = hex_decode(&EICAR_ENG_HEX.concat())?;
    let threat_path = downloads.join("eicar_engine.com");
    fs::write(&threat_path, &eicar)?;

    let initial_cfg = RealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: PeriodicScanFrequency::Off,
        watch_paths: vec![downloads.to_string_lossy().to_string()],
        excluded_dir_names: Vec::new(),
        debounce_ms: 50,
        max_files_per_sec: 100,
        auto_notify: true,
    };
    let saved = engine.save_realtime_protection_config(initial_cfg)?;
    let started = engine.start_realtime_protection()?;
    assert!(started.is_running);

    assert!(engine.submit_synthetic_realtime_events(std::slice::from_ref(&threat_path))?);
    assert!(engine.wait_realtime_idle(Duration::from_secs(5)));

    let status_before = engine.realtime_protection_status()?;
    assert!(status_before.files_scanned >= 1);
    assert_eq!(status_before.active_alert_count, 1);

    let mut non_watcher_cfg = saved.clone();
    non_watcher_cfg.periodic_frequency = PeriodicScanFrequency::Daily;
    non_watcher_cfg.auto_notify = false;
    let _ = engine.save_realtime_protection_config(non_watcher_cfg)?;
    let status_after_cfg = engine.realtime_protection_status()?;
    assert!(status_after_cfg.is_running);
    assert_eq!(status_after_cfg.files_scanned, status_before.files_scanned);

    let first_alerts = engine.list_realtime_alerts(20, true)?;
    assert_eq!(first_alerts.len(), 1);
    let quarantined = engine.quarantine_realtime_alert(&first_alerts[0].id)?;
    assert!(!threat_path.exists());
    assert!(engine.list_realtime_alerts(20, true)?.is_empty());

    fs::write(&threat_path, &eicar)?;
    assert!(engine.submit_synthetic_realtime_events(std::slice::from_ref(&threat_path))?);
    assert!(engine.wait_realtime_idle(Duration::from_secs(5)));

    let second_alerts = engine.list_realtime_alerts(20, true)?;
    assert_eq!(second_alerts.len(), 1);
    assert_ne!(second_alerts[0].id, first_alerts[0].id);

    let _ = engine.add_malware_whitelist(
        MalwareWhitelistMatchKind::Sha256,
        &quarantined.sha256_hex,
        Some("test live reload whitelist".to_string()),
    )?;
    assert!(engine.list_realtime_alerts(20, true)?.is_empty());

    assert!(engine.submit_synthetic_realtime_events(std::slice::from_ref(&threat_path))?);
    assert!(engine.wait_realtime_idle(Duration::from_secs(5)));
    assert!(engine.list_realtime_alerts(20, true)?.is_empty());

    let stopped = engine.stop_realtime_protection()?;
    assert!(!stopped.is_running);
    Ok(())
}

/// 验证实时恶意软件告警指向的威胁文件被外部移除后，活跃待处置列表与状态计数自动同步归零。
#[test]
fn unit_realtime_alerts_auto_resolve_when_threat_file_removed_externally() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let eicar = hex_decode(&EICAR_ENG_HEX.concat())?;
    let threat_path = downloads.join("external_removed_eicar.com");
    fs::write(&threat_path, &eicar)?;

    let _ = engine.save_realtime_protection_config(RealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: PeriodicScanFrequency::Off,
        watch_paths: vec![downloads.to_string_lossy().to_string()],
        excluded_dir_names: Vec::new(),
        debounce_ms: 50,
        max_files_per_sec: 100,
        auto_notify: true,
    })?;
    let _ = engine.start_realtime_protection()?;
    assert!(engine.submit_synthetic_realtime_events(std::slice::from_ref(&threat_path))?);
    assert!(engine.wait_realtime_idle(Duration::from_secs(5)));
    assert_eq!(engine.list_realtime_alerts(20, true)?.len(), 1);
    assert_eq!(engine.realtime_protection_status()?.active_alert_count, 1);

    fs::remove_file(&threat_path)?;
    assert!(engine.list_realtime_alerts(20, true)?.is_empty());
    assert_eq!(engine.realtime_protection_status()?.active_alert_count, 0);

    let _ = engine.stop_realtime_protection()?;
    Ok(())
}
