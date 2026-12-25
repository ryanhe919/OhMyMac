//! 验证实时恶意软件监控的去抖动合并、构建目录与未完成下载排除、增量扫描未改跳过及原生 macOS FSEvents 事件派发。

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{
    IncrementalCacheEntry, IncrementalScanRequest, MalwareSeverity, PeriodicScanFrequency,
    RealtimeAlertSource, RealtimeMalwareAlert, RealtimeProtectionConfig,
};
use omm_protection::{
    IncrementalScanInput, MalwareRule, MalwareRuleSetPayload, MalwareScanConfig,
    RealtimeMonitorConfig, RealtimeMonitorHandle, RuleCondition, hex_decode,
    scan_malware_incremental, sign_rule_bundle_with_seed, verify_and_apply_rule_bundle,
};

type TestResult = Result<(), Box<dyn Error>>;

const EICAR_UNIT_HEX: [&str; 4] = [
    // 标准 EICAR 68 字节样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
];

/// 解码标准 68 字节 EICAR 测试样本字节序列。
fn decode_eicar() -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(hex_decode(&EICAR_UNIT_HEX.concat())?)
}

/// 验证同路径去抖动合并、构建目录（target/node_modules/.git/DerivedData）及未完成下载后缀排除。
#[test]
fn unit_realtime_debounces_bursts_and_excludes_build_and_partial_downloads() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    let target_dir = downloads.join("project/target/debug");
    let node_dir = downloads.join("project/node_modules/pkg");
    let git_dir = downloads.join("project/.git/objects");
    let derived_dir = downloads.join("DerivedData/App/Build");
    fs::create_dir_all(&target_dir)?;
    fs::create_dir_all(&node_dir)?;
    fs::create_dir_all(&git_dir)?;
    fs::create_dir_all(&derived_dir)?;

    let eicar = decode_eicar()?;
    let excluded_samples = vec![
        target_dir.join("eicar_target.o"),
        node_dir.join("eicar_node.js"),
        git_dir.join("eicar_git.pack"),
        derived_dir.join("eicar_derived.d"),
        downloads.join("installer.dmg.crdownload"),
        downloads.join("archive.zip.part"),
        downloads.join("buffer.tmp"),
    ];
    for path in &excluded_samples {
        fs::write(path, &eicar)?;
    }

    let genuine_threat = downloads.join("dropped_eicar.com");
    fs::write(&genuine_threat, &eicar)?;

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Daily,
                watch_paths: vec![downloads.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 120,
                max_files_per_sec: 100,
                auto_notify: true,
            },
            scan_config: MalwareScanConfig::for_sandbox(root.clone(), root.join("rules")),
            whitelist: Vec::new(),
            enable_os_watcher: false,
        },
        Arc::new(move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        }),
    )?;

    handle.submit_synthetic_events(&excluded_samples);
    let repeated_genuine = vec![genuine_threat.clone(); 8];
    handle.submit_synthetic_events(&repeated_genuine);

    assert!(handle.wait_until_idle(Duration::from_secs(5)));
    let status = handle.status();
    assert!(status.is_running);
    assert_eq!(status.backend_name, "Sandbox Feeder");
    assert_eq!(status.events_excluded, excluded_samples.len() as u64);
    assert_eq!(status.events_debounced, 7);
    assert_eq!(status.files_scanned, 1);
    assert_eq!(status.threats_detected, 1);

    let captured = alerts.lock().map_err(|_| "alerts mutex poisoned")?.clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].source, RealtimeAlertSource::FSEventsRealtime);
    assert_eq!(
        captured[0].threat.file_path,
        genuine_threat.to_string_lossy()
    );
    handle.stop();
    assert!(!handle.status().is_running);
    Ok(())
}

/// 签署并应用包含自定义文本特征的 v2 规则包以触发增量扫描重索引。
fn apply_custom_v2_rule(
    rules_dir: &std::path::Path,
    scan_cfg: &mut MalwareScanConfig,
    next_version: u32,
) -> TestResult {
    let seed = [0x42u8; 32];
    let payload = MalwareRuleSetPayload {
        version: next_version,
        published_epoch_secs: 1_780_000_000,
        rules: vec![MalwareRule {
            rule_id: "UNIT_CUSTOM_V2_RULE".to_string(),
            name: "Custom V2 Incremental Rule".to_string(),
            family: "Test.RuleBump".to_string(),
            severity: MalwareSeverity::High,
            description: "Synthetic v2 rule for incremental reindex verification".to_string(),
            target_extensions: vec!["txt".to_string()],
            ascii_patterns: vec!["OHMYMAC_V2_CUSTOM_SIGNATURE_TOKEN".to_string()],
            hex_patterns: Vec::new(),
            regex_patterns: Vec::new(),
            condition: RuleCondition::AnyOf,
            max_file_size_bytes: None,
        }],
        malicious_sha256_hashes: Vec::new(),
    };
    let (envelope, trusted_key) = sign_rule_bundle_with_seed(&payload, "test-key-v2", &seed)?;
    scan_cfg.trusted_keys.push(trusted_key);
    let envelope_json = serde_json::to_vec(&envelope)?;
    let _ = verify_and_apply_rule_bundle(rules_dir, &envelope_json, &scan_cfg.trusted_keys)?;
    Ok(())
}

/// 执行单轮隔离沙盒增量扫描以简化多轮缓存对照测试代码。
fn run_inc_pass(
    scan_cfg: &MalwareScanConfig,
    request: &IncrementalScanRequest,
    cache: HashMap<String, IncrementalCacheEntry>,
    cancel: &AtomicBool,
) -> Result<omm_protection::IncrementalScanOutput, Box<dyn Error>> {
    Ok(scan_malware_incremental(
        IncrementalScanInput {
            config: scan_cfg.clone(),
            request: request.clone(),
            excluded_dir_names: Vec::new(),
            whitelist: Vec::new(),
            existing_cache: cache,
        },
        cancel,
    )?)
}

/// 验证增量扫描在第二次扫描跳过未修改文件、文件内容变更时重新扫描，且规则升级时触发全量重索引。
#[test]
fn unit_incremental_scan_skips_unmodified_and_rescans_on_change_or_rule_update() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    let rules_dir = root.join("rules");
    fs::create_dir_all(&downloads)?;
    fs::create_dir_all(&rules_dir)?;

    let clean_a = downloads.join("readme.txt");
    let clean_b = downloads.join("notes.txt");
    let custom_marker_file = downloads.join("future_rule_sample.txt");
    fs::write(&clean_a, b"clean document alpha")?;
    fs::write(&clean_b, b"clean document beta")?;
    fs::write(&custom_marker_file, b"OHMYMAC_V2_CUSTOM_SIGNATURE_TOKEN")?;

    let mut scan_cfg = MalwareScanConfig::for_sandbox(root.clone(), rules_dir.clone());
    let request = IncrementalScanRequest {
        custom_paths: vec![downloads.to_string_lossy().to_string()],
        include_default_targets: false,
    };
    let cancel = AtomicBool::new(false);

    let pass1 = run_inc_pass(&scan_cfg, &request, HashMap::new(), &cancel)?;
    assert_eq!(pass1.report.scan_report.scanned_file_count, 3);
    assert_eq!(pass1.report.skipped_unmodified_count, 0);
    assert!(!pass1.report.reindexed_due_to_rule_update);

    let mut cache: HashMap<String, IncrementalCacheEntry> = pass1
        .updated_cache_entries
        .into_iter()
        .map(|entry| (entry.canonical_path.clone(), entry))
        .collect();

    let pass2 = run_inc_pass(&scan_cfg, &request, cache.clone(), &cancel)?;
    assert_eq!(pass2.report.scan_report.scanned_file_count, 0);
    assert_eq!(pass2.report.skipped_unmodified_count, 3);

    fs::write(
        &clean_b,
        b"clean document beta modified with extra payload bytes",
    )?;
    let pass3 = run_inc_pass(&scan_cfg, &request, cache.clone(), &cancel)?;
    assert_eq!(pass3.report.scan_report.scanned_file_count, 1);
    assert_eq!(pass3.report.skipped_unmodified_count, 2);
    for entry in pass3.updated_cache_entries {
        cache.insert(entry.canonical_path.clone(), entry);
    }

    apply_custom_v2_rule(
        &rules_dir,
        &mut scan_cfg,
        pass1.report.scan_report.rule_db.version + 1,
    )?;
    let pass4 = run_inc_pass(&scan_cfg, &request, cache, &cancel)?;
    assert!(pass4.report.reindexed_due_to_rule_update);
    assert_eq!(pass4.report.skipped_unmodified_count, 0);
    assert_eq!(pass4.report.scan_report.scanned_file_count, 3);
    assert_eq!(pass4.report.scan_report.threats.len(), 1);
    assert_eq!(pass4.report.new_alerts.len(), 1);
    assert_eq!(
        pass4.report.new_alerts[0].source,
        RealtimeAlertSource::PeriodicIncremental
    );
    Ok(())
}

/// 验证文件名为 `build` 或 `target` 的常规恶意文件不会被目录排除规则误跳过，而子目录 `target/` 仍被排除。
#[test]
fn unit_realtime_detects_malicious_regular_files_named_build_or_target() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    let nested_target = downloads.join("project/target");
    fs::create_dir_all(&nested_target)?;

    let eicar = decode_eicar()?;
    let file_named_build = downloads.join("build");
    let file_named_target = downloads.join("target");
    let dir_target_child = nested_target.join("foo.o");
    fs::write(&file_named_build, &eicar)?;
    fs::write(&file_named_target, &eicar)?;
    fs::write(&dir_target_child, &eicar)?;

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Off,
                watch_paths: vec![downloads.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 60,
                max_files_per_sec: 100,
                auto_notify: true,
            },
            scan_config: MalwareScanConfig::for_sandbox(root.clone(), root.join("rules")),
            whitelist: Vec::new(),
            enable_os_watcher: false,
        },
        Arc::new(move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        }),
    )?;

    handle.submit_synthetic_events(&[
        file_named_build.clone(),
        file_named_target.clone(),
        dir_target_child,
    ]);
    assert!(handle.wait_until_idle(Duration::from_secs(5)));

    let status = handle.status();
    assert_eq!(status.events_excluded, 1);
    assert_eq!(status.files_scanned, 2);
    assert_eq!(status.threats_detected, 2);

    let captured = alerts.lock().map_err(|_| "alerts mutex poisoned")?.clone();
    assert_eq!(captured.len(), 2);
    let paths: Vec<String> = captured.into_iter().map(|a| a.threat.file_path).collect();
    assert!(paths.contains(&file_named_build.to_string_lossy().to_string()));
    assert!(paths.contains(&file_named_target.to_string_lossy().to_string()));
    handle.stop();
    Ok(())
}

/// 验证同秒等长文件被篡改为恶意载荷时亚秒纳秒戳触发复检，同时驱逐过时洁净缓存且缓存计数不重复累加。
#[test]
fn unit_incremental_detects_subsecond_same_size_overwrite_and_evicts_cache() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let eicar = decode_eicar()?;
    let sample = downloads.join("swap_target.dat");
    fs::write(&sample, vec![b'A'; eicar.len()])?;

    let scan_cfg = MalwareScanConfig::for_sandbox(root.clone(), root.join("rules"));
    let request = IncrementalScanRequest {
        custom_paths: vec![downloads.to_string_lossy().to_string()],
        include_default_targets: false,
    };
    let cancel = AtomicBool::new(false);

    let pass1 = run_inc_pass(&scan_cfg, &request, HashMap::new(), &cancel)?;
    assert_eq!(pass1.report.scan_report.scanned_file_count, 1);
    assert_eq!(pass1.report.cache_entries_count, 1);
    assert!(pass1.evicted_cache_paths.is_empty());

    let mut cache: HashMap<String, IncrementalCacheEntry> = pass1
        .updated_cache_entries
        .into_iter()
        .map(|entry| (entry.canonical_path.clone(), entry))
        .collect();
    let canonical_sample = sample.to_string_lossy().to_string();
    fs::write(&sample, &eicar)?;
    if let Some(entry) = cache.get_mut(&canonical_sample) {
        entry.mtime_nanos = entry.mtime_nanos.wrapping_add(1);
    }

    let pass2 = run_inc_pass(&scan_cfg, &request, cache, &cancel)?;
    assert_eq!(pass2.report.skipped_unmodified_count, 0);
    assert_eq!(pass2.report.scan_report.scanned_file_count, 1);
    assert_eq!(pass2.report.scan_report.threats.len(), 1);
    assert_eq!(pass2.evicted_cache_paths, vec![canonical_sample]);
    assert_eq!(pass2.report.cache_entries_count, 0);
    Ok(())
}

/// 验证已触发告警的目标在隔离清除去重状态后若再次被投递，会立即再次产生新的实时威胁告警。
#[test]
fn unit_realtime_redropped_threat_after_clear_fires_fresh_alert() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let eicar = decode_eicar()?;
    let target = downloads.join("redrop_eicar.com");
    fs::write(&target, &eicar)?;

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Off,
                watch_paths: vec![downloads.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 50,
                max_files_per_sec: 100,
                auto_notify: true,
            },
            scan_config: MalwareScanConfig::for_sandbox(root.clone(), root.join("rules")),
            whitelist: Vec::new(),
            enable_os_watcher: false,
        },
        Arc::new(move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        }),
    )?;

    handle.submit_synthetic_events(std::slice::from_ref(&target));
    assert!(handle.wait_until_idle(Duration::from_secs(4)));
    let first = alerts.lock().map_err(|_| "alerts mutex poisoned")?.clone();
    assert_eq!(first.len(), 1);

    fs::remove_file(&target)?;
    handle.clear_emitted_alert_for_target(&first[0].threat.file_path, &first[0].threat.sha256_hex);
    fs::write(&target, &eicar)?;
    handle.submit_synthetic_events(std::slice::from_ref(&target));
    assert!(handle.wait_until_idle(Duration::from_secs(4)));

    let all = alerts.lock().map_err(|_| "alerts mutex poisoned")?.clone();
    assert_eq!(all.len(), 2);
    handle.stop();
    Ok(())
}

/// 在 macOS 平台启动真实 CoreServices FSEvents 监听流，验证外部进程写入沙盒目录触发实时告警并优雅退出。
#[cfg(target_os = "macos")]
#[test]
fn unit_macos_fsevents_real_tempdir_delivers_external_write_alert() -> TestResult {
    use std::path::PathBuf;
    use std::time::Instant;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let watch_dir = root.join("Downloads");
    fs::create_dir_all(&watch_dir)?;

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Off,
                watch_paths: vec![watch_dir.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 80,
                max_files_per_sec: 100,
                auto_notify: true,
            },
            scan_config: MalwareScanConfig::for_sandbox(root.clone(), root.join("rules")),
            whitelist: Vec::new(),
            enable_os_watcher: true,
        },
        Arc::new(move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        }),
    )?;

    assert_eq!(handle.status().backend_name, "macOS FSEvents");
    assert_eq!(handle.status().watched_path_count, 1);

    let staged = root.join("staged_eicar.dat");
    fs::write(&staged, decode_eicar()?)?;
    let dropped: PathBuf = watch_dir.join("external_eicar.com");
    let copy_status = std::process::Command::new("/bin/cp")
        .arg(&staged)
        .arg(&dropped)
        .status()?;
    assert!(copy_status.success());

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut detected = false;
    while Instant::now() < deadline {
        if let Ok(guard) = alerts.lock()
            && !guard.is_empty()
        {
            detected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(
        detected,
        "expected macOS FSEvents to deliver external file write alert"
    );
    let status = handle.status();
    assert!(status.events_received >= 1);
    assert!(status.threats_detected >= 1);
    handle.stop();
    assert!(!handle.status().is_running);
    Ok(())
}
