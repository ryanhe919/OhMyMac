//! 实时恶意软件监控安全对抗测试：验证反符号链接、自目录防死循环、系统保护路径不可隔离及非法配置钳位拦截。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{
    DomainError, MacOsSafetyGuard, MalwareSeverity, PeriodicScanFrequency, RealtimeMalwareAlert,
    RealtimeProtectionConfig, SafetyGuard,
};
use omm_protection::{
    FilterDecision, MalwareScanConfig, QuarantineMetadataInput, QuarantineVault,
    RealtimeMonitorConfig, RealtimeMonitorHandle, RealtimePathFilter, hex_decode, sha256_hex,
};

type TestResult = Result<(), Box<dyn Error>>;

const EICAR_SEC_HEX: [&str; 4] = [
    // 安全对抗测试标准 EICAR 68 字节样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
];

/// 验证实时过滤器与查杀管线严格拒绝符号链接文件与跨根目录越界符号链接目录（O_NOFOLLOW）。
#[cfg(unix)]
#[test]
fn security_realtime_rejects_symlinks_and_outside_root_escapes() -> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let watched = root.join("Downloads");
    let outside = root.join("OutsideSecret");
    fs::create_dir_all(&watched)?;
    fs::create_dir_all(&outside)?;

    let eicar = hex_decode(&EICAR_SEC_HEX.concat())?;
    let outside_eicar = outside.join("secret_eicar.com");
    fs::write(&outside_eicar, &eicar)?;

    let file_symlink = watched.join("evil_link.com");
    symlink(&outside_eicar, &file_symlink)?;

    let dir_symlink = watched.join("escape_dir");
    symlink(&outside, &dir_symlink)?;
    let escaped_child = dir_symlink.join("secret_eicar.com");

    let filter = RealtimePathFilter::new(vec![watched.clone()], Vec::new(), &[]);
    assert_eq!(
        filter.classify_path(&file_symlink),
        FilterDecision::ExcludedSymlink
    );
    assert_eq!(
        filter.classify_path(&escaped_child),
        FilterDecision::ExcludedOutsideRoots
    );
    assert_eq!(
        filter.classify_path(&outside_eicar),
        FilterDecision::ExcludedOutsideRoots
    );

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Off,
                watch_paths: vec![watched.to_string_lossy().to_string()],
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

    handle.submit_synthetic_events(&[file_symlink, escaped_child, outside_eicar]);
    assert!(handle.wait_until_idle(Duration::from_secs(4)));
    assert_eq!(handle.status().files_scanned, 0);
    assert_eq!(handle.status().threats_detected, 0);
    assert!(
        alerts
            .lock()
            .map_err(|_| "alerts mutex poisoned")?
            .is_empty()
    );
    handle.stop();
    Ok(())
}

/// 验证自身 `quarantine/` 与 `rules/` 目录即使位于监听根内也强制自排除，杜绝隔离与更新引发死循环。
#[test]
fn security_realtime_excludes_internal_quarantine_and_rules_dirs() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let quarantine_dir = root.join("quarantine");
    let rules_dir = root.join("rules");
    fs::create_dir_all(&quarantine_dir)?;
    fs::create_dir_all(&rules_dir)?;

    let eicar = hex_decode(&EICAR_SEC_HEX.concat())?;
    let q_blob = quarantine_dir.join("q-sample.ommq");
    let r_bundle = rules_dir.join("active-rules.json");
    fs::write(&q_blob, &eicar)?;
    fs::write(&r_bundle, &eicar)?;

    let mut scan_cfg = MalwareScanConfig::for_sandbox(root.clone(), rules_dir.clone());
    scan_cfg.quarantine_dir = Some(quarantine_dir.clone());

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Off,
                watch_paths: vec![root.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 50,
                max_files_per_sec: 100,
                auto_notify: true,
            },
            scan_config: scan_cfg,
            whitelist: Vec::new(),
            enable_os_watcher: false,
        },
        Arc::new(move |alert| {
            if let Ok(mut guard) = alerts_cb.lock() {
                guard.push(alert);
            }
        }),
    )?;

    handle.submit_synthetic_events(&[q_blob, r_bundle]);
    assert!(handle.wait_until_idle(Duration::from_secs(4)));
    let status = handle.status();
    assert_eq!(status.events_excluded, 2);
    assert_eq!(status.files_scanned, 0);
    assert_eq!(status.threats_detected, 0);
    handle.stop();
    Ok(())
}

/// 验证受系统保护路径绝不允许经由实时告警隔离，且非法配置参数会被严格拦截或钳位至安全区间。
#[test]
fn security_realtime_blocks_protected_quarantine_and_clamps_invalid_config() -> TestResult {
    let protected_path = Path::new("/System/Library/LaunchDaemons/com.apple.fake.plist");
    assert!(MacOsSafetyGuard.validate_removable(protected_path).is_err());

    let tmp = tempfile::tempdir()?;
    let vault = QuarantineVault::new(tmp.path().join("quarantine"));
    let blocked = vault.quarantine_file(
        protected_path,
        QuarantineMetadataInput {
            rule_id: "REALTIME_TEST".to_string(),
            rule_name: "Protected System Target".to_string(),
            family: "Test".to_string(),
            severity: MalwareSeverity::Critical,
            reason: "Realtime alert quarantine attempt".to_string(),
            expected_sha256_hex: None,
        },
    );
    assert!(blocked.is_err());

    let invalid_traversal = RealtimeProtectionConfig {
        watch_paths: vec!["/Users/demo/../../etc".to_string()],
        ..Default::default()
    };
    assert!(invalid_traversal.validate_and_clamp().is_err());

    let invalid_nul = RealtimeProtectionConfig {
        watch_paths: vec!["/Users/demo/Downloads\0evil".to_string()],
        ..Default::default()
    };
    assert!(invalid_nul.validate_and_clamp().is_err());

    let invalid_excluded = RealtimeProtectionConfig {
        excluded_dir_names: vec!["../escape".to_string()],
        ..Default::default()
    };
    assert!(invalid_excluded.validate_and_clamp().is_err());

    let extreme = RealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: PeriodicScanFrequency::Weekly,
        watch_paths: vec!["/Users/demo/Downloads".to_string()],
        excluded_dir_names: vec!["custom_out".to_string()],
        debounce_ms: 0,
        max_files_per_sec: 0,
        auto_notify: true,
    };
    let clamped = extreme.validate_and_clamp()?;
    assert_eq!(clamped.debounce_ms, omm_domain::MIN_REALTIME_DEBOUNCE_MS);
    assert_eq!(
        clamped.max_files_per_sec,
        omm_domain::MIN_REALTIME_MAX_FILES_PER_SEC
    );
    Ok(())
}

/// 验证实时告警一键隔离前若文件已被替换为无害内容，TOCTOU SHA-256 复验立即拒绝并保留无害文件不被误删。
#[test]
fn security_quarantine_rejects_toctou_sha256_file_swap() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let vault = QuarantineVault::new(root.join("quarantine"));
    let target = root.join("Downloads/swapped_target.bin");
    fs::create_dir_all(target.parent().ok_or("missing parent")?)?;

    let eicar = hex_decode(&EICAR_SEC_HEX.concat())?;
    fs::write(&target, &eicar)?;
    let expected_eicar_sha256 = sha256_hex(&eicar);

    let benign_replacement = b"legitimate user file swapped in before quarantine";
    fs::write(&target, benign_replacement)?;

    let err = vault.quarantine_file(
        &target,
        QuarantineMetadataInput {
            rule_id: "EICAR_TEST".to_string(),
            rule_name: "EICAR Test Signature".to_string(),
            family: "Test.EICAR".to_string(),
            severity: MalwareSeverity::High,
            reason: "Realtime alert quarantine".to_string(),
            expected_sha256_hex: Some(expected_eicar_sha256),
        },
    );
    assert!(matches!(err, Err(DomainError::InvalidArgument(_))));
    assert!(target.exists());
    assert_eq!(fs::read(&target)?, benign_replacement);
    assert!(vault.list_entries()?.is_empty());
    Ok(())
}

/// 验证命名管道（mkfifo）TOCTOU 替换目标在 `O_NONBLOCK` 标志保护下立即返回不可读，绝不永久阻塞查杀线程。
#[cfg(unix)]
#[test]
fn security_realtime_mkfifo_named_pipe_does_not_block_scanner() -> TestResult {
    use std::process::Command;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    use omm_protection::{FileReadOutcome, read_file_and_full_sha256_bounded};

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;
    let fifo_path = downloads.join("trap_fifo.pipe");

    let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(mkfifo_status.success());

    let started = Instant::now();
    let cancel = AtomicBool::new(false);
    let outcome = read_file_and_full_sha256_bounded(&fifo_path, 1024 * 1024, 1024 * 1024, &cancel)?;
    assert!(matches!(outcome, FileReadOutcome::Unreadable));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "opening mkfifo must fail non-blocking immediately"
    );
    Ok(())
}
