//! 实时恶意软件监控高并发压力测试：模拟短时写入 2,000 个构建文件与突发风暴，验证去抖、限流、零死锁且真实威胁不漏报。

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use omm_domain::{PeriodicScanFrequency, RealtimeMalwareAlert, RealtimeProtectionConfig};
use omm_protection::{MalwareScanConfig, RealtimeMonitorConfig, RealtimeMonitorHandle, hex_decode};

type TestResult = Result<(), Box<dyn Error>>;

const BUILD_STRESS_FILES: usize = 2_000; // 短时压力测试写入的源码构建文件总数（target + node_modules）
const BURST_REPEATED_EVENTS: usize = 80; // 同一路径高频重复写入事件次数以验证去抖动合并
const STRESS_MAX_ELAPSED_SECS: u64 = 15; // 2,000+ 文件混合突发压测允许的最大耗时上限秒数
const EICAR_STRESS_RT_HEX: [&str; 4] = [
    // 压力测试标准 EICAR 68 字节样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
];

/// 模拟短时写入 2,000 个 target/node_modules 构建文件并混合突发写入，验证零死锁、排除生效且 Downloads 真实 EICAR 必被检出。
#[test]
fn stress_realtime_2000_build_files_burst_catches_genuine_eicar_without_deadlock() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    let target_dir = downloads.join("rust_workspace/target/debug/deps");
    let node_dir = downloads.join("web_workspace/node_modules/heavy_pkg");
    fs::create_dir_all(&target_dir)?;
    fs::create_dir_all(&node_dir)?;

    let alerts: Arc<Mutex<Vec<RealtimeMalwareAlert>>> = Arc::new(Mutex::new(Vec::new()));
    let alerts_cb = Arc::clone(&alerts);
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Daily,
                watch_paths: vec![downloads.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 80,
                max_files_per_sec: 40,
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

    let started = Instant::now();
    let mut build_paths: Vec<PathBuf> = Vec::with_capacity(BUILD_STRESS_FILES);
    for idx in 0..(BUILD_STRESS_FILES / 2) {
        let rust_obj = target_dir.join(format!("crate_{idx:04}.rlib"));
        fs::write(&rust_obj, b"synthetic rust build object")?;
        build_paths.push(rust_obj);

        let js_mod = node_dir.join(format!("mod_{idx:04}.js"));
        fs::write(&js_mod, b"module.exports = {};")?;
        build_paths.push(js_mod);
    }

    let hot_benign = downloads.join("streaming_download.bin");
    fs::write(&hot_benign, b"benign chunked download payload")?;
    let eicar_path = downloads.join("real_threat_eicar.com");
    fs::write(&eicar_path, hex_decode(&EICAR_STRESS_RT_HEX.concat())?)?;

    for chunk in build_paths.chunks(200) {
        handle.submit_synthetic_events(chunk);
    }
    let burst_same = vec![hot_benign.clone(); BURST_REPEATED_EVENTS];
    handle.submit_synthetic_events(&burst_same);
    handle.submit_synthetic_events(std::slice::from_ref(&eicar_path));

    assert!(
        handle.wait_until_idle(Duration::from_secs(STRESS_MAX_ELAPSED_SECS)),
        "realtime pipeline did not drain within latency budget"
    );
    let elapsed = started.elapsed();
    let status = handle.status();

    assert!(
        elapsed.as_secs() < STRESS_MAX_ELAPSED_SECS,
        "2000-file stress test exceeded budget: {elapsed:?}"
    );
    assert_eq!(status.events_excluded, BUILD_STRESS_FILES as u64);
    assert!(status.events_debounced >= (BURST_REPEATED_EVENTS - 1) as u64);
    assert_eq!(status.files_scanned, 2);
    assert_eq!(status.threats_detected, 1);

    let captured = alerts.lock().map_err(|_| "alerts mutex poisoned")?.clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].threat.file_path, eicar_path.to_string_lossy());

    handle.stop();
    assert!(!handle.status().is_running);
    Ok(())
}

/// 验证低速率令牌桶配置下突发大量不同非排除文件时限流计数器生效且随时可无死锁优雅中止。
#[test]
fn stress_realtime_rate_limiter_throttles_distinct_flood_and_stops_cleanly() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let mut distinct_files = Vec::with_capacity(40);
    for idx in 0..40 {
        let p = downloads.join(format!("burst_{idx:03}.txt"));
        fs::write(&p, format!("benign flood payload #{idx}"))?;
        distinct_files.push(p);
    }

    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: RealtimeProtectionConfig {
                enabled: true,
                periodic_frequency: PeriodicScanFrequency::Off,
                watch_paths: vec![downloads.to_string_lossy().to_string()],
                excluded_dir_names: Vec::new(),
                debounce_ms: 50,
                max_files_per_sec: 4,
                auto_notify: true,
            },
            scan_config: MalwareScanConfig::for_sandbox(root.clone(), root.join("rules")),
            whitelist: Vec::new(),
            enable_os_watcher: false,
        },
        Arc::new(|_| {}),
    )?;

    handle.submit_synthetic_events(&distinct_files);
    std::thread::sleep(Duration::from_millis(220));
    let mid_status = handle.status();
    assert!(
        mid_status.events_rate_limited > 0,
        "expected token bucket rate limiter to throttle 40 distinct files at 4 files/sec"
    );

    let stop_started = Instant::now();
    handle.stop();
    assert!(stop_started.elapsed() < Duration::from_secs(2));
    assert!(!handle.status().is_running);
    Ok(())
}

/// 验证 60 个真实非排除文件（末尾放置 EICAR 威胁）在 20 文件/秒限流下全部按节奏扫描，零静默漏报与规避。
#[test]
fn stress_realtime_60_file_burst_paces_all_files_and_catches_last_eicar() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let mut burst_paths = Vec::with_capacity(60);
    for idx in 0..59 {
        let p = downloads.join(format!("genuine_{idx:03}.txt"));
        fs::write(&p, format!("benign downloaded document #{idx}"))?;
        burst_paths.push(p);
    }
    let last_eicar = downloads.join("genuine_059_eicar.com");
    fs::write(&last_eicar, hex_decode(&EICAR_STRESS_RT_HEX.concat())?)?;
    burst_paths.push(last_eicar.clone());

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
                max_files_per_sec: 20,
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

    handle.submit_synthetic_events(&burst_paths);
    assert!(
        handle.wait_until_idle(Duration::from_secs(12)),
        "60-file paced burst should drain cleanly without deadlock"
    );

    let status = handle.status();
    assert_eq!(status.files_scanned, 60);
    assert!(
        status.events_rate_limited > 0,
        "expected token bucket pacing counter to record rate limiting"
    );
    assert_eq!(status.threats_detected, 1);

    let captured = alerts.lock().map_err(|_| "alerts mutex poisoned")?.clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].threat.file_path, last_eicar.to_string_lossy());

    handle.stop();
    assert!(!handle.status().is_running);
    Ok(())
}
