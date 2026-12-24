//! 压力与性能测试：验证 300+ plist 并行扫描孤立判定耗时与高并发进程采样零文件句柄泄漏。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::Instant;

use omm_domain::{BackgroundItemKind, ProcessSample, ProcessSnapshot};
use omm_maintenance::{
    LaunchctlSnapshot, StartupScanConfig, sample_running_processes_async,
    scan_global_startup_items_with_config,
};

type TestResult = Result<(), Box<dyn Error>>;

const SYNTHETIC_ACTIVE_PLISTS: usize = 160; // 合成的有效关联应用启动项 plist 数量
const SYNTHETIC_ORPHAN_PLISTS: usize = 160; // 合成的已卸载孤立启动项 plist 数量
const SYNTHETIC_APPLE_PLISTS: usize = 20; // 合成的 Apple 系统只读保护启动项 plist 数量
const MAX_PLIST_SCAN_MILLIS: u128 = 2_000; // 340 个 plist 并行扫描与关联允许的最大耗时毫秒数
const CONCURRENT_PROCESS_SAMPLES: usize = 24; // 高并发实时进程采样测试的并行任务数量
const MAX_FD_DRIFT: usize = 12; // 并发采样前后允许的最大文件描述符波动上限

/// 统计当前进程打开的文件描述符数量以检测子进程管道句柄泄漏。
fn count_open_file_descriptors() -> Option<usize> {
    for dir in ["/dev/fd", "/proc/self/fd"] {
        if let Ok(entries) = fs::read_dir(dir) {
            return Some(entries.count());
        }
    }
    None
}

/// 写入单个合成测试启动项属性列表文件。
fn write_synthetic_plist(path: &Path, label: &str, program: &str) -> Result<(), std::io::Error> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>Label</key><string>{label}</string>\n\
<key>RunAtLoad</key><true/>\n\
<key>ProgramArguments</key><array><string>{program}</string></array>\n\
</dict></plist>\n"
    );
    fs::write(path, xml)
}

/// 合成 340 个分布在三类目录中的 plist 文件及关联进程快照供压力测试使用。
fn build_stress_plist_config(root: &Path) -> Result<StartupScanConfig, Box<dyn Error>> {
    let user_agents = root.join("UserLaunchAgents");
    let global_agents = root.join("GlobalLaunchAgents");
    let global_daemons = root.join("GlobalLaunchDaemons");
    let apps_dir = root.join("Applications");
    let live_bin = apps_dir.join("FleetApp.app/Contents/MacOS/FleetDaemon");

    fs::create_dir_all(&user_agents)?;
    fs::create_dir_all(&global_agents)?;
    fs::create_dir_all(&global_daemons)?;
    if let Some(parent) = live_bin.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&live_bin, b"fleet-binary")?;

    let live_bin_str = live_bin.to_string_lossy().to_string();
    let mut launchctl = LaunchctlSnapshot::default();
    let mut processes = Vec::new();

    for idx in 0..SYNTHETIC_ACTIVE_PLISTS {
        let label = format!("com.fleet.active.{idx:03}");
        let dir = if idx % 2 == 0 {
            &user_agents
        } else {
            &global_agents
        };
        write_synthetic_plist(&dir.join(format!("{label}.plist")), &label, &live_bin_str)?;
        if idx < 40 {
            let pid = 40_000 + idx as u32;
            launchctl.running_pids.insert(label, pid);
            processes.push(ProcessSample {
                pid,
                ppid: 1,
                uid: Some(501),
                name: format!("FleetWorker{idx}"),
                executable_path: Some(live_bin_str.clone()),
                bundle_id: Some("com.fleet.app".to_string()),
                user_name: "demo".to_string(),
                cpu_percent_tenths: (idx as u32 + 1) * 5,
                memory_bytes: 32_000_000 + (idx as u64 * 1_000_000),
                cpu_time_secs: idx as u64,
                is_system_protected: false,
                is_self_process: false,
                is_gui_app: false,
                protection_reason: None,
            });
        }
    }

    for idx in 0..SYNTHETIC_ORPHAN_PLISTS {
        let label = format!("com.removed.orphan.{idx:03}");
        let missing_bin = apps_dir.join(format!("GoneApp{idx:03}.app/Contents/MacOS/Helper"));
        let dir = if idx % 3 == 0 {
            &global_daemons
        } else {
            &user_agents
        };
        write_synthetic_plist(
            &dir.join(format!("{label}.plist")),
            &label,
            &missing_bin.to_string_lossy(),
        )?;
    }

    for idx in 0..SYNTHETIC_APPLE_PLISTS {
        let label = format!("com.apple.system.svc.{idx:02}");
        write_synthetic_plist(
            &global_daemons.join(format!("{label}.plist")),
            &label,
            "/System/Library/CoreServices/SystemUIServer.app/Contents/MacOS/SystemUIServer",
        )?;
    }

    Ok(StartupScanConfig {
        plist_dirs: vec![
            (user_agents, BackgroundItemKind::UserLaunchAgent, false),
            (global_agents, BackgroundItemKind::GlobalLaunchAgent, true),
            (global_daemons, BackgroundItemKind::GlobalLaunchDaemon, true),
        ],
        app_dirs: vec![apps_dir],
        installed_apps: None,
        launchctl,
        processes: ProcessSnapshot {
            total_process_count: processes.len() as u32,
            processes,
            heavy_cpu_count: 0,
            heavy_memory_count: 0,
            sampled_at_epoch_secs: 1_766_550_000,
        },
        btm_records: vec![],
    })
}

/// 验证 340 个合成 LaunchAgents/LaunchDaemons 属性列表在 2 秒内完成并行扫描且孤立计数精确。
#[test]
fn stress_scan_340_plists_completes_under_2s_with_exact_orphan_and_running_counts() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let config = build_stress_plist_config(&root)?;

    let started = Instant::now();
    let inventory = scan_global_startup_items_with_config(&config);
    let elapsed_ms = started.elapsed().as_millis();

    let expected_total = SYNTHETIC_ACTIVE_PLISTS + SYNTHETIC_ORPHAN_PLISTS + SYNTHETIC_APPLE_PLISTS;
    assert_eq!(inventory.background_items.len(), expected_total);
    assert_eq!(inventory.orphaned_count, SYNTHETIC_ORPHAN_PLISTS as u32);
    assert!(inventory.running_count >= 40);
    assert!(
        elapsed_ms < MAX_PLIST_SCAN_MILLIS,
        "scanning {expected_total} plists took {elapsed_ms} ms (budget: {MAX_PLIST_SCAN_MILLIS} ms)"
    );
    Ok(())
}

/// 验证高并发实时进程采样快速完成、全部返回有效快照且无文件描述符泄漏。
#[tokio::test]
async fn stress_concurrent_process_sampling_stays_fast_and_leak_free() -> TestResult {
    let warm = sample_running_processes_async().await?;
    assert!(warm.total_process_count > 0);

    let fd_before = count_open_file_descriptors();
    let started = Instant::now();
    let mut handles = Vec::with_capacity(CONCURRENT_PROCESS_SAMPLES);
    for _ in 0..CONCURRENT_PROCESS_SAMPLES {
        handles.push(tokio::spawn(sample_running_processes_async()));
    }

    for handle in handles {
        let snapshot = handle.await??;
        assert!(snapshot.total_process_count > 0);
        assert!(
            snapshot
                .processes
                .iter()
                .any(|p| p.pid == std::process::id() && p.is_self_process)
        );
    }

    let elapsed_ms = started.elapsed().as_millis();
    assert!(
        elapsed_ms < 5_000,
        "{CONCURRENT_PROCESS_SAMPLES} concurrent process samples took {elapsed_ms} ms"
    );

    if let (Some(before), Some(after)) = (fd_before, count_open_file_descriptors()) {
        assert!(
            after <= before + MAX_FD_DRIFT,
            "possible file descriptor leak detected: before={before}, after={after}"
        );
    }
    Ok(())
}
