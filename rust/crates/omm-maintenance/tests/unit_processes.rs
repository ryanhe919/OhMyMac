//! 单元测试：验证全局登录与后台项扫描、孤立残留判定、BTM 合并、内嵌辅助项与进程控制。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use omm_domain::{BackgroundItemKind, ProcessSample, ProcessSignalKind, ProcessSnapshot};
use omm_maintenance::{
    BtmRecord, LaunchctlSnapshot, StartupScanConfig, scan_global_startup_items_with_config,
    terminate_process,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 向测试目录写入标准 XML 格式的启动项属性列表文件。
fn write_test_plist(path: &Path, label: &str, program: &str) -> Result<(), std::io::Error> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>Label</key><string>{label}</string>\n\
<key>ProgramArguments</key><array><string>{program}</string></array>\n\
</dict></plist>\n"
    );
    fs::write(path, xml)
}

/// 在临时目录下合成包含有效应用、内嵌 LoginItem、孤立代理及 Apple 代理的扫描配置。
fn build_startup_scan_fixture(root: &Path) -> Result<StartupScanConfig, Box<dyn Error>> {
    let agents_dir = root.join("LaunchAgents");
    let apps_dir = root.join("Applications");
    let active_bin = apps_dir.join("ActiveApp.app/Contents/MacOS/ActiveHelper");
    let embedded_login_dir =
        apps_dir.join("ActiveApp.app/Contents/Library/LoginItems/ActiveLauncher.app/Contents");
    fs::create_dir_all(&agents_dir)?;
    if let Some(parent) = active_bin.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&active_bin, b"binary")?;
    fs::create_dir_all(&embedded_login_dir)?;
    fs::write(
        embedded_login_dir.join("Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>CFBundleIdentifier</key><string>com.example.active.launcher</string>\
<key>CFBundleName</key><string>ActiveLauncher</string>\
<key>CFBundleExecutable</key><string>ActiveLauncher</string>\
</dict></plist>",
    )?;

    write_test_plist(
        &agents_dir.join("com.example.active.plist"),
        "com.example.active",
        &active_bin.to_string_lossy(),
    )?;
    write_test_plist(
        &agents_dir.join("com.deleted.orphan.plist"),
        "com.deleted.orphan",
        &apps_dir
            .join("RemovedApp.app/Contents/MacOS/Ghost")
            .to_string_lossy(),
    )?;
    write_test_plist(
        &agents_dir.join("com.apple.spotlight.test.plist"),
        "com.apple.spotlight.test",
        "/System/Library/CoreServices/Spotlight.app/Contents/MacOS/Spotlight",
    )?;

    let mut launchctl = LaunchctlSnapshot::default();
    launchctl
        .running_pids
        .insert("com.example.active".to_string(), 7777);

    let processes = ProcessSnapshot {
        processes: vec![ProcessSample {
            pid: 7777,
            ppid: 1,
            name: "ActiveHelper".to_string(),
            executable_path: Some(active_bin.to_string_lossy().to_string()),
            bundle_id: None,
            user_name: "demo".to_string(),
            cpu_percent_tenths: 42,
            memory_bytes: 96_000_000,
            cpu_time_secs: 18,
            is_system_protected: false,
            is_self_process: false,
            is_gui_app: false,
            protection_reason: None,
        }],
        heavy_cpu_count: 0,
        heavy_memory_count: 0,
        total_process_count: 1,
        sampled_at_epoch_secs: 1_766_550_000,
    };

    let btm_records = vec![
        BtmRecord {
            identifier: "com.example.active".to_string(),
            name: "Duplicate Active".to_string(),
            item_type: "agent".to_string(),
            is_enabled: true,
            url_path: None,
            executable_path: None,
            parent_identifier: None,
        },
        BtmRecord {
            identifier: "com.raycast.macos".to_string(),
            name: "Raycast".to_string(),
            item_type: "app".to_string(),
            is_enabled: true,
            url_path: Some(apps_dir.join("ActiveApp.app").to_string_lossy().to_string()),
            executable_path: Some("Contents/MacOS/ActiveHelper".to_string()),
            parent_identifier: None,
        },
    ];

    Ok(StartupScanConfig {
        plist_dirs: vec![(agents_dir, BackgroundItemKind::UserLaunchAgent, false)],
        app_dirs: vec![apps_dir],
        installed_apps: None,
        launchctl,
        processes,
        btm_records,
    })
}

/// 验证 LaunchAgents 扫描、孤立残留检出、实时进程关联、BTM 去重合并与内嵌 LoginItem 发现。
#[test]
fn unit_startup_scan_detects_orphans_embedded_items_btm_and_live_metrics() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let config = build_startup_scan_fixture(&root)?;

    let inv = scan_global_startup_items_with_config(&config);
    assert_eq!(inv.background_items.len(), 3);
    assert_eq!(inv.login_items.len(), 2);
    assert_eq!(inv.orphaned_count, 1);
    assert!(inv.running_count >= 1);

    let orphan = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.deleted.orphan")
        .ok_or("missing orphan item")?;
    assert!(orphan.is_orphaned);
    assert!(orphan.can_remove_to_trash);
    assert!(orphan.can_toggle_directly);

    let active = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.example.active")
        .ok_or("missing active item")?;
    assert!(!active.is_orphaned);
    assert!(active.is_running);
    assert_eq!(active.running_pid, Some(7777));
    assert_eq!(active.cpu_percent_tenths, 42);
    assert_eq!(active.memory_bytes, 96_000_000);

    let apple = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.apple.spotlight.test")
        .ok_or("missing apple item")?;
    assert!(apple.is_apple_system);
    assert!(!apple.is_orphaned);
    assert!(!apple.can_toggle_directly);
    assert!(!apple.can_remove_to_trash);
    Ok(())
}

/// 验证针对普通用户自有短生命周期子进程可执行优雅终止并成功回收进程。
#[cfg(unix)]
#[tokio::test]
async fn unit_terminate_process_terminates_owned_disposable_child() -> TestResult {
    let sleep_bin = if Path::new("/bin/sleep").is_file() {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    };
    let mut child = Command::new(sleep_bin)
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();

    let result = terminate_process(pid, ProcessSignalKind::GracefulTerminate).await?;
    assert!(result.succeeded);
    assert_eq!(result.pid, pid);

    let _ = child.wait();
    Ok(())
}
