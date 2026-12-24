//! 单元测试：验证全局登录与后台项扫描、BTM 权威状态同步、BundleProgram、关联包孤立判定与进程控制。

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

/// 写入测试夹具所需的内嵌应用组件、关联包孤立代理与系统只读属性列表文件。
fn write_fixture_plists_and_bundles(
    agents_dir: &Path,
    apps_dir: &Path,
    active_bin: &Path,
) -> Result<(), Box<dyn Error>> {
    let embedded_login_dir =
        apps_dir.join("ActiveApp.app/Contents/Library/LoginItems/ActiveLauncher.app/Contents");
    let embedded_agent_dir = apps_dir.join("ActiveApp.app/Contents/Library/LaunchAgents");
    fs::create_dir_all(agents_dir)?;
    if let Some(parent) = active_bin.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(active_bin, b"binary")?;
    fs::create_dir_all(&embedded_login_dir)?;
    fs::create_dir_all(&embedded_agent_dir)?;
    fs::write(
        embedded_login_dir.join("Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>CFBundleIdentifier</key><string>com.example.active.launcher</string>\
<key>CFBundleName</key><string>ActiveLauncher</string>\
<key>CFBundleExecutable</key><string>ActiveLauncher</string>\
</dict></plist>",
    )?;
    fs::write(
        embedded_agent_dir.join("com.example.active.bundled.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>Label</key><string>com.example.active.bundled</string>\
<key>BundleProgram</key><string>Contents/MacOS/ActiveHelper</string>\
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
    fs::write(
        agents_dir.join("com.deleted.assoc-only.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>Label</key><string>com.deleted.assoc-only</string>\
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>true</string></array>\
<key>AssociatedBundleIdentifiers</key><array><string>com.deleted.uninstalled</string></array>\
</dict></plist>",
    )?;
    write_test_plist(
        &agents_dir.join("com.apple.spotlight.test.plist"),
        "com.apple.spotlight.test",
        "/System/Library/CoreServices/Spotlight.app/Contents/MacOS/Spotlight",
    )?;
    Ok(())
}

/// 在临时目录下合成包含有效应用、内嵌 LoginItem、BundleProgram 辅助项及孤立代理的扫描配置。
fn build_startup_scan_fixture(root: &Path) -> Result<StartupScanConfig, Box<dyn Error>> {
    let agents_dir = root.join("LaunchAgents");
    let apps_dir = root.join("Applications");
    let active_bin = apps_dir.join("ActiveApp.app/Contents/MacOS/ActiveHelper");
    write_fixture_plists_and_bundles(&agents_dir, &apps_dir, &active_bin)?;

    let mut launchctl = LaunchctlSnapshot::default();
    launchctl
        .running_pids
        .insert("com.example.active".to_string(), 7777);

    let processes = ProcessSnapshot {
        processes: vec![ProcessSample {
            pid: 7777,
            ppid: 1,
            uid: Some(501),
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
            name: "Authoritative BTM Override".to_string(),
            item_type: "agent".to_string(),
            is_enabled: false,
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

/// 验证 LaunchAgents 扫描、BTM 启用态覆写、BundleProgram 解析与关联 Bundle ID 孤立检出。
#[test]
fn unit_startup_scan_detects_orphans_embedded_items_btm_and_live_metrics() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let config = build_startup_scan_fixture(&root)?;

    let inv = scan_global_startup_items_with_config(&config);
    assert_eq!(inv.background_items.len(), 5);
    assert_eq!(inv.login_items.len(), 2);
    assert_eq!(inv.orphaned_count, 2);
    assert!(inv.running_count >= 1);

    let orphan = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.deleted.orphan")
        .ok_or("missing orphan item")?;
    assert!(orphan.is_orphaned);
    assert!(orphan.can_remove_to_trash);

    let assoc_orphan = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.deleted.assoc-only")
        .ok_or("missing associated bundle orphan item")?;
    assert!(assoc_orphan.is_orphaned);

    let bundled = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.example.active.bundled")
        .ok_or("missing BundleProgram embedded item")?;
    assert!(
        bundled
            .program_path
            .as_deref()
            .is_some_and(|p| p.ends_with("ActiveApp.app/Contents/MacOS/ActiveHelper"))
    );

    let active = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.example.active")
        .ok_or("missing active item")?;
    assert!(!active.is_orphaned);
    assert!(!active.is_enabled);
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

/// 验证针对普通用户自有短生命周期子进程可执行身份核验后的优雅终止并拒绝身份不匹配的 PID 复用。
#[cfg(unix)]
#[tokio::test]
async fn unit_terminate_process_verifies_identity_and_terminates_owned_child() -> TestResult {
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

    let mismatch = terminate_process(
        pid,
        ProcessSignalKind::GracefulTerminate,
        Some("different-app"),
        None,
    )
    .await;
    assert!(mismatch.is_err());

    let result = terminate_process(
        pid,
        ProcessSignalKind::GracefulTerminate,
        Some("sleep"),
        None,
    )
    .await?;
    assert!(result.succeeded);
    assert_eq!(result.pid, pid);

    let _ = child.wait();
    Ok(())
}
