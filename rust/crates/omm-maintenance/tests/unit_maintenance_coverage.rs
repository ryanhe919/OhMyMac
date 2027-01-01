//! 覆盖登录与后台启动项、BTM/launchctl 解析、Mail 备份恢复、内存磁盘格式化、卷校验与命令执行器的综合测试。

use std::error::Error;
use std::fs;
use std::path::Path;

use omm_domain::{BackgroundItemKind, MaintenanceTaskStatus, ProcessSample, ProcessSnapshot};
use omm_maintenance::{
    BtmRecord, InstalledAppIndex, LaunchctlSnapshot, StartupScanConfig,
    audit_and_repair_home_permissions, discover_selectable_volumes, format_bytes_compact,
    inspect_launch_plist_metadata, inspect_user_diagnostic_logs, is_apple_or_self_startup_item,
    is_blocked_system_volume_path, merge_launchctl_output, parse_diskutil_apfs_list,
    parse_diskutil_verify_verdict, parse_mdutil_status, parse_proc_meminfo_output,
    parse_sfltool_dumpbtm_output, parse_tmutil_local_snapshot_count, parse_vm_stat_output,
    read_host_memory_snapshot, read_volume_space_snapshot, scan_global_startup_items_async,
    scan_global_startup_items_with_config, shell_single_quote, validate_spotlight_volume_under,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 在指定路径写入包含 Info.plist 与可选内嵌组件结构的合成 .app 应用包。
fn create_synthetic_app_bundle(
    apps_dir: &Path,
    app_name: &str,
    bundle_id: &str,
    exe_name: &str,
) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let app = apps_dir.join(format!("{app_name}.app"));
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    let info = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>{app_name}</string>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleExecutable</key><string>{exe_name}</string>
</dict></plist>"#
    );
    fs::write(app.join("Contents/Info.plist"), info)?;
    fs::write(app.join("Contents/MacOS").join(exe_name), b"bin")?;
    Ok(app)
}

/// 构造包含完整测试元信息的进程采样样本。
fn make_proc_sample(pid: u32, name: &str, exe: &str, cpu_tenths: u32) -> ProcessSample {
    ProcessSample {
        pid,
        ppid: 1,
        uid: Some(501),
        name: name.to_string(),
        executable_path: Some(exe.to_string()),
        bundle_id: None,
        user_name: "demo".to_string(),
        cpu_percent_tenths: cpu_tenths,
        memory_bytes: 64 * 1024 * 1024,
        cpu_time_secs: 10,
        is_system_protected: false,
        is_self_process: false,
        is_gui_app: false,
        protection_reason: None,
    }
}

/// 构造用于启动项扫描测试的模拟 BTM 记录集合。
fn build_btm_fixture(user_agents: &Path, demo_app: &Path) -> Vec<BtmRecord> {
    vec![
        BtmRecord {
            identifier: "com.ghost.orphan".to_string(),
            name: "Ghost Orphan".to_string(),
            item_type: "legacy agent".to_string(),
            is_enabled: false,
            url_path: Some(
                user_agents
                    .join("com.ghost.orphan.plist")
                    .to_string_lossy()
                    .to_string(),
            ),
            executable_path: None,
            parent_identifier: None,
        },
        BtmRecord {
            identifier: "com.btm.login".to_string(),
            name: "BtmLogin".to_string(),
            item_type: "login item".to_string(),
            is_enabled: true,
            url_path: Some(demo_app.to_string_lossy().to_string()),
            executable_path: Some("Contents/MacOS/DemoTool".to_string()),
            parent_identifier: Some("com.demo.tool".to_string()),
        },
        BtmRecord {
            identifier: "com.btm.bg.missing".to_string(),
            name: "BtmBg".to_string(),
            item_type: "daemon".to_string(),
            is_enabled: true,
            url_path: None,
            executable_path: Some("/opt/nonexistent/btm_worker".to_string()),
            parent_identifier: None,
        },
    ]
}

/// 在测试沙盒中准备包含嵌入式组件、孤立代理与 BTM 数据的全局启动项扫描配置。
fn build_startup_scan_fixture(root: &Path) -> Result<StartupScanConfig, Box<dyn Error>> {
    let apps_dir = root.join("Applications");
    let user_agents = root.join("UserLaunchAgents");
    let global_daemons = root.join("GlobalDaemons");
    fs::create_dir_all(&apps_dir)?;
    fs::create_dir_all(&user_agents)?;
    fs::create_dir_all(&global_daemons)?;

    let demo_app = create_synthetic_app_bundle(&apps_dir, "DemoTool", "com.demo.tool", "DemoTool")?;
    let helper_login_dir = demo_app.join("Contents/Library/LoginItems");
    fs::create_dir_all(&helper_login_dir)?;
    create_synthetic_app_bundle(
        &helper_login_dir,
        "DemoLoginHelper",
        "com.demo.tool.loginhelper",
        "DemoLoginHelper",
    )?;
    let embedded_agents = demo_app.join("Contents/Library/LaunchAgents");
    fs::create_dir_all(&embedded_agents)?;
    fs::write(
        embedded_agents.join("com.demo.tool.embedded.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>BundleProgram</key><string>Contents/MacOS/DemoTool</string>
        </dict></plist>"#,
    )?;
    fs::write(embedded_agents.join("bad.plist"), b"not a valid plist")?;
    fs::write(user_agents.join("corrupt.plist"), b"not-plist")?;
    fs::write(
        user_agents.join("fallback_stem.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
              <key>ProgramArguments</key><array>
                <string>/usr/bin/open</string><string>-a</string><string>{}</string>
              </array>
              <key>AssociatedBundleIdentifiers</key><string>com.demo.tool</string>
            </dict></plist>"#,
            demo_app.display()
        ),
    )?;
    fs::write(
        user_agents.join("com.ghost.orphan.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>Label</key><string>com.ghost.orphan</string>
          <key>Program</key><string>/Applications/RemovedApp.app/Contents/MacOS/RemovedApp</string>
        </dict></plist>"#,
    )?;
    fs::write(
        user_agents.join("com.missing.assoc.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>Label</key><string>com.missing.assoc</string>
          <key>Program</key><string>/bin/sh</string>
          <key>AssociatedBundleIdentifiers</key><array><string>com.missing.host</string></array>
        </dict></plist>"#,
    )?;
    fs::write(
        global_daemons.join("com.missing.bin.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>Label</key><string>com.missing.bin</string>
          <key>Program</key><string>/opt/nonexistent/daemon_bin</string>
          <key>Disabled</key><true/>
        </dict></plist>"#,
    )?;

    let demo_exe = demo_app.join("Contents/MacOS/DemoTool");
    let mut launchctl = LaunchctlSnapshot::default();
    launchctl
        .loaded_labels
        .insert("com.demo.tool.loginhelper".to_string());
    launchctl
        .running_pids
        .insert("fallback_stem".to_string(), 7001);
    launchctl
        .disabled_overrides
        .insert("com.missing.bin".to_string(), false);
    let processes = ProcessSnapshot {
        processes: vec![
            make_proc_sample(7001, "DemoTool", &demo_exe.to_string_lossy(), 120),
            make_proc_sample(7002, "DemoTool", &demo_exe.to_string_lossy(), 350),
        ],
        ..ProcessSnapshot::default()
    };
    let btm_records = build_btm_fixture(&user_agents, &demo_app);
    Ok(StartupScanConfig {
        plist_dirs: vec![
            (user_agents, BackgroundItemKind::UserLaunchAgent, false),
            (global_daemons, BackgroundItemKind::GlobalLaunchDaemon, true),
        ],
        app_dirs: vec![apps_dir],
        installed_apps: None,
        launchctl,
        processes,
        btm_records,
    })
}

/// 验证全局启动项扫描覆盖畸形 plist、缺 Label 回退、关联包、孤立残留、嵌入式组件与 BTM 合并。
#[tokio::test]
async fn startup_items_scan_covers_orphans_embedded_btm_merge_and_async_host() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let config = build_startup_scan_fixture(tmp.path())?;
    let inv = scan_global_startup_items_with_config(&config);
    assert!(inv.orphaned_count >= 3);
    assert!(inv.running_count >= 1);
    assert!(inv.login_items.iter().any(|i| i.label == "com.btm.login"));
    assert!(
        inv.login_items
            .iter()
            .any(|i| i.label == "com.demo.tool.loginhelper")
    );
    assert!(
        inv.background_items
            .iter()
            .any(|i| i.label == "com.demo.tool.embedded")
    );
    let ghost = inv
        .background_items
        .iter()
        .find(|i| i.label == "com.ghost.orphan");
    assert!(ghost.is_some_and(|i| i.is_orphaned && !i.is_enabled));
    let host_inv = scan_global_startup_items_async().await;
    assert!(host_inv.scanned_at_epoch_secs > 0);
    Ok(())
}

/// 验证启动项属性列表元数据解析、应用索引及苹果/自身保护路径判定边界。
#[test]
fn startup_plist_metadata_and_apple_protection_cover_edge_cases() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert!(inspect_launch_plist_metadata(&tmp.path().join("missing.plist")).is_err());

    let arr_plist = tmp.path().join("array.plist");
    fs::write(
        &arr_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array><string>x</string></array></plist>"#,
    )?;
    assert!(inspect_launch_plist_metadata(&arr_plist).is_err());

    let app_plist_dir = tmp.path().join("Sample.app/Contents/Library/LaunchAgents");
    fs::create_dir_all(&app_plist_dir)?;
    let rel_bundle = app_plist_dir.join("rel.plist");
    fs::write(
        &rel_bundle,
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>Label</key><string>com.sample.rel</string>
          <key>BundleProgram</key><string>MacOS/Helper</string>
        </dict></plist>"#,
    )?;
    let meta = inspect_launch_plist_metadata(&rel_bundle)?;
    assert_eq!(meta.label.as_deref(), Some("com.sample.rel"));
    assert!(
        meta.program_path
            .as_deref()
            .is_some_and(|p| p.ends_with("Sample.app/Contents/MacOS/Helper"))
    );

    let abs_bundle = tmp.path().join("abs.plist");
    fs::write(
        &abs_bundle,
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>BundleProgram</key><string>/usr/local/bin/worker</string>
        </dict></plist>"#,
    )?;
    assert_eq!(
        inspect_launch_plist_metadata(&abs_bundle)?
            .program_path
            .as_deref(),
        Some("/usr/local/bin/worker")
    );

    let outside_rel = tmp.path().join("outside_rel.plist");
    fs::write(
        &outside_rel,
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>BundleProgram</key><string>bin/helper</string>
        </dict></plist>"#,
    )?;
    assert_eq!(
        inspect_launch_plist_metadata(&outside_rel)?
            .program_path
            .as_deref(),
        Some("bin/helper")
    );

    assert!(is_apple_or_self_startup_item(
        "com.apple.mdworker",
        None,
        None,
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "com.user.app",
        None,
        None,
        Some("com.ohmymac.helper")
    ));
    assert!(is_apple_or_self_startup_item(
        "com.user.app",
        Some("/tmp/../etc/x"),
        None,
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "com.user.app",
        None,
        Some("/usr/libexec/foo"),
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "com.user.app",
        None,
        Some("/Applications/OhMyMac.app/Contents/MacOS/OhMyMac"),
        None
    ));
    assert!(!is_apple_or_self_startup_item(
        "com.thirdparty.agent",
        Some("/tmp/a.plist"),
        Some("/tmp/a"),
        None
    ));

    let empty_idx = InstalledAppIndex::scan_app_dirs(&[tmp.path().join("nonexistent")]);
    assert!(empty_idx.by_path.is_empty());
    Ok(())
}

/// 验证 sfltool dumpbtm 与 launchctl 解析器对无冒号序号、null 字段、百分比解码和全部处置状态的边界处理。
#[test]
fn btm_and_launchctl_parsers_handle_malformed_and_edge_variants() {
    let raw_btm = "\
 #1
    Name: FallbackIdOnly
    Type: login item
    Disposition: [not enabled, allowed]
    URL: /Applications/DirectPath.app/
    Parent Identifier: (null)
    UnknownKey: ignored

 #2:
    Identifier: com.first.id
    Bundle Identifier: com.override.bundle
    Type: agent
    Disposition: [enabled]
    URL: file:///Users/a/App%ZZ%20Name.app/
    Parent Identifier: com.parent.app

 #3:
    Name: MissingType
    Identifier: com.skip.me

 #4:
    Name: NoDisposition
    Type: daemon
    URL: https://example.com/ignored
";
    let parsed = parse_sfltool_dumpbtm_output(raw_btm);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].identifier, "FallbackIdOnly");
    assert!(!parsed[0].is_enabled);
    assert_eq!(
        parsed[0].url_path.as_deref(),
        Some("/Applications/DirectPath.app")
    );
    assert_eq!(parsed[1].identifier, "com.override.bundle");
    assert!(parsed[1].is_enabled);
    assert_eq!(
        parsed[1].url_path.as_deref(),
        Some("/Users/a/App%ZZ Name.app")
    );
    assert_eq!(
        parsed[1].parent_identifier.as_deref(),
        Some("com.parent.app")
    );
    assert!(!parsed[2].is_enabled);
    assert_eq!(parsed[2].url_path, None);

    let launchctl_text = "\
outside line
services = {
  short_line
  0 - com.idle.svc
  4321 0 com.active.svc
}
disabled services = {
  malformed_no_arrow
  \"\" => true
  \"com.bool.off\" => true
  \"com.bool.on\" => false
}
";
    let mut snap = LaunchctlSnapshot::default();
    merge_launchctl_output(launchctl_text, &mut snap);
    assert_eq!(snap.running_pids.get("com.active.svc"), Some(&4321));
    assert_eq!(snap.disabled_overrides.get("com.bool.off"), Some(&true));
    assert_eq!(snap.disabled_overrides.get("com.bool.on"), Some(&false));
    assert!(!snap.disabled_overrides.contains_key(""));
}

/// 验证内存与磁盘快照解析器及字节格式化函数的边界输入与缺失回退。
#[test]
fn memory_and_disk_parsers_cover_edge_and_fallback_cases() {
    assert_eq!(format_bytes_compact(512), "512 B");
    assert_eq!(format_bytes_compact(5_000), "5 KB");
    assert_eq!(format_bytes_compact(2_500_000), "2.5 MB");
    assert_eq!(format_bytes_compact(3_250_000_000), "3.25 GB");

    assert!(parse_vm_stat_output("no valid rows", 1024).is_none());
    let vm_zero_total = parse_vm_stat_output(
        "Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 10.\n",
        0,
    );
    assert_eq!(vm_zero_total.map(|m| m.available_bytes), Some(40_960));

    assert!(parse_proc_meminfo_output("MemFree: 100 kB\n").is_none());
    let mem_fallback = parse_proc_meminfo_output(
        "MemTotal: 1000 kB\nMemFree: 200 kB\nInactive: 300 kB\nBadLine\n",
    );
    assert_eq!(mem_fallback.map(|m| m.available_bytes), Some(500 * 1024));

    assert!(parse_diskutil_apfs_list("Size (Capacity Ceiling): 100 B\n").is_none());
    assert_eq!(
        parse_tmutil_local_snapshot_count(
            "Snapshots for disk /:\ncom.apple.TimeMachine.2026-01-01-000000.local\ninvalid\n"
        ),
        1
    );
    assert!(read_volume_space_snapshot(Path::new("/")).is_some());
    assert!(read_volume_space_snapshot(Path::new("/nonexistent_vol_xyz_123")).is_none());
    assert!(read_host_memory_snapshot().total_bytes > 0);
}

/// 验证 Spotlight 卷安全护栏、mdutil 状态解析、启动盘校验结论与主目录权限/日志审计边界。
#[test]
fn spotlight_volume_validation_and_home_audit_cover_edge_cases() -> TestResult {
    assert!(!is_blocked_system_volume_path(Path::new("/")));
    assert!(is_blocked_system_volume_path(Path::new(
        "/System/Volumes/Data"
    )));
    assert!(is_blocked_system_volume_path(Path::new("/usr/bin/env")));
    assert!(is_blocked_system_volume_path(Path::new(
        "/Volumes/Recovery"
    )));

    let tmp = tempfile::tempdir()?;
    let vols = tmp.path().join("Volumes");
    fs::create_dir_all(&vols)?;
    let good = vols.join("DataDrive");
    fs::create_dir_all(&good)?;
    let regular = vols.join("not_a_dir");
    fs::write(&regular, b"x")?;
    assert!(validate_spotlight_volume_under("", &vols).is_err());
    assert!(validate_spotlight_volume_under("///", &vols).is_err());
    assert!(validate_spotlight_volume_under("-rf", &vols).is_err());
    assert!(validate_spotlight_volume_under("/Volumes/a;b", &vols).is_err());
    assert!(validate_spotlight_volume_under("relative/path", &vols).is_err());
    assert!(validate_spotlight_volume_under("/Volumes/../etc", &vols).is_err());
    assert!(
        validate_spotlight_volume_under(&vols.join(".Hidden").to_string_lossy(), &vols).is_err()
    );
    assert!(
        validate_spotlight_volume_under(&vols.join("Preboot").to_string_lossy(), &vols).is_err()
    );
    assert!(validate_spotlight_volume_under(&regular.to_string_lossy(), &vols).is_err());
    assert!(
        validate_spotlight_volume_under(&good.join("nested").to_string_lossy(), &vols).is_err()
    );
    assert!(validate_spotlight_volume_under(&good.to_string_lossy(), &vols).is_ok());
    assert_eq!(
        validate_spotlight_volume_under("/", &vols).ok(),
        Some(Path::new("/").to_path_buf())
    );

    assert_eq!(
        parse_mdutil_status("/:\n\tIndexing and searching disabled.", ""),
        "已禁用索引与搜索"
    );
    assert_eq!(
        parse_mdutil_status("/:\n\tIndexing disabled.", ""),
        "已禁用索引"
    );
    assert_eq!(parse_mdutil_status("/:\n\tNo index.", ""), "未建立索引");
    assert_eq!(
        parse_mdutil_status("", "Operation not permitted"),
        "权限受限"
    );
    assert_eq!(parse_mdutil_status("", ""), "状态未知");
    assert_eq!(
        parse_mdutil_status("/:\nCustom state line", ""),
        "Custom state line"
    );
    assert!(!discover_selectable_volumes().is_empty());

    assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
    let (st_fail, _, det_fail) = parse_diskutil_verify_verdict(&[], false);
    assert_eq!(st_fail, MaintenanceTaskStatus::Failed);
    assert!(det_fail.contains("非零退出码"));

    let missing_audit = audit_and_repair_home_permissions(
        &tmp.path().join("no_home"),
        "op",
        &mut Vec::new(),
        &|_| {},
    );
    assert_eq!(missing_audit.checked_dirs, 0);

    let fake_home = tmp.path().join("home");
    fs::create_dir_all(fake_home.join("Library/Logs"))?;
    fs::create_dir_all(fake_home.join("Library/Caches/One"))?;
    fs::write(fake_home.join("Desktop"), b"file-not-dir")?;
    let mut audit_logs = Vec::new();
    let audit = audit_and_repair_home_permissions(&fake_home, "op", &mut audit_logs, &|_| {});
    assert!(audit.skipped_dirs >= 1);
    let log_sum = inspect_user_diagnostic_logs(&fake_home);
    assert_eq!(log_sum.cache_entries, 1);
    Ok(())
}
