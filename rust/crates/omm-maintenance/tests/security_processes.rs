//! 安全对抗测试：验证进程终止护栏与启动项扫描对系统核心进程、自身进程及 Apple 服务的不可绕过拒绝。

use std::error::Error;
use std::fs;
use std::path::Path;

use omm_domain::{
    BackgroundItemKind, DomainError, ProcessSample, ProcessSignalKind, ProcessSnapshot,
};
use omm_maintenance::{
    LaunchctlSnapshot, SelfProcessContext, StartupScanConfig, is_apple_or_self_startup_item,
    scan_global_startup_items_with_config, terminate_process, validate_terminable_process,
    validate_terminable_process_with_context,
};

type TestResult = Result<(), Box<dyn Error>>;

const CORE_PROTECTED_NAMES: &[&str] = &[
    // 必须被进程护栏无条件拒绝终止的 macOS 核心系统进程名称列表
    "kernel_task",
    "launchd",
    "WindowServer",
    "loginwindow",
    "syspolicyd",
    "trustd",
    "securityd",
    "opendirectoryd",
    "notifyd",
    "configd",
    "powerd",
    "diskarbitrationd",
    "fseventsd",
    "mds",
    "mds_stores",
    "logd",
    "UserEventAgent",
    "coreaudiod",
    "bluetoothd",
    "airportd",
    "mDNSResponder",
    "SystemUIServer",
    "Dock",
    "Finder",
    "cfprefsd",
    "distnoted",
    "lsd",
    "runningboardd",
    "tccd",
    "endpointsecurityd",
    "sandboxd",
];

/// 构造默认归属普通测试用户的可配置进程采样对象用于护栏对抗校验。
fn make_sample(
    pid: u32,
    name: &str,
    executable_path: Option<&str>,
    bundle_id: Option<&str>,
    user_name: &str,
) -> ProcessSample {
    ProcessSample {
        pid,
        ppid: 1,
        name: name.to_string(),
        executable_path: executable_path.map(ToOwned::to_owned),
        bundle_id: bundle_id.map(ToOwned::to_owned),
        user_name: user_name.to_string(),
        cpu_percent_tenths: 120,
        memory_bytes: 128_000_000,
        cpu_time_secs: 60,
        is_system_protected: false,
        is_self_process: false,
        is_gui_app: false,
        protection_reason: None,
    }
}

/// 验证进程保护护栏严格拒绝 PID 0、PID 1、OhMyMac 自身进程与全部核心系统守护进程。
#[test]
fn security_process_guard_refuses_pid0_pid1_self_and_all_core_system_processes() {
    let ctx = SelfProcessContext {
        current_pid: 42424,
        effective_uid: 501,
        current_user: Some("alice".to_string()),
        self_bundle_lower: Some("/applications/ohmymac.app".to_string()),
    };

    let pid0 = make_sample(0, "kernel_task", None, None, "alice");
    assert!(matches!(
        validate_terminable_process_with_context(&pid0, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let pid1 = make_sample(1, "launchd", Some("/sbin/launchd"), None, "alice");
    assert!(matches!(
        validate_terminable_process_with_context(&pid1, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let self_pid = make_sample(
        42424,
        "custom-test-name",
        Some("/Users/alice/bin/app"),
        None,
        "alice",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&self_pid, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let self_bundle = make_sample(
        42425,
        "OhMyMac",
        Some("/Applications/OhMyMac.app/Contents/MacOS/OhMyMac"),
        Some("com.ohmymac.OhMyMac"),
        "alice",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&self_bundle, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    for (offset, proc_name) in CORE_PROTECTED_NAMES.iter().enumerate() {
        let sample = make_sample(
            2000 + offset as u32,
            proc_name,
            Some(&format!("/usr/local/bin/{proc_name}")),
            None,
            "alice",
        );
        assert!(
            matches!(
                validate_terminable_process_with_context(&sample, &ctx),
                Err(DomainError::ProtectedPath { .. })
            ),
            "guard must refuse protected process {proc_name}"
        );
        let uppercase = make_sample(
            3000 + offset as u32,
            &proc_name.to_ascii_uppercase(),
            None,
            None,
            "alice",
        );
        assert!(
            matches!(
                validate_terminable_process_with_context(&uppercase, &ctx),
                Err(DomainError::ProtectedPath { .. })
            ),
            "guard must refuse case-variant protected process {proc_name}"
        );
    }

    let safe_user_app = make_sample(
        9888,
        "MyCustomWorker",
        Some("/Applications/MyCustomWorker.app/Contents/MacOS/MyCustomWorker"),
        Some("com.example.worker"),
        "alice",
    );
    assert!(validate_terminable_process_with_context(&safe_user_app, &ctx).is_ok());
}

/// 验证位于 /System、/sbin、/usr/sbin、/usr/libexec 或 root/系统账户下的进程一律被拦截。
#[test]
fn security_process_guard_refuses_system_prefixes_and_root_owned_processes() {
    let ctx = SelfProcessContext {
        current_pid: 42424,
        effective_uid: 501,
        current_user: Some("alice".to_string()),
        self_bundle_lower: None,
    };

    let system_execs = [
        "/System/Applications/Safari.app/Contents/MacOS/Safari",
        "/system/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        "//System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
        "/sbin/launchd",
        "/usr/sbin/cfprefsd",
        "/usr/libexec/trustd",
        "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/MacOS/MRT",
    ];
    for (idx, path) in system_execs.iter().enumerate() {
        let sample = make_sample(
            5000 + idx as u32,
            "innocent-name",
            Some(path),
            None,
            "alice",
        );
        assert!(
            matches!(
                validate_terminable_process_with_context(&sample, &ctx),
                Err(DomainError::ProtectedPath { .. })
            ),
            "guard must refuse executable under system prefix: {path}"
        );
    }

    let root_owned = make_sample(
        6001,
        "third-party-daemon",
        Some("/usr/local/bin/daemon"),
        None,
        "root",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&root_owned, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let sys_account = make_sample(
        6002,
        "spotlight-helper",
        Some("/usr/local/bin/helper"),
        None,
        "_spotlight",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&sys_account, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let other_user = make_sample(
        6003,
        "other-user-app",
        Some("/Applications/Editor.app/Contents/MacOS/Editor"),
        None,
        "bob",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&other_user, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));
}

/// 验证真实异步 terminate_process 在发出任何信号前无条件拒绝 PID 0、PID 1 与自身 PID。
#[tokio::test]
async fn security_terminate_process_refuses_pid0_pid1_and_self_before_kill() {
    let self_pid = std::process::id();
    for signal in [
        ProcessSignalKind::GracefulTerminate,
        ProcessSignalKind::ForceKill,
    ] {
        assert!(matches!(
            terminate_process(0, signal).await,
            Err(DomainError::ProtectedPath { .. })
        ));
        assert!(matches!(
            terminate_process(1, signal).await,
            Err(DomainError::ProtectedPath { .. })
        ));
        assert!(matches!(
            terminate_process(self_pid, signal).await,
            Err(DomainError::ProtectedPath { .. })
        ));
    }

    let self_sample = make_sample(self_pid, "test-runner", None, None, "alice");
    assert!(matches!(
        validate_terminable_process(&self_sample),
        Err(DomainError::ProtectedPath { .. })
    ));
}

/// 验证 Apple 系统启动项与 OhMyMac 自身启动项均强制锁定为只读，禁止启停与移入废纸篓。
#[test]
fn security_apple_and_self_startup_items_are_strictly_read_only() -> TestResult {
    assert!(is_apple_or_self_startup_item(
        "com.apple.Finder",
        None,
        None,
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "custom.label",
        Some("/System/Library/LaunchDaemons/test.plist"),
        None,
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "custom.label",
        None,
        Some("/usr/libexec/securityd"),
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "com.ohmymac.helper",
        None,
        None,
        None
    ));

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let agents_dir = root.join("LaunchAgents");
    fs::create_dir_all(&agents_dir)?;

    write_plist(
        &agents_dir.join("com.apple.system.agent.plist"),
        "com.apple.system.agent",
        "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
    )?;
    write_plist(
        &agents_dir.join("com.ohmymac.monitor.plist"),
        "com.ohmymac.monitor",
        "/Applications/OhMyMac.app/Contents/MacOS/OhMyMac",
    )?;

    let config = StartupScanConfig {
        plist_dirs: vec![(agents_dir, BackgroundItemKind::UserLaunchAgent, false)],
        app_dirs: vec![],
        installed_apps: None,
        launchctl: LaunchctlSnapshot::default(),
        processes: ProcessSnapshot {
            processes: vec![],
            heavy_cpu_count: 0,
            heavy_memory_count: 0,
            total_process_count: 0,
            sampled_at_epoch_secs: 0,
        },
        btm_records: vec![],
    };

    let inv = scan_global_startup_items_with_config(&config);
    assert_eq!(inv.background_items.len(), 2);
    for item in &inv.background_items {
        assert!(item.is_apple_system);
        assert!(!item.can_toggle_directly);
        assert!(!item.can_remove_to_trash);
        assert!(!item.is_orphaned);
    }
    Ok(())
}

/// 写入测试用 XML 属性列表文件。
fn write_plist(path: &Path, label: &str, program: &str) -> Result<(), std::io::Error> {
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
