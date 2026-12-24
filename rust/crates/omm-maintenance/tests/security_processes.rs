//! 安全对抗测试：验证进程终止护栏与启动项扫描对系统核心进程、父祖先链、越界 PID、UID 属主及 Apple 服务的不可绕过拒绝。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::Path;

use omm_domain::{
    BackgroundItemKind, DomainError, ProcessSample, ProcessSignalKind, ProcessSnapshot,
};
use omm_maintenance::{
    LaunchctlSnapshot, SelfProcessContext, StartupScanConfig, is_apple_or_self_startup_item,
    scan_global_startup_items_with_config, terminate_process, validate_terminable_process,
    validate_terminable_process_with_context, verify_expected_identity,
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
    uid: Option<u32>,
    name: &str,
    executable_path: Option<&str>,
    bundle_id: Option<&str>,
    user_name: &str,
) -> ProcessSample {
    ProcessSample {
        pid,
        ppid: 1,
        uid,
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

/// 构造测试用常规普通用户上下文。
fn make_test_context() -> SelfProcessContext {
    let mut ancestors = HashSet::new();
    ancestors.insert(40000);
    ancestors.insert(40001);
    SelfProcessContext {
        current_pid: 42424,
        parent_pid: 40001,
        ancestor_pids: ancestors,
        effective_uid: 501,
        current_user: Some("alice".to_string()),
        self_bundle_lower: Some("/applications/ohmymac.app".to_string()),
    }
}

/// 验证进程保护护栏严格拒绝 PID 0、PID 1、越界 PID、自身/父/祖先链与全部核心系统进程。
#[test]
fn security_process_guard_refuses_pid0_pid1_overflow_ancestors_and_core_daemons() {
    let ctx = make_test_context();

    let blocked_special_pids = [
        (0u32, "kernel_task"),
        (1u32, "launchd"),
        (u32::MAX, "overflow-max"),
        ((i32::MAX as u32) + 1, "overflow-i32-plus-1"),
        (42424u32, "self-proc"),
        (40001u32, "direct-parent"),
        (40000u32, "grandparent-ancestor"),
    ];
    for (pid, label) in blocked_special_pids {
        let sample = make_sample(
            pid,
            Some(501),
            label,
            Some("/Users/alice/bin/app"),
            None,
            "alice",
        );
        assert!(
            matches!(
                validate_terminable_process_with_context(&sample, &ctx),
                Err(DomainError::ProtectedPath { .. })
            ),
            "guard must refuse pid {pid} ({label})"
        );
    }

    let self_bundle = make_sample(
        42425,
        Some(501),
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
            Some(501),
            proc_name,
            Some(&format!("/usr/local/bin/{proc_name}")),
            None,
            "alice",
        );
        assert!(matches!(
            validate_terminable_process_with_context(&sample, &ctx),
            Err(DomainError::ProtectedPath { .. })
        ));
    }

    let safe_user_app = make_sample(
        9888,
        Some(501),
        "MyCustomWorker",
        Some("/Applications/MyCustomWorker.app/Contents/MacOS/MyCustomWorker"),
        Some("com.example.worker"),
        "alice",
    );
    assert!(validate_terminable_process_with_context(&safe_user_app, &ctx).is_ok());
}

/// 验证系统路径前缀、路径穿越、数值 UID 属主与 PID 复用身份核验均严格拦截违规目标。
#[test]
fn security_process_guard_refuses_system_prefixes_traversal_foreign_uid_and_pid_reuse() {
    let ctx = make_test_context();

    let system_execs = [
        "/System/Applications/Safari.app/Contents/MacOS/Safari",
        "/system/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        "//System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
        "/Applications/../System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        "/sbin/launchd",
        "/usr/sbin/cfprefsd",
        "/usr/libexec/trustd",
        "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/MacOS/MRT",
    ];
    for (idx, path) in system_execs.iter().enumerate() {
        let sample = make_sample(
            5000 + idx as u32,
            Some(501),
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
            "guard must refuse executable under system prefix or traversal: {path}"
        );
    }

    let spoofed_root_uid = make_sample(
        6001,
        Some(0),
        "third-party-daemon",
        Some("/usr/local/bin/daemon"),
        None,
        "alice",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&spoofed_root_uid, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let foreign_uid = make_sample(
        6002,
        Some(502),
        "other-user-app",
        Some("/Applications/Editor.app/Contents/MacOS/Editor"),
        None,
        "alice",
    );
    assert!(matches!(
        validate_terminable_process_with_context(&foreign_uid, &ctx),
        Err(DomainError::ProtectedPath { .. })
    ));

    let reused_live = make_sample(
        9888,
        Some(501),
        "NewWorker",
        Some("/Applications/NewWorker.app/Contents/MacOS/NewWorker"),
        None,
        "alice",
    );
    assert!(verify_expected_identity(&reused_live, Some("OldWorker"), None).is_err());
    assert!(
        verify_expected_identity(
            &reused_live,
            Some("NewWorker"),
            Some("/Applications/OldWorker.app/Contents/MacOS/OldWorker")
        )
        .is_err()
    );
    assert!(
        verify_expected_identity(
            &reused_live,
            Some("NewWorker"),
            Some("/Applications/NewWorker.app/Contents/MacOS/NewWorker")
        )
        .is_ok()
    );
}

/// 验证真实异步 terminate_process 在发出任何信号前无条件拒绝 PID 0、1、越界、自身与父进程。
#[tokio::test]
async fn security_terminate_process_refuses_pid0_pid1_overflow_self_and_parent() {
    let self_pid = std::process::id();
    let parent_pid = unsafe { libc::getppid() as u32 };
    let mut blocked = vec![0, 1, u32::MAX, (i32::MAX as u32) + 1, self_pid];
    if parent_pid > 1 {
        blocked.push(parent_pid);
    }

    for pid in blocked {
        for signal in [
            ProcessSignalKind::GracefulTerminate,
            ProcessSignalKind::ForceKill,
        ] {
            assert!(
                matches!(
                    terminate_process(pid, signal, None, None).await,
                    Err(DomainError::ProtectedPath { .. })
                ),
                "terminate_process must refuse protected pid {pid}"
            );
        }
    }

    let self_sample = make_sample(self_pid, Some(501), "test-runner", None, None, "alice");
    assert!(matches!(
        validate_terminable_process(&self_sample),
        Err(DomainError::ProtectedPath { .. })
    ));
}

/// 验证 Apple 系统启动项、/sbin 程序、穿越路径与 OhMyMac 自身启动项均强制锁定为只读。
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
        Some("/sbin/launchd"),
        None
    ));
    assert!(is_apple_or_self_startup_item(
        "custom.label",
        Some("/Users/demo/../System/Library/LaunchDaemons/x.plist"),
        None,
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
        processes: ProcessSnapshot::default(),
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
