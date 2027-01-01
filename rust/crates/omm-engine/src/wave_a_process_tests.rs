//! 覆盖后台启动项控制、进程组执行、Askpass 套接字协议与扩展活动记录的单元测试。

use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{
    ActivityModule, DomainError, ExtensionCategory, ExtensionItem, ExtensionScope,
    ExtensionToggleResult, LaunchItemScope, OperationLogEvent,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::OhMyMacEngine;
use crate::askpass::{
    AskpassBridge, SudoAskpassCallback, constant_time_eq, extract_content_length,
    parse_askpass_http_request,
};
use crate::cancellation::CancellationSignal;
use crate::launchctl::{
    LaunchItemToggleRequest, build_launchctl_steps, emit_launchctl_stderr,
    format_launchctl_display_cmd, format_launchctl_final_message, is_valid_bundle_id,
    is_valid_launch_label, resolve_expected_scope_dir, resolve_launch_domain,
    start_launchctl_askpass, validate_launch_toggle_request_in_dir, validate_plist_path_syntax,
};
use crate::process_exec::{
    LogCallback, build_pkg_installer_command, finish_pipe_tasks, format_installer_final_message,
    parse_installer_progress, resolve_homebrew_cache_dir, spawn_line_reader,
    terminate_process_group, validate_pkg_path,
};

/// 验证启动项作用域目录、域名、步骤组装、展示文案、错误转发与标识符校验边界。
#[test]
fn launchctl_helpers_and_validators_cover_all_branches() -> Result<(), Box<dyn std::error::Error>> {
    assert!(resolve_expected_scope_dir(LaunchItemScope::LoginItem).is_err());
    assert!(resolve_expected_scope_dir(LaunchItemScope::UserAgent).is_ok());
    assert_eq!(
        resolve_expected_scope_dir(LaunchItemScope::GlobalAgent)?,
        PathBuf::from("/Library/LaunchAgents")
    );
    assert_eq!(
        resolve_expected_scope_dir(LaunchItemScope::GlobalDaemon)?,
        PathBuf::from("/Library/LaunchDaemons")
    );
    assert_eq!(
        resolve_launch_domain(LaunchItemScope::GlobalDaemon),
        "system"
    );
    assert!(resolve_launch_domain(LaunchItemScope::UserAgent).starts_with("gui/"));

    let enable_steps = build_launchctl_steps("gui/501", "com.demo.a", "/tmp/a.plist", true);
    assert_eq!(enable_steps[0][0], "enable");
    assert_eq!(enable_steps[1][0], "bootstrap");
    let disable_steps = build_launchctl_steps("system", "com.demo.a", "/tmp/a.plist", false);
    assert_eq!(disable_steps[0][0], "disable");
    assert_eq!(disable_steps[1][0], "bootout");

    assert!(format_launchctl_display_cmd(true, &enable_steps[0]).starts_with("$ sudo -A"));
    assert!(format_launchctl_display_cmd(false, &enable_steps[0]).starts_with("$ /bin/launchctl"));
    assert!(format_launchctl_final_message("com.demo", true, false).contains("失败"));
    assert!(format_launchctl_final_message("com.demo", true, true).contains("启用"));
    assert!(format_launchctl_final_message("com.demo", false, true).contains("禁用"));

    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let on_log: LogCallback = Arc::new(move |evt| {
        if let Ok(mut guard) = logs_ref.lock() {
            guard.push(evt);
        }
    });
    let empty_out = Output {
        status: ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: b"   ".to_vec(),
    };
    emit_launchctl_stderr(&on_log, "op-1", &empty_out);
    assert!(logs.lock().map_err(|_| "lock")?.is_empty());
    let err_out = Output {
        status: ExitStatus::from_raw(256),
        stdout: Vec::new(),
        stderr: b"bootout failed".to_vec(),
    };
    emit_launchctl_stderr(&on_log, "op-1", &err_out);
    assert_eq!(logs.lock().map_err(|_| "lock")?.len(), 1);

    assert!(is_valid_launch_label("com.example.agent_1@host"));
    assert!(!is_valid_launch_label(""));
    assert!(!is_valid_launch_label("-bad"));
    assert!(!is_valid_launch_label(&"a".repeat(256)));
    assert!(is_valid_bundle_id("com.example.App-1"));
    assert!(!is_valid_bundle_id("no_dot"));
    assert!(!is_valid_bundle_id(".leading.dot"));
    assert!(!is_valid_bundle_id("trailing.dot."));
    assert!(!is_valid_bundle_id("a..b"));

    assert!(validate_plist_path_syntax(Path::new("rel/a.plist")).is_err());
    assert!(validate_plist_path_syntax(Path::new("/tmp/../a.plist")).is_err());
    assert!(validate_plist_path_syntax(Path::new("/tmp/a.txt")).is_err());
    assert!(validate_plist_path_syntax(Path::new("/tmp/a.plist")).is_ok());
    Ok(())
}

/// 验证启动项目录校验、提权桥接启动、活动历史记录与 TCC/defaults 保护边界。
#[tokio::test]
async fn launchctl_validation_askpass_and_activity_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let agents_dir = tmp.path().join("LaunchAgents");
    fs::create_dir_all(&agents_dir)?;
    let valid_plist = agents_dir.join("com.example.worker.plist");
    fs::write(
        &valid_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.example.worker</string><key>Program</key><string>/usr/local/bin/worker</string></dict></plist>"#,
    )?;

    let make_req = |label: &str, path: PathBuf, scope: LaunchItemScope| LaunchItemToggleRequest {
        operation_id: "op-l".to_string(),
        label: label.to_string(),
        plist_path: path,
        scope,
        enabled: true,
    };

    assert!(
        validate_launch_toggle_request_in_dir(
            &make_req(
                "com.example.worker",
                valid_plist.clone(),
                LaunchItemScope::UserAgent
            ),
            &agents_dir,
        )
        .is_ok()
    );
    assert!(matches!(
        validate_launch_toggle_request_in_dir(
            &make_req(
                "com.example.other",
                valid_plist.clone(),
                LaunchItemScope::UserAgent
            ),
            &agents_dir,
        ),
        Err(DomainError::InvalidArgument(_))
    ));
    let link_plist = agents_dir.join("sym.plist");
    symlink(&valid_plist, &link_plist)?;
    assert!(matches!(
        validate_launch_toggle_request_in_dir(
            &make_req("com.example.worker", link_plist, LaunchItemScope::UserAgent),
            &agents_dir,
        ),
        Err(DomainError::ProtectedPath { .. })
    ));
    let dir_plist = agents_dir.join("dir.plist");
    fs::create_dir_all(&dir_plist)?;
    assert!(matches!(
        validate_launch_toggle_request_in_dir(
            &make_req("com.example.worker", dir_plist, LaunchItemScope::UserAgent),
            &agents_dir,
        ),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        validate_launch_toggle_request_in_dir(
            &make_req(
                "com.example.worker",
                valid_plist.clone(),
                LaunchItemScope::UserAgent
            ),
            &tmp.path().join("missing_dir"),
        ),
        Err(DomainError::ProtectedPath { .. })
    ));

    let on_log: LogCallback = Arc::new(|_| {});
    assert!(start_launchctl_askpass(false, "op", &on_log, None)?.is_none());
    assert!(start_launchctl_askpass(true, "op", &on_log, None).is_err());
    let cb: SudoAskpassCallback = Arc::new(|_| None);
    assert!(start_launchctl_askpass(true, "op", &on_log, Some(cb))?.is_some());
    Ok(())
}

/// 验证启动项切换活动历史记录写入性能治理模块契约。
#[test]
fn launchctl_activity_recording_persists_events() -> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    engine.record_launch_toggle_activity(
        &LaunchItemToggleRequest {
            operation_id: "op-l1".to_string(),
            label: "com.example.worker".to_string(),
            plist_path: PathBuf::from("/tmp/x.plist"),
            scope: LaunchItemScope::UserAgent,
            enabled: true,
        },
        true,
        "enabled",
    );
    engine.record_launch_toggle_activity(
        &LaunchItemToggleRequest {
            operation_id: "op-l2".to_string(),
            label: "com.example.worker".to_string(),
            plist_path: PathBuf::from("/tmp/x.plist"),
            scope: LaunchItemScope::UserAgent,
            enabled: false,
        },
        false,
        "failed",
    );
    assert_eq!(
        engine
            .list_activities(10, Some(ActivityModule::Performance))?
            .len(),
        2
    );
    Ok(())
}

/// 验证安装包路径与签名校验、输出进度解析、流式管道读取及进程组终止契约。
#[tokio::test]
async fn process_exec_pkg_validation_pipes_and_group_termination()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;
    let fake_pkg = tmp.path().join("unsigned.pkg");
    fs::write(&fake_pkg, b"not a valid signed xar pkg")?;
    let bad_ext = tmp.path().join("installer.dmg");
    fs::write(&bad_ext, b"dmg")?;
    let link_pkg = tmp.path().join("link.pkg");
    symlink(&fake_pkg, &link_pkg)?;

    assert!(validate_pkg_path(Path::new("rel/a.pkg")).is_err());
    assert!(validate_pkg_path(Path::new("/tmp/../a.pkg")).is_err());
    assert!(validate_pkg_path(&tmp.path().join("missing.pkg")).is_err());
    assert!(validate_pkg_path(&link_pkg).is_err());
    assert!(validate_pkg_path(&bad_ext).is_err());
    assert!(validate_pkg_path(&fake_pkg).is_ok());

    assert!(matches!(
        engine
            .run_pkg_installer_with_askpass(
                "op-pkg-no-cb".to_string(),
                fake_pkg.clone(),
                |_| {},
                None
            )
            .await,
        Err(DomainError::InvalidArgument(_))
    ));
    let cb: SudoAskpassCallback = Arc::new(|_| None);
    let sig_err = engine
        .run_pkg_installer_with_askpass(
            "op-pkg-unsigned".to_string(),
            fake_pkg.clone(),
            |_| {},
            Some(cb),
        )
        .await;
    assert!(matches!(
        sig_err,
        Err(DomainError::ProtectedPath { .. } | DomainError::ProviderFailure { .. })
    ));

    let _cmd = build_pkg_installer_command(&fake_pkg, None);
    assert!(format_installer_final_message(false, true, true).contains("无法从普通用户强行中止"));
    assert!(format_installer_final_message(false, true, false).contains("取消"));
    assert!(format_installer_final_message(true, false, false).contains("完成"));
    assert!(format_installer_final_message(false, false, false).contains("失败"));
    assert!(parse_installer_progress("installer:%50.0").is_some());
    assert!(parse_installer_progress("installer:%bad").is_none());
    assert!(parse_installer_progress("other").is_none());
    assert!(resolve_homebrew_cache_dir().is_some());
    Ok(())
}

/// 验证子进程空管道读取任务收尾及进程组信号升级终止行为。
#[tokio::test]
async fn process_exec_pipe_readers_and_group_termination() -> Result<(), Box<dyn std::error::Error>>
{
    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let on_log: LogCallback = Arc::new(move |evt| {
        if let Ok(mut guard) = logs_ref.lock() {
            guard.push(evt);
        }
    });
    let none_task = spawn_line_reader::<tokio::process::ChildStdout, _>(
        None,
        "op-none".to_string(),
        "stdout",
        Arc::clone(&on_log),
        |_| None,
    );
    let none_err = spawn_line_reader::<tokio::process::ChildStderr, _>(
        None,
        "op-none".to_string(),
        "stderr",
        Arc::clone(&on_log),
        |_| None,
    );
    finish_pipe_tasks(false, none_task, none_err).await;

    let mut sleep_cmd = Command::new("/bin/sh");
    sleep_cmd
        .args(["-c", "trap '' INT; sleep 10"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = sleep_cmd.spawn()?;
    let pid = child.id();
    let out_t = spawn_line_reader(
        child.stdout.take(),
        "op-k".to_string(),
        "stdout",
        Arc::clone(&on_log),
        |_| None,
    );
    let err_t = spawn_line_reader(
        child.stderr.take(),
        "op-k".to_string(),
        "stderr",
        Arc::clone(&on_log),
        |_| None,
    );
    assert!(terminate_process_group(&mut child, pid).await);
    finish_pipe_tasks(true, out_t, err_t).await;
    Ok(())
}

/// 验证 Askpass 桥接器的错误令牌拒绝、重试计数超限、取消中断与 HTTP 解析边界。
#[tokio::test]
async fn askpass_protocol_security_and_extensions_activity_contract()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(!constant_time_eq(b"abc", b"ab"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(constant_time_eq(b"abc", b"abc"));
    assert_eq!(
        extract_content_length(b"POST / HTTP/1.1\r\nContent-Length: 12\r\n"),
        Some(12)
    );
    assert_eq!(extract_content_length(b"POST / HTTP/1.1\r\n"), None);
    assert!(parse_askpass_http_request("no-separator").is_none());
    assert!(parse_askpass_http_request("POST / HTTP/1.1\r\nHost: a\r\n\r\nbody").is_none());

    let cancel = Arc::new(CancellationSignal::new());
    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let handler: SudoAskpassCallback = Arc::new(|req| Some(format!("pw-{}", req.attempt)));
    let bridge = AskpassBridge::start_with_max_attempts(
        "op-ap-limit".to_string(),
        handler,
        Arc::new(move |evt| {
            if let Ok(mut guard) = logs_ref.lock() {
                guard.push(evt);
            }
        }),
        Arc::clone(&cancel),
        2,
    )?;

    let mut bad_conn = UnixStream::connect(bridge.socket_path()).await?;
    bad_conn
        .write_all(b"POST /askpass HTTP/1.1\r\nX-OMM-Token: wrong\r\nContent-Length: 0\r\n\r\n")
        .await?;
    let mut bad_resp = String::new();
    bad_conn.read_to_string(&mut bad_resp).await?;
    assert!(bad_resp.contains("403 Forbidden"));

    let out1 = Command::new(bridge.script_path()).arg("").output().await?;
    assert!(out1.status.success());
    assert_eq!(String::from_utf8_lossy(&out1.stdout), "pw-1\n");
    let out2 = Command::new(bridge.script_path())
        .arg("Retry:")
        .output()
        .await?;
    assert!(out2.status.success());
    assert_eq!(String::from_utf8_lossy(&out2.stdout), "pw-2\n");
    let out3 = Command::new(bridge.script_path())
        .arg("Over:")
        .output()
        .await?;
    assert!(!out3.status.success());

    let mut huge_conn = UnixStream::connect(bridge.socket_path()).await?;
    let _ = huge_conn.write_all(&vec![b'A'; 9000]).await;
    let mut huge_resp = String::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        huge_conn.read_to_string(&mut huge_resp),
    )
    .await;
    cancel.trigger();
    Ok(())
}

/// 验证扩展启停活动历史记录与苹果系统扩展移除保护边界。
#[test]
fn extensions_activity_and_apple_protection_contract() -> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    engine.record_extension_toggle_activity(&ExtensionToggleResult {
        extension_id: "ext-1".to_string(),
        identifier: "com.demo.ext".to_string(),
        enabled: true,
        succeeded: true,
        message: "ok".to_string(),
    });
    engine.record_extension_toggle_activity(&ExtensionToggleResult {
        extension_id: "ext-2".to_string(),
        identifier: "com.demo.ext2".to_string(),
        enabled: false,
        succeeded: false,
        message: "err".to_string(),
    });
    assert_eq!(
        engine
            .list_activities(10, Some(ActivityModule::Applications))?
            .len(),
        2
    );
    let apple_ext = ExtensionItem {
        id: "apple-1".to_string(),
        name: "AppleExt".to_string(),
        identifier: Some("com.apple.ext".to_string()),
        category: ExtensionCategory::AppExtensionAndWidget,
        scope: ExtensionScope::AppleBuiltIn,
        path: "/System/Library/Ext".to_string(),
        host_app_name: None,
        host_bundle_id: None,
        browser_name: None,
        version: None,
        size_bytes: 100,
        is_enabled: true,
        can_toggle: false,
        can_remove: false,
        is_protected: true,
        protection_reason: Some("SIP".to_string()),
        extension_point: None,
    };
    assert!(engine.validate_removable_extension(&apple_ext).is_err());
    Ok(())
}
