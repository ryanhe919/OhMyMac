//! 覆盖浏览器管家 NativeHostRuntime 入站分发、同 UID 套接字派发与引擎门面编排测试。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityModule, BrowserCareActionKind, BrowserCareActionRequest, BrowserCareRegisterRequest,
    ChromiumBrowserKind, DomainError,
};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::OhMyMacEngine;
use crate::browser_care_host::{
    BrowserCareIpcRequest, IpcDispatchError, NativeHostRuntime, PendingSocketCommand,
    dispatch_ipc_action, is_fatal_framing_error, socket_path_for_browser, validate_ipc_request,
    verify_unix_peer_uid,
};
use crate::browser_care_protocol::{
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeProtocolError,
    NativeTelemetryDomain, NativeTelemetryPayload, read_async_native_frame,
    validate_telemetry_payload, write_async_native_frame,
};
use crate::browser_care_store::{ensure_secure_bridge_dir, write_snapshot_atomic};

/// 构造用于宿主运行时与引擎门面测试的有效遥测快照样本。
fn make_valid_snapshot(browser: ChromiumBrowserKind, now: i64) -> NativeTelemetryPayload {
    let mut payload = NativeTelemetryPayload {
        browser,
        updated_epoch_secs: now,
        total_tabs: 8,
        active_tabs: 1,
        pinned_tabs: 1,
        audible_tabs: 0,
        discarded_tabs: 2,
        duplicate_tabs: 2,
        inactive_tabs: 3,
        domains: vec![NativeTelemetryDomain {
            domain: "docs.rs".to_string(),
            tab_count: 4,
            duplicate_count: 2,
            inactive_count: 1,
            closable_count: 3,
        }],
        tabs: Vec::new(),
    };
    let _ = validate_telemetry_payload(&mut payload);
    payload
}

/// 验证宿主运行时权威浏览器覆盖、心跳回复、动作转发与同 UID 套接字回执全链路。
#[tokio::test]
async fn browser_care_host_runtime_inbound_and_ipc_dispatch_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let (ipc_tx, _ipc_rx) = mpsc::channel::<PendingSocketCommand>(8);
    let (stdout_tx, mut stdout_rx) = mpsc::channel::<NativeOutboundMessage>(8);

    let mut runtime = NativeHostRuntime::new(
        bridge.clone(),
        Some(ChromiumBrowserKind::Arc),
        ipc_tx,
        stdout_tx,
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000);
    runtime.handle_inbound(NativeInboundMessage::TelemetrySnapshot(
        make_valid_snapshot(ChromiumBrowserKind::Chrome, now),
    ))?;
    assert!(socket_path_for_browser(&bridge, ChromiumBrowserKind::Arc).exists());

    runtime.handle_inbound(NativeInboundMessage::Ping {
        request_id: Some("ping-1".to_string()),
    })?;
    let pong = stdout_rx.recv().await.ok_or("expected pong")?;
    assert!(matches!(
        pong,
        NativeOutboundMessage::Pong {
            request_id: Some(ref id),
            ..
        } if id == "ping-1"
    ));

    let (client_stream, server_stream) = UnixStream::pair()?;
    verify_unix_peer_uid(&client_stream)?;
    runtime.dispatch_socket_command(PendingSocketCommand {
        request: BrowserCareIpcRequest {
            request_id: "act-1".to_string(),
            action: "close_duplicates".to_string(),
            min_idle_minutes: 30,
            domain: None,
        },
        stream: server_stream,
    });
    let exec_msg = stdout_rx.recv().await.ok_or("expected execute action")?;
    assert!(matches!(
        exec_msg,
        NativeOutboundMessage::ExecuteAction { ref request_id, .. } if request_id == "act-1"
    ));

    runtime.handle_inbound(NativeInboundMessage::ActionResult(
        NativeActionResultPayload {
            request_id: "act-1".to_string(),
            browser: ChromiumBrowserKind::Chrome,
            action: "close_duplicates".to_string(),
            succeeded: true,
            affected_tabs: 2,
            skipped_protected_tabs: 1,
            summary: "Closed 2 duplicate tabs".to_string(),
            error: None,
            snapshot: Some(make_valid_snapshot(ChromiumBrowserKind::Chrome, now)),
        },
    ))?;

    let mut client_reader = client_stream;
    let raw_reply = read_async_native_frame(&mut client_reader)
        .await?
        .ok_or("expected IPC reply frame")?;
    let parsed_reply: NativeActionResultPayload = serde_json::from_slice(&raw_reply)?;
    assert!(parsed_reply.succeeded);
    assert_eq!(parsed_reply.browser, ChromiumBrowserKind::Arc);
    assert_eq!(parsed_reply.affected_tabs, 2);

    drop(runtime);
    Ok(())
}

/// 验证本地 IPC 请求校验、致命帧错误分类与异常对端（离线/提前断开/错编号/坏 JSON）处理。
#[tokio::test]
async fn browser_care_ipc_validation_and_dispatch_error_paths()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(is_fatal_framing_error(&NativeProtocolError::EmptyPayload));
    assert!(is_fatal_framing_error(
        &NativeProtocolError::TruncatedHeader
    ));
    assert!(!is_fatal_framing_error(
        &NativeProtocolError::UnknownOpcode("x".to_string())
    ));

    let mut missing_dom = BrowserCareIpcRequest {
        request_id: "r1".to_string(),
        action: "close_domain_tabs".to_string(),
        min_idle_minutes: 30,
        domain: None,
    };
    assert!(validate_ipc_request(&mut missing_dom).is_err());

    let mut valid_dom = BrowserCareIpcRequest {
        request_id: "r2".to_string(),
        action: "close_domain_tabs".to_string(),
        min_idle_minutes: 15,
        domain: Some("Example.COM".to_string()),
    };
    validate_ipc_request(&mut valid_dom)?;
    assert_eq!(valid_dom.domain.as_deref(), Some("example.com"));

    let mut non_dom = BrowserCareIpcRequest {
        request_id: "r3".to_string(),
        action: "discard_inactive".to_string(),
        min_idle_minutes: 15,
        domain: Some("ignored.com".to_string()),
    };
    validate_ipc_request(&mut non_dom)?;
    assert!(non_dom.domain.is_none());

    let tmp = tempdir()?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let req = BrowserCareIpcRequest {
        request_id: "req-err-1".to_string(),
        action: "close_duplicates".to_string(),
        min_idle_minutes: 30,
        domain: None,
    };
    assert!(matches!(
        dispatch_ipc_action(&bridge.join("bc_chrome.sock"), &req).await,
        Err(IpcDispatchError::Disconnected)
    ));

    let eof_sock = bridge.join("bc_eof.sock");
    let eof_listener = UnixListener::bind(&eof_sock)?;
    let eof_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = eof_listener.accept().await {
            let _ = read_async_native_frame(&mut s).await;
        }
    });
    assert!(matches!(
        dispatch_ipc_action(&eof_sock, &req).await,
        Err(IpcDispatchError::Failed(_))
    ));
    let _ = eof_task.await;

    let mismatch_sock = bridge.join("bc_mismatch.sock");
    let mismatch_listener = UnixListener::bind(&mismatch_sock)?;
    let mismatch_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = mismatch_listener.accept().await {
            let _ = read_async_native_frame(&mut s).await;
            let wrong = NativeActionResultPayload {
                request_id: "wrong-id".to_string(),
                browser: ChromiumBrowserKind::Chrome,
                action: "close_duplicates".to_string(),
                succeeded: true,
                affected_tabs: 1,
                skipped_protected_tabs: 0,
                summary: "ok".to_string(),
                error: None,
                snapshot: None,
            };
            if let Ok(bytes) = serde_json::to_vec(&wrong) {
                let _ = write_async_native_frame(&mut s, &bytes).await;
            }
        }
    });
    assert!(matches!(
        dispatch_ipc_action(&mismatch_sock, &req).await,
        Err(IpcDispatchError::Failed(_))
    ));
    let _ = mismatch_task.await;
    Ok(())
}

/// 启动处理两轮动作请求（先成功再拒绝）的模拟本地浏览器扩展 Unix 套接字服务。
fn spawn_mock_browser_care_server(listener: UnixListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut handled = 0u32;
        while handled < 2 {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let Ok(Some(req_bytes)) = read_async_native_frame(&mut s).await else {
                continue;
            };
            let Ok(req) = serde_json::from_slice::<BrowserCareIpcRequest>(&req_bytes) else {
                continue;
            };
            let reply = if handled == 0 {
                NativeActionResultPayload {
                    request_id: req.request_id,
                    browser: ChromiumBrowserKind::Chrome,
                    action: req.action,
                    succeeded: true,
                    affected_tabs: 3,
                    skipped_protected_tabs: 1,
                    summary: "Discarded 3".to_string(),
                    error: None,
                    snapshot: None,
                }
            } else {
                NativeActionResultPayload {
                    request_id: req.request_id,
                    browser: ChromiumBrowserKind::Chrome,
                    action: req.action,
                    succeeded: false,
                    affected_tabs: 0,
                    skipped_protected_tabs: 0,
                    summary: String::new(),
                    error: Some("tab locked".to_string()),
                    snapshot: None,
                }
            };
            if let Ok(encoded) = serde_json::to_vec(&reply) {
                let _ = write_async_native_frame(&mut s, &encoded).await;
            }
            handled += 1;
        }
    })
}

/// 验证引擎浏览器管家门面在隔离目录中的总览汇总、多动作派发、部分失败与活动落盘。
#[tokio::test]
async fn engine_browser_care_facade_overview_actions_and_activity_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let support = tmp.path().join("support");
    fs::create_dir_all(&support)?;
    let host_bin = tmp.path().join("omm");
    fs::write(&host_bin, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&host_bin, fs::Permissions::from_mode(0o755))?;

    let engine =
        OhMyMacEngine::new_in_memory_with_browser_care_dirs(bridge.clone(), support.clone())?;
    let entries = engine.register_browser_care_host(BrowserCareRegisterRequest {
        extension_id: "b".repeat(32),
        browsers: vec![ChromiumBrowserKind::Chrome],
        host_executable_path: Some(host_bin.to_string_lossy().into_owned()),
    })?;
    assert!(entries.iter().any(|e| e.installed));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000);
    let chrome_sock = socket_path_for_browser(&bridge, ChromiumBrowserKind::Chrome);
    let listener = UnixListener::bind(&chrome_sock)?;
    fs::set_permissions(&chrome_sock, fs::Permissions::from_mode(0o600))?;
    write_snapshot_atomic(
        &bridge,
        &make_valid_snapshot(ChromiumBrowserKind::Chrome, now),
    )?;

    let overview = engine.browser_care_overview();
    assert_eq!(overview.connected_browser_count, 1);
    assert_eq!(overview.total_tabs, 8);

    let mock_server = spawn_mock_browser_care_server(listener);

    assert!(matches!(
        engine
            .execute_browser_care_action(BrowserCareActionRequest {
                action: BrowserCareActionKind::CloseDomainTabs,
                browser: Some(ChromiumBrowserKind::Chrome),
                min_idle_minutes: 0,
                domain: None,
            })
            .await,
        Err(DomainError::InvalidArgument(_))
    ));

    let res_ok = engine
        .execute_browser_care_action(BrowserCareActionRequest {
            action: BrowserCareActionKind::DiscardInactive,
            browser: Some(ChromiumBrowserKind::Chrome),
            min_idle_minutes: 0,
            domain: None,
        })
        .await?;
    assert!(res_ok.succeeded);
    assert_eq!(res_ok.affected_tabs, 3);
    assert_eq!(res_ok.skipped_protected_tabs, 1);
    assert!(res_ok.summary.contains("protected 1"));

    let res_rej = engine
        .execute_browser_care_action(BrowserCareActionRequest {
            action: BrowserCareActionKind::CloseDomainTabs,
            browser: Some(ChromiumBrowserKind::Chrome),
            min_idle_minutes: 15,
            domain: Some("docs.rs".to_string()),
        })
        .await?;
    assert!(!res_rej.succeeded);
    assert!(
        res_rej
            .error
            .as_deref()
            .is_some_and(|e| e.contains("tab locked"))
    );

    let _ = mock_server.await;
    assert_eq!(
        engine
            .list_activities(10, Some(ActivityModule::Performance))?
            .len(),
        1
    );
    let after_unreg = engine.unregister_browser_care_host(vec![ChromiumBrowserKind::Chrome])?;
    assert!(!after_unreg.iter().any(|e| e.installed));
    Ok(())
}
