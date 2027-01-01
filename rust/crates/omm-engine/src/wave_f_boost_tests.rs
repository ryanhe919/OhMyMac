//! 覆盖实时监控重载、恶意软件报告合并排序、软件安全冷启动、Askpass 边界与浏览器管家并发派发测试。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityModule, ActivityStatus, BinaryArchitecture, BrowserCareActionKind,
    BrowserCareActionRequest, ChromiumBrowserKind, CodeSignStatus, DomainError, InstallSource,
    MalwareScanMode, MalwareScanRequest, NewActivityEvent, NotarizationStatus,
    PeriodicScanFrequency, RealtimeProtectionConfig, SmartCarePreferences, SoftwareItem,
};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::OhMyMacEngine;
use crate::askpass::{AskpassBridge, SudoAskpassCallback};
use crate::browser_care_host::{
    BrowserCareIpcRequest, IpcDispatchError, NativeHostRuntime, PendingSocketCommand,
    dispatch_ipc_action, socket_path_for_browser,
};
use crate::browser_care_protocol::{
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeTelemetryDomain,
    NativeTelemetryPayload, read_async_native_frame, validate_telemetry_payload,
    write_async_native_frame,
};
use crate::browser_care_store::ensure_secure_bridge_dir;
use crate::cancellation::CancellationSignal;
use crate::process_exec::build_pkg_installer_command;

/// 验证实时防护启动、重复启动幂等、运行中配置热重载、停止与引擎销毁自动清理。
#[test]
fn realtime_protection_start_reload_stop_and_engine_drop_cleanup()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;
    let trash = tmp.path().join("home/.Trash");
    fs::create_dir_all(&trash)?;

    let cfg_on = RealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: PeriodicScanFrequency::Daily,
        watch_paths: vec![tmp.path().to_string_lossy().to_string()],
        excluded_dir_names: vec!["target".to_string()],
        debounce_ms: 150,
        max_files_per_sec: 20,
        auto_notify: true,
    };
    engine.save_realtime_protection_config(cfg_on.clone())?;
    engine.start_realtime_protection()?;
    engine.start_realtime_protection()?;
    assert!(engine.realtime_protection_status()?.is_running);

    let mut cfg_reload = cfg_on;
    cfg_reload.debounce_ms = 220;
    engine.save_realtime_protection_config(cfg_reload.clone())?;
    assert!(engine.realtime_protection_status()?.is_running);

    let mut cfg_off = cfg_reload;
    cfg_off.enabled = false;
    engine.save_realtime_protection_config(cfg_off)?;
    assert!(!engine.realtime_protection_status()?.is_running);

    let drop_engine = OhMyMacEngine::new_in_memory()?;
    drop_engine.start_realtime_protection()?;
    let _ = drop_engine.start_trash_app_watcher(Some(trash), Some(tmp.path().join("home")))?;
    drop(drop_engine);
    Ok(())
}

/// 验证恶意软件多次扫描合并排序去重与不同路径威胁收敛逻辑。
#[tokio::test]
async fn malware_scan_merges_distinct_threats_and_replaces_clean_report()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;
    let dir_a = tmp.path().join("dir_a");
    let dir_b = tmp.path().join("dir_b");
    let dir_clean = tmp.path().join("dir_clean");
    fs::create_dir_all(&dir_a)?;
    fs::create_dir_all(&dir_b)?;
    fs::create_dir_all(&dir_clean)?;

    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    fs::write(dir_a.join("a_eicar.txt"), eicar)?;
    fs::write(dir_b.join("b_eicar.txt"), eicar)?;
    fs::write(dir_clean.join("ok.txt"), b"safe text")?;

    let clean_first = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Quick,
                custom_paths: vec![dir_clean.to_string_lossy().to_string()],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert!(clean_first.threats.is_empty());

    let scan_a = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Balanced,
                custom_paths: vec![dir_a.to_string_lossy().to_string()],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert_eq!(scan_a.threats.len(), 1);

    let scan_b = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Quick,
                custom_paths: vec![dir_b.to_string_lossy().to_string()],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert_eq!(scan_b.threats.len(), 1);

    engine.store_malware_scan_report(&scan_a);
    let merged = engine.merge_and_store_smart_care_malware_scan(scan_b.clone());
    assert_eq!(merged.threats.len(), 2);

    let deduped = engine.merge_and_store_smart_care_malware_scan(scan_b);
    assert_eq!(deduped.threats.len(), 2);

    let mut older_quick = clean_first;
    older_quick.scanned_at_epoch_secs = 1;
    assert!(!engine.should_store_smart_care_scan(&older_quick));
    Ok(())
}

/// 验证软件安全元数据冷启动回退加载、定向筛选、预取消及智能养护更新维度剪枝分支。
#[tokio::test]
async fn software_security_cold_load_and_smart_care_update_sync_edges()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let db_path = tmp.path().join("sec_cold.db");
    let fake_app = tmp.path().join("ColdApp.app");
    fs::create_dir_all(fake_app.join("Contents"))?;

    let item = SoftwareItem {
        id: "app:cold".to_string(),
        name: "ColdApp".to_string(),
        bundle_id: Some("com.example.coldapp".to_string()),
        version: Some("1.0".to_string()),
        bundle_version: Some("1".to_string()),
        source: InstallSource::AppBundle,
        install_path: fake_app.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::Universal,
        disk_bytes: Some(2048),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    };

    let writer = OhMyMacEngine::new_with_db_path(&db_path)?;
    writer.persist_software_snapshot(&[item]);
    drop(writer);

    let reader = OhMyMacEngine::new_with_db_path(&db_path)?;
    reader.invalidate_software_security_for_bundle("");
    reader.cancel_operation("op-sec-cancel");
    assert!(matches!(
        reader
            .enrich_software_security_metadata(None, Some("op-sec-cancel".to_string()))
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));
    let enriched = reader
        .enrich_software_security_metadata(Some(vec!["app:cold".to_string()]), None)
        .await?;
    assert_eq!(enriched.len(), 1);
    Ok(())
}

/// 验证智能养护多次清理活动时间聚合、跳过态更新同步与归零维度同步文案分支。
#[tokio::test]
async fn smart_care_update_skip_and_resolve_edges() -> Result<(), Box<dyn std::error::Error>> {
    let sc_engine = OhMyMacEngine::new_in_memory()?;
    for idx in 0..2 {
        sc_engine.record_activity(NewActivityEvent {
            module: ActivityModule::Cleanup,
            action: "deep_cleanup".to_string(),
            title: format!("cleanup-{idx}"),
            detail: None,
            reclaimed_bytes: 1024,
            item_count: 1,
            status: ActivityStatus::Succeeded,
        })?;
    }
    let _ = sc_engine
        .run_smart_care_scan(
            None,
            Some(SmartCarePreferences {
                include_cleanup: false,
                include_protection: false,
                include_performance: false,
                include_updates: false,
                include_clutter: false,
                deep_scan_enabled: false,
            }),
            |_| {},
        )
        .await?;
    let skipped = sc_engine.sync_smart_care_software_updates(5, vec!["brew:a".to_string()])?;
    assert!(skipped.is_some());

    let _ = sc_engine
        .run_smart_care_scan(
            None,
            Some(SmartCarePreferences {
                include_cleanup: false,
                include_protection: false,
                include_performance: false,
                include_updates: true,
                include_clutter: false,
                deep_scan_enabled: false,
            }),
            |_| {},
        )
        .await?;
    let resolved = sc_engine
        .sync_smart_care_live_dimensions(false, 2)
        .await?
        .ok_or("expected resolved report")?;
    assert_eq!(resolved.cards[3].issue_count, 0);
    Ok(())
}

/// 验证 Askpass 空提示词默认值、提早断连 EOF、取消中断服务与安装器命令桥接构造。
#[tokio::test]
async fn askpass_eof_empty_prompt_cancel_and_pkg_command_with_bridge()
-> Result<(), Box<dyn std::error::Error>> {
    let cancel = Arc::new(CancellationSignal::new());
    let seen_prompt = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_ref = Arc::clone(&seen_prompt);
    let handler: SudoAskpassCallback = Arc::new(move |req| {
        if let Ok(mut g) = seen_ref.lock() {
            *g = req.prompt;
        }
        Some("pw-ok".to_string())
    });
    let bridge = AskpassBridge::start(
        "op-ap-edge".to_string(),
        handler,
        Arc::new(|_| {}),
        Arc::clone(&cancel),
    )?;

    let _cmd = build_pkg_installer_command(std::path::Path::new("/tmp/a.pkg"), Some(&bridge));

    let mut partial_conn = UnixStream::connect(bridge.socket_path()).await?;
    partial_conn
        .write_all(b"POST /askpass HTTP/1.1\r\n")
        .await?;
    partial_conn.shutdown().await?;

    let out = tokio::process::Command::new(bridge.script_path())
        .arg("   ")
        .output()
        .await?;
    assert!(out.status.success());
    assert_eq!(
        seen_prompt.lock().map_err(|_| "lock")?.as_str(),
        "Password:"
    );

    cancel.trigger();
    tokio::time::sleep(Duration::from_millis(20)).await;
    Ok(())
}

/// 验证浏览器管家多槽位宿主循环、畸形 IPC 帧、部分失败汇总与空错误兜底文案。
#[tokio::test]
async fn browser_care_multi_instance_ipc_loop_and_partial_action_summary()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let (ipc_tx1, _ipc_rx1) = mpsc::channel::<PendingSocketCommand>(4);
    let (stdout_tx1, _stdout_rx1) = mpsc::channel::<NativeOutboundMessage>(4);
    let (ipc_tx2, mut ipc_rx2) = mpsc::channel::<PendingSocketCommand>(4);
    let (stdout_tx2, _stdout_rx2) = mpsc::channel::<NativeOutboundMessage>(4);

    let mut rt1 = NativeHostRuntime::new(bridge.clone(), None, ipc_tx1, stdout_tx1);
    let mut rt2 = NativeHostRuntime::new(bridge.clone(), None, ipc_tx2, stdout_tx2);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000);
    let mut snap = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Brave,
        updated_epoch_secs: now,
        total_tabs: 2,
        active_tabs: 1,
        pinned_tabs: 0,
        audible_tabs: 0,
        discarded_tabs: 0,
        duplicate_tabs: 0,
        inactive_tabs: 0,
        domains: vec![NativeTelemetryDomain {
            domain: "brave.com".to_string(),
            tab_count: 2,
            duplicate_count: 0,
            inactive_count: 0,
            closable_count: 1,
        }],
        tabs: Vec::new(),
    };
    validate_telemetry_payload(&mut snap)?;
    rt1.handle_inbound(NativeInboundMessage::TelemetrySnapshot(snap.clone()))?;
    rt2.handle_inbound(NativeInboundMessage::TelemetrySnapshot(snap))?;

    let second_sock = fs::read_dir(&bridge)?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("bc_brave_") && n.ends_with(".sock"))
        })
        .ok_or("expected secondary brave socket")?;
    let mut s_bad = UnixStream::connect(&second_sock).await?;
    write_async_native_frame(&mut s_bad, b"{bad json").await?;
    let mut s_bad_op = UnixStream::connect(&second_sock).await?;
    write_async_native_frame(
        &mut s_bad_op,
        br#"{"request_id":"r1","action":"bad_op","min_idle_minutes":30}"#,
    )
    .await?;
    let mut s_ok = UnixStream::connect(&second_sock).await?;
    write_async_native_frame(
        &mut s_ok,
        br#"{"request_id":"r2","action":"close_duplicates","min_idle_minutes":30}"#,
    )
    .await?;
    let received = tokio::time::timeout(Duration::from_secs(2), ipc_rx2.recv()).await?;
    assert!(received.is_some());
    drop(rt2);
    drop(rt1);

    let bad_json_sock = bridge.join("bc_bad_reply.sock");
    let bad_listener = UnixListener::bind(&bad_json_sock)?;
    let bad_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = bad_listener.accept().await {
            let _ = read_async_native_frame(&mut s).await;
            let _ = write_async_native_frame(&mut s, b"{not json").await;
        }
    });
    let ipc_req = BrowserCareIpcRequest {
        request_id: "req-bad-json".to_string(),
        action: "close_duplicates".to_string(),
        min_idle_minutes: 30,
        domain: None,
    };
    assert!(matches!(
        dispatch_ipc_action(&bad_json_sock, &ipc_req).await,
        Err(IpcDispatchError::Failed(_))
    ));
    let _ = bad_srv.await;
    Ok(())
}

/// 验证多浏览器并发派发在混合成功、空错误拒绝与畸形回执下的部分失败聚合行为。
#[tokio::test]
async fn browser_care_partial_failure_aggregation_across_browsers()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let engine = OhMyMacEngine::new_in_memory()?;
    let b2 = ensure_secure_bridge_dir(&tmp.path().join("bc2"))?;
    let chrome_sock = socket_path_for_browser(&b2, ChromiumBrowserKind::Chrome);
    let arc_sock = socket_path_for_browser(&b2, ChromiumBrowserKind::Arc);
    let edge_sock = socket_path_for_browser(&b2, ChromiumBrowserKind::Edge);
    let l_chrome = UnixListener::bind(&chrome_sock)?;
    let l_arc = UnixListener::bind(&arc_sock)?;
    let l_edge = UnixListener::bind(&edge_sock)?;
    for p in [&chrome_sock, &arc_sock, &edge_sock] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
    }
    let t1 = tokio::spawn(async move {
        if let Ok((mut s, _)) = l_chrome.accept().await
            && let Ok(Some(bytes)) = read_async_native_frame(&mut s).await
            && let Ok(req) = serde_json::from_slice::<BrowserCareIpcRequest>(&bytes)
        {
            let reply = NativeActionResultPayload {
                request_id: req.request_id,
                browser: ChromiumBrowserKind::Chrome,
                action: req.action,
                succeeded: true,
                affected_tabs: 2,
                skipped_protected_tabs: 0,
                summary: "ok".to_string(),
                error: None,
                snapshot: None,
            };
            if let Ok(enc) = serde_json::to_vec(&reply) {
                let _ = write_async_native_frame(&mut s, &enc).await;
            }
        }
    });
    let t2 = tokio::spawn(async move {
        if let Ok((mut s, _)) = l_arc.accept().await
            && let Ok(Some(bytes)) = read_async_native_frame(&mut s).await
            && let Ok(req) = serde_json::from_slice::<BrowserCareIpcRequest>(&bytes)
        {
            let reply = NativeActionResultPayload {
                request_id: req.request_id,
                browser: ChromiumBrowserKind::Arc,
                action: req.action,
                succeeded: false,
                affected_tabs: 0,
                skipped_protected_tabs: 0,
                summary: String::new(),
                error: Some(String::new()),
                snapshot: None,
            };
            if let Ok(enc) = serde_json::to_vec(&reply) {
                let _ = write_async_native_frame(&mut s, &enc).await;
            }
        }
    });
    let t3 = tokio::spawn(async move {
        if let Ok((mut s, _)) = l_edge.accept().await {
            let _ = read_async_native_frame(&mut s).await;
            let _ = write_async_native_frame(&mut s, b"{broken").await;
        }
    });
    let res = engine
        .execute_browser_care_action_in(
            &b2,
            BrowserCareActionRequest {
                action: BrowserCareActionKind::CloseDomainTabs,
                browser: None,
                min_idle_minutes: 30,
                domain: Some("example.com".to_string()),
            },
        )
        .await?;
    let _ = tokio::join!(t1, t2, t3);
    assert!(!res.succeeded);
    assert_eq!(res.affected_tabs, 2);
    assert!(res.error.is_some());
    Ok(())
}
