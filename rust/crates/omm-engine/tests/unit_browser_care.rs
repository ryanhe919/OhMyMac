//! 浏览器管家（Browser Care）协议编解码、快照与套接字离线判定、父浏览器识别及宿主二进制发现单元测试。

use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    BROWSER_CARE_HOST_NAME, BrowserCareActionKind, BrowserCareActionRequest,
    BrowserCareRegisterRequest, ChromiumBrowserKind,
};
use omm_engine::{
    NativeInboundMessage, NativeOutboundMessage, NativeTelemetryDomain, NativeTelemetryPayload,
    OhMyMacEngine, detect_browser_from_process_path, ensure_secure_bridge_dir,
    inspect_host_installations_in, manifest_path_for_browser, read_browser_snapshots,
    read_native_message, read_raw_native_frame, register_browser_care_host_in,
    resolve_host_executable_from, socket_path_for_browser, unregister_browser_care_host_in,
    write_native_message, write_raw_native_frame, write_snapshot_atomic,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

const VALID_EXTENSION_ID: &str = "abcdefghijklmnopponmlkjihgfedcba"; // 符合 32 位小写 a..=p 规范的测试扩展 ID

/// 在临时目录中创建一个具备 0755 可执行权限的非符号链接测试宿主占位文件。
fn create_dummy_executable(tmp: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let bin_path = tmp.path().join(name);
    fs::write(&bin_path, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755))?;
    Ok(bin_path)
}

/// 验证 4 字节小端长度前缀帧的读写往返与正常流结束 EOF 返回 None。
#[test]
fn native_messaging_framing_round_trip_and_clean_eof() -> TestResult {
    let mut wire = Vec::new();
    let outbound = NativeOutboundMessage::ExecuteAction {
        request_id: "req-42".to_string(),
        action: "close_duplicates".to_string(),
        min_idle_minutes: Some(30),
        domain: None,
    };
    write_native_message(&mut wire, &outbound)?;

    let mut cursor = Cursor::new(wire);
    let raw_frame =
        read_raw_native_frame(&mut cursor)?.ok_or("expected non-empty raw native frame")?;
    let decoded: NativeOutboundMessage = serde_json::from_slice(&raw_frame)?;
    assert_eq!(decoded, outbound);
    assert!(read_raw_native_frame(&mut cursor)?.is_none());

    let inbound_json = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "arc",
        "updated_epoch_secs": 1_766_550_000,
        "total_tabs": 12,
        "duplicate_tabs": 2,
        "inactive_tabs": 4,
        "discarded_tabs": 1,
        "pinned_tabs": 2,
        "audible_tabs": 1,
        "domains": [{
            "domain": "GitHub.COM",
            "tab_count": 5,
            "duplicate_count": 2,
            "inactive_count": 1,
            "closable_count": 4
        }]
    });
    let mut inbound_wire = Vec::new();
    write_raw_native_frame(&mut inbound_wire, &serde_json::to_vec(&inbound_json)?)?;
    let mut in_cursor = Cursor::new(inbound_wire);
    let parsed = read_native_message(&mut in_cursor)?
        .ok_or("expected telemetry_snapshot inbound message")?;
    match parsed {
        NativeInboundMessage::TelemetrySnapshot(payload) => {
            assert_eq!(payload.browser, ChromiumBrowserKind::Arc);
            assert_eq!(payload.total_tabs, 12);
            assert_eq!(payload.domains.len(), 1);
            assert_eq!(payload.domains[0].domain, "github.com");
        }
        other => return Err(format!("unexpected message: {other:?}").into()),
    }
    assert!(read_native_message(&mut in_cursor)?.is_none());
    Ok(())
}

/// 验证 0600 原子快照持久化、套接字存活即时离线检测、超时过期判定及多浏览器总览汇总。
#[test]
fn snapshot_persistence_socket_liveness_staleness_and_overview_aggregation() -> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let app_support = tmp.path().join("as");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

    let fresh_chrome = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Chrome,
        updated_epoch_secs: now - 10,
        total_tabs: 28,
        active_tabs: 1,
        pinned_tabs: 3,
        audible_tabs: 1,
        discarded_tabs: 6,
        duplicate_tabs: 5,
        inactive_tabs: 11,
        domains: vec![NativeTelemetryDomain {
            domain: "github.com".to_string(),
            tab_count: 10,
            duplicate_count: 3,
            inactive_count: 4,
            closable_count: 8,
        }],
        tabs: Vec::new(),
    };
    let stale_edge = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Edge,
        updated_epoch_secs: now - 600,
        total_tabs: 14,
        active_tabs: 1,
        pinned_tabs: 0,
        audible_tabs: 0,
        discarded_tabs: 2,
        duplicate_tabs: 3,
        inactive_tabs: 5,
        domains: Vec::new(),
        tabs: Vec::new(),
    };

    let written_path = write_snapshot_atomic(&bridge_dir, &fresh_chrome)?;
    let file_mode = fs::symlink_metadata(&written_path)?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    let _ = write_snapshot_atomic(&bridge_dir, &stale_edge)?;

    let chrome_sock = socket_path_for_browser(&bridge_dir, ChromiumBrowserKind::Chrome);
    let edge_sock = socket_path_for_browser(&bridge_dir, ChromiumBrowserKind::Edge);
    let _chrome_listener = StdUnixListener::bind(&chrome_sock)?;
    let _edge_listener = StdUnixListener::bind(&edge_sock)?;

    let (snaps, warnings) = read_browser_snapshots(&bridge_dir, now, 180);
    assert!(warnings.is_empty());
    assert_eq!(snaps.len(), 2);
    assert!(
        snaps
            .iter()
            .find(|s| s.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|s| s.connected)
    );
    assert!(
        snaps
            .iter()
            .find(|s| s.browser == ChromiumBrowserKind::Edge)
            .is_some_and(|s| !s.connected)
    );

    let engine = OhMyMacEngine::new_in_memory()?;
    let overview = engine.browser_care_overview_with_dirs(&bridge_dir, &app_support);
    assert_eq!(overview.connected_browser_count, 1);
    assert_eq!(overview.total_tabs, 28);
    assert_eq!(overview.total_duplicate_tabs, 5);
    assert_eq!(overview.total_inactive_tabs, 11);
    assert_eq!(overview.total_discarded_tabs, 6);

    fs::remove_file(&chrome_sock)?;
    let after_disconnect = engine.browser_care_overview_with_dirs(&bridge_dir, &app_support);
    assert_eq!(after_disconnect.connected_browser_count, 0);
    assert_eq!(after_disconnect.total_tabs, 0);
    Ok(())
}

/// 验证 macOS 父浏览器应用包路径分类器能精准区分 Arc、Brave、Edge 与 Chrome。
#[test]
fn detect_browser_from_process_path_classifies_all_four_chromium_bundles() {
    assert_eq!(
        detect_browser_from_process_path("/Applications/Arc.app/Contents/MacOS/Arc"),
        Some(ChromiumBrowserKind::Arc)
    );
    assert_eq!(
        detect_browser_from_process_path(
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
        ),
        Some(ChromiumBrowserKind::Brave)
    );
    assert_eq!(
        detect_browser_from_process_path(
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"
        ),
        Some(ChromiumBrowserKind::Edge)
    );
    assert_eq!(
        detect_browser_from_process_path(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        ),
        Some(ChromiumBrowserKind::Chrome)
    );
    assert_eq!(detect_browser_from_process_path("/usr/bin/env"), None);
}

/// 验证宿主二进制发现逻辑绝不回退写入 GUI 应用二进制，且支持发现相邻与 Helpers 内的真实 omm。
#[test]
fn resolve_host_executable_never_falls_back_to_gui_binary_and_finds_bundled_omm() -> TestResult {
    let tmp = TempDir::new()?;
    let macos_dir = tmp.path().join("OhMyMac.app/Contents/MacOS");
    let helpers_dir = tmp.path().join("OhMyMac.app/Contents/Helpers");
    fs::create_dir_all(&macos_dir)?;
    fs::create_dir_all(&helpers_dir)?;

    let gui_bin = macos_dir.join("OhMyMac");
    fs::write(&gui_bin, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&gui_bin, fs::Permissions::from_mode(0o755))?;

    assert!(resolve_host_executable_from(Some(&gui_bin), None, &[]).is_err());

    let helper_omm = helpers_dir.join("omm");
    fs::write(&helper_omm, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&helper_omm, fs::Permissions::from_mode(0o755))?;
    let resolved = resolve_host_executable_from(Some(&gui_bin), None, &[])?;
    assert_eq!(resolved, fs::canonicalize(&helper_omm)?);

    let sibling_omm = macos_dir.join("omm");
    fs::write(&sibling_omm, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&sibling_omm, fs::Permissions::from_mode(0o755))?;
    let resolved_sibling = resolve_host_executable_from(Some(&gui_bin), None, &[])?;
    assert_eq!(resolved_sibling, fs::canonicalize(&sibling_omm)?);
    Ok(())
}

/// 验证四款 Chromium 浏览器的 Native Messaging Host 清单写入、回读校验与安全卸载。
#[test]
fn manifest_install_inspect_and_uninstall_across_all_four_browsers() -> TestResult {
    let tmp = TempDir::new()?;
    let app_support = tmp.path().join("app-support");
    let host_bin = create_dummy_executable(&tmp, "omm")?;
    let canonical_bin = fs::canonicalize(&host_bin)?.to_string_lossy().into_owned();

    let installed = register_browser_care_host_in(
        &app_support,
        &BrowserCareRegisterRequest {
            extension_id: VALID_EXTENSION_ID.to_string(),
            browsers: ChromiumBrowserKind::all(),
            host_executable_path: Some(host_bin.to_string_lossy().into_owned()),
        },
    )?;
    assert_eq!(installed.len(), 4);
    for entry in &installed {
        assert!(entry.installed);
        assert_eq!(
            entry.executable_path.as_deref(),
            Some(canonical_bin.as_str())
        );
        assert_eq!(
            entry.allowed_extension_ids,
            vec![VALID_EXTENSION_ID.to_string()]
        );
        let raw = fs::read_to_string(&entry.manifest_path)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed["name"], BROWSER_CARE_HOST_NAME);
        assert_eq!(parsed["type"], "stdio");
        assert_eq!(
            parsed["allowed_origins"][0],
            format!("chrome-extension://{VALID_EXTENSION_ID}/")
        );
    }

    let after_partial = unregister_browser_care_host_in(
        &app_support,
        &[ChromiumBrowserKind::Edge, ChromiumBrowserKind::Brave],
    )?;
    assert!(
        after_partial
            .iter()
            .find(|e| e.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|e| e.installed)
    );
    assert!(
        after_partial
            .iter()
            .find(|e| e.browser == ChromiumBrowserKind::Edge)
            .is_some_and(|e| !e.installed)
    );
    assert!(!manifest_path_for_browser(&app_support, ChromiumBrowserKind::Edge).exists());

    let after_all = unregister_browser_care_host_in(&app_support, &[])?;
    assert!(after_all.iter().all(|e| !e.installed));
    let reinspected = inspect_host_installations_in(&app_support);
    assert!(reinspected.iter().all(|e| !e.installed));
    Ok(())
}

/// 验证当没有在线扩展宿主时派发治理动作返回非致命结构化提示而非崩溃。
#[tokio::test]
async fn disconnected_action_returns_clean_non_fatal_result() -> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = tmp.path().join("bridge-empty");
    let engine = OhMyMacEngine::new_in_memory()?;

    let res = engine
        .execute_browser_care_action_in(
            &bridge_dir,
            BrowserCareActionRequest {
                action: BrowserCareActionKind::CloseDuplicates,
                browser: Some(ChromiumBrowserKind::Chrome),
                min_idle_minutes: 30,
                domain: None,
            },
        )
        .await?;
    assert!(!res.succeeded);
    assert_eq!(res.affected_tabs, 0);
    assert!(res.error.is_some());
    Ok(())
}
