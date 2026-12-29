//! 浏览器管家（Browser Care）多配置文件隔离、死套接字即时探测回收、宿主可执行校验与高标签上限回归测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    BrowserCareActionKind, BrowserCareActionRequest, BrowserCareRegisterRequest,
    ChromiumBrowserKind,
};
use omm_engine::{
    MAX_NATIVE_TABS_PER_SNAPSHOT, NativeActionResultPayload, NativeInboundMessage,
    NativeProtocolError, NativeTelemetryDomain, NativeTelemetryPayload, OhMyMacEngine,
    ensure_secure_bridge_dir, inspect_host_installations_in, manifest_path_for_browser,
    parse_native_inbound_bytes, read_async_native_frame, read_browser_snapshots,
    register_browser_care_host_in, socket_path_for_browser, verify_unix_peer_uid,
    write_async_native_frame, write_snapshot_atomic,
};
use tempfile::TempDir;
use tokio::net::UnixListener;

type TestResult = Result<(), Box<dyn Error>>;

const VALID_EXTENSION_ID: &str = "abcdefghijklmnopponmlkjihgfedcba"; // 符合 32 位小写 a..=p 规范的测试扩展 ID

/// 在临时目录中写入指定权限的可执行或非可执行测试宿主文件。
fn create_file_with_mode(tmp: &TempDir, name: &str, mode: u32) -> Result<PathBuf, Box<dyn Error>> {
    let path = tmp.path().join(name);
    fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(path)
}

/// 以 0600 安全权限向桥接目录写入指定文件名的合成遥测快照。
fn write_scoped_snapshot(
    bridge_dir: &Path,
    file_name: &str,
    payload: &NativeTelemetryPayload,
) -> Result<PathBuf, Box<dyn Error>> {
    let target = bridge_dir.join(file_name);
    fs::write(&target, serde_json::to_vec(payload)?)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    Ok(target)
}

/// 启动单个模拟浏览器配置文件的异步本地套接字服务端，静默忽略空连接存活探测并回复单次动作回执。
fn spawn_mock_profile_server(
    listener: UnixListener,
    browser: ChromiumBrowserKind,
    affected_tabs: u32,
    skipped_protected_tabs: u32,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            if verify_unix_peer_uid(&stream).is_err() {
                continue;
            }
            let Ok(Some(req_bytes)) = read_async_native_frame(&mut stream).await else {
                continue;
            };
            let Ok(req_val) = serde_json::from_slice::<serde_json::Value>(&req_bytes) else {
                continue;
            };
            let request_id = req_val["request_id"].as_str().unwrap_or("req").to_string();
            let action = req_val["action"]
                .as_str()
                .unwrap_or("close_duplicates")
                .to_string();
            let reply = NativeActionResultPayload {
                request_id,
                browser,
                action,
                succeeded: true,
                affected_tabs,
                skipped_protected_tabs,
                summary: format!("Processed {affected_tabs} tabs"),
                error: None,
                snapshot: None,
            };
            if let Ok(encoded) = serde_json::to_vec(&reply) {
                let _ = write_async_native_frame(&mut stream, &encoded).await;
            }
            break;
        }
    })
}

/// 构造用于多配置文件聚合测试的标准 Chrome 遥测快照载荷。
fn sample_chrome_payload(
    updated_epoch_secs: i64,
    total_tabs: u32,
    duplicate_tabs: u32,
    inactive_tabs: u32,
    domains: Vec<NativeTelemetryDomain>,
) -> NativeTelemetryPayload {
    NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Chrome,
        updated_epoch_secs,
        total_tabs,
        active_tabs: 1,
        pinned_tabs: 1,
        audible_tabs: 1,
        discarded_tabs: 2,
        duplicate_tabs,
        inactive_tabs,
        domains,
        tabs: Vec::new(),
    }
}

/// 构造单个域名聚合测试条目。
fn sample_domain(
    domain: &str,
    tab_count: u32,
    duplicate_count: u32,
    inactive_count: u32,
    closable_count: u32,
) -> NativeTelemetryDomain {
    NativeTelemetryDomain {
        domain: domain.to_string(),
        tab_count,
        duplicate_count,
        inactive_count,
        closable_count,
    }
}

/// 写入指定可执行路径的测试 Chrome Native Messaging Host 清单文件。
fn write_chrome_manifest(app_support: &Path, exec: &Path) -> TestResult {
    let manifest_path = manifest_path_for_browser(app_support, ChromiumBrowserKind::Chrome);
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::json!({
        "name": "com.ohmymac.browser_care",
        "description": "test",
        "path": exec.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{VALID_EXTENSION_ID}/")]
    });
    fs::write(&manifest_path, serde_json::to_vec(&json)?)?;
    Ok(())
}

/// 验证同一浏览器的多个在线配置文件会干净合并标签计数与域名摘要，且动作派发覆盖全部在线套接字。
#[tokio::test]
async fn multi_profile_snapshots_merge_cleanly_and_actions_dispatch_to_all_live_sockets()
-> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let app_support = tmp.path().join("as");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

    let profile_one = sample_chrome_payload(
        now - 12,
        10,
        2,
        3,
        vec![
            sample_domain("github.com", 6, 2, 1, 5),
            sample_domain("docs.rs", 4, 0, 2, 3),
        ],
    );
    let profile_two = sample_chrome_payload(
        now - 4,
        15,
        4,
        5,
        vec![
            sample_domain("github.com", 9, 3, 2, 7),
            sample_domain("linear.app", 6, 1, 3, 5),
        ],
    );

    let _ = write_snapshot_atomic(&bridge_dir, &profile_one)?;
    let _ = write_scoped_snapshot(&bridge_dir, "snapshot_chrome_42421.json", &profile_two)?;

    let sock_one = socket_path_for_browser(&bridge_dir, ChromiumBrowserKind::Chrome);
    let sock_two = bridge_dir.join("bc_chrome_42421.sock");
    let server_one = spawn_mock_profile_server(
        UnixListener::bind(&sock_one)?,
        ChromiumBrowserKind::Chrome,
        2,
        1,
    );
    let server_two = spawn_mock_profile_server(
        UnixListener::bind(&sock_two)?,
        ChromiumBrowserKind::Chrome,
        4,
        2,
    );

    let engine = OhMyMacEngine::new_in_memory()?;
    let overview = engine.browser_care_overview_with_dirs(&bridge_dir, &app_support);
    assert!(overview.warnings.is_empty());
    assert_eq!(overview.connected_browser_count, 1);
    assert_eq!(overview.browsers.len(), 1);
    let chrome = &overview.browsers[0];
    assert!(chrome.connected);
    assert_eq!(chrome.updated_epoch_secs, now - 4);
    assert_eq!(chrome.total_tabs, 25);
    assert_eq!(chrome.duplicate_tabs, 6);
    assert_eq!(chrome.inactive_tabs, 8);
    assert_eq!(chrome.discarded_tabs, 4);
    assert_eq!(chrome.pinned_tabs, 2);
    assert_eq!(chrome.audible_tabs, 2);
    assert_eq!(chrome.domains.len(), 3);
    assert_eq!(chrome.domains[0].domain, "github.com");
    assert_eq!(chrome.domains[0].tab_count, 15);
    assert_eq!(chrome.domains[0].duplicate_count, 5);
    assert_eq!(chrome.domains[0].closable_count, 12);
    assert_eq!(chrome.domains[1].domain, "linear.app");
    assert_eq!(chrome.domains[2].domain, "docs.rs");

    let action_res = engine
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
    server_one.await?;
    server_two.await?;

    assert!(action_res.succeeded);
    assert_eq!(action_res.affected_tabs, 6);
    assert_eq!(action_res.skipped_protected_tabs, 3);
    Ok(())
}

/// 验证宿主崩溃遗留死套接字后立即判定离线并回收死文件，同时不影响同浏览器其余在线配置文件。
#[tokio::test]
async fn dead_socket_reports_offline_immediately_and_reaps_crashed_instances() -> TestResult {
    let tmp = TempDir::new()?;
    let bridge_dir = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let app_support = tmp.path().join("as");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

    let fresh_primary = sample_chrome_payload(now - 5, 18, 3, 4, Vec::new());
    let _ = write_snapshot_atomic(&bridge_dir, &fresh_primary)?;
    let primary_sock = socket_path_for_browser(&bridge_dir, ChromiumBrowserKind::Chrome);
    let primary_listener = StdUnixListener::bind(&primary_sock)?;

    let engine = OhMyMacEngine::new_in_memory()?;
    let online = engine.browser_care_overview_with_dirs(&bridge_dir, &app_support);
    assert_eq!(online.connected_browser_count, 1);
    assert_eq!(online.total_tabs, 18);

    drop(primary_listener);
    assert!(primary_sock.exists());

    let after_crash = engine.browser_care_overview_with_dirs(&bridge_dir, &app_support);
    assert_eq!(after_crash.connected_browser_count, 0);
    assert_eq!(after_crash.total_tabs, 0);
    assert!(
        after_crash
            .browsers
            .iter()
            .find(|b| b.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|b| !b.connected)
    );
    assert!(!primary_sock.exists());

    let live_listener = UnixListener::bind(&primary_sock)?;
    let live_server = spawn_mock_profile_server(live_listener, ChromiumBrowserKind::Chrome, 3, 1);

    let dead_pid_sock = bridge_dir.join("bc_chrome_77777.sock");
    let dead_pid_listener = StdUnixListener::bind(&dead_pid_sock)?;
    drop(dead_pid_listener);
    let dead_pid_snap = write_scoped_snapshot(
        &bridge_dir,
        "snapshot_chrome_77777.json",
        &sample_chrome_payload(now - 2, 99, 10, 10, Vec::new()),
    )?;

    let (snaps, warnings) = read_browser_snapshots(&bridge_dir, now, 180);
    assert!(warnings.is_empty());
    assert_eq!(snaps.len(), 1);
    assert!(snaps[0].connected);
    assert_eq!(snaps[0].total_tabs, 18);
    assert!(!dead_pid_sock.exists());
    assert!(!dead_pid_snap.exists());

    let dead_action_sock = bridge_dir.join("bc_chrome_88888.sock");
    let dead_action_listener = StdUnixListener::bind(&dead_action_sock)?;
    drop(dead_action_listener);
    let dead_action_snap = write_scoped_snapshot(
        &bridge_dir,
        "snapshot_chrome_88888.json",
        &sample_chrome_payload(now - 2, 50, 5, 5, Vec::new()),
    )?;

    let action_res = engine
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
    live_server.await?;

    assert!(action_res.succeeded);
    assert_eq!(action_res.affected_tabs, 3);
    assert!(!dead_action_sock.exists());
    assert!(!dead_action_snap.exists());
    Ok(())
}

/// 断言 Chrome 宿主清单当前处于未安装状态且总览告警包含预期诊断片段。
fn assert_chrome_manifest_broken(
    engine: &OhMyMacEngine,
    bridge_dir: &Path,
    app_support: &Path,
    expected_warning: &str,
) {
    let overview = engine.browser_care_overview_with_dirs(bridge_dir, app_support);
    assert!(
        overview
            .host_installations
            .iter()
            .find(|e| e.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|e| !e.installed)
    );
    assert!(
        overview
            .warnings
            .iter()
            .any(|w| w.contains(expected_warning)),
        "expected warning containing '{expected_warning}', got {:?}",
        overview.warnings
    );
}

/// 验证宿主清单指向已删除、不可执行、目录或悬空符号链接二进制时返回未安装并输出明确诊断告警。
#[test]
fn manifest_inspection_requires_existing_executable_regular_file_and_reports_warnings() -> TestResult
{
    let tmp = TempDir::new()?;
    let app_support = tmp.path().join("as");
    let bridge_dir = tmp.path().join("bc");
    let host_bin = create_file_with_mode(&tmp, "omm", 0o755)?;

    let registered = register_browser_care_host_in(
        &app_support,
        &BrowserCareRegisterRequest {
            extension_id: VALID_EXTENSION_ID.to_string(),
            browsers: vec![ChromiumBrowserKind::Chrome],
            host_executable_path: Some(host_bin.to_string_lossy().into_owned()),
        },
    )?;
    assert!(
        registered
            .iter()
            .find(|e| e.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|e| e.installed)
    );

    let engine = OhMyMacEngine::new_in_memory()?;
    assert!(
        engine
            .browser_care_overview_with_dirs(&bridge_dir, &app_support)
            .warnings
            .is_empty()
    );

    fs::remove_file(&host_bin)?;
    assert_chrome_manifest_broken(
        &engine,
        &bridge_dir,
        &app_support,
        "missing or inaccessible",
    );

    let _ = create_file_with_mode(&tmp, "omm", 0o644)?;
    assert_chrome_manifest_broken(&engine, &bridge_dir, &app_support, "not executable");

    let dir_target = tmp.path().join("not-a-file");
    fs::create_dir_all(&dir_target)?;
    write_chrome_manifest(&app_support, &dir_target)?;
    assert_chrome_manifest_broken(&engine, &bridge_dir, &app_support, "not a regular file");

    let real_target = create_file_with_mode(&tmp, "real-omm", 0o755)?;
    let link_target = tmp.path().join("omm-link");
    symlink(&real_target, &link_target)?;
    write_chrome_manifest(&app_support, &link_target)?;
    let symlink_entries = inspect_host_installations_in(&app_support);
    assert!(
        symlink_entries
            .iter()
            .find(|e| e.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|e| e.installed)
    );

    fs::remove_file(&real_target)?;
    assert_chrome_manifest_broken(
        &engine,
        &bridge_dir,
        &app_support,
        "missing or inaccessible",
    );
    Ok(())
}

/// 验证 2500 标签浏览器在扩展侧钳制到 2000 上限后可被 Rust 协议严格接收，未钳制载荷则被拒绝。
#[test]
fn protocol_accepts_clamped_2000_tab_snapshot_and_rejects_unclamped_2500_tabs() -> TestResult {
    let clamped = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": 1_766_550_000,
        "total_tabs": MAX_NATIVE_TABS_PER_SNAPSHOT,
        "active_tabs": 2,
        "pinned_tabs": 10,
        "audible_tabs": 1,
        "discarded_tabs": 400,
        "duplicate_tabs": MAX_NATIVE_TABS_PER_SNAPSHOT,
        "inactive_tabs": MAX_NATIVE_TABS_PER_SNAPSHOT,
        "domains": [{
            "domain": "heavy.example.com",
            "tab_count": MAX_NATIVE_TABS_PER_SNAPSHOT,
            "duplicate_count": MAX_NATIVE_TABS_PER_SNAPSHOT,
            "inactive_count": MAX_NATIVE_TABS_PER_SNAPSHOT,
            "closable_count": MAX_NATIVE_TABS_PER_SNAPSHOT
        }]
    });
    let parsed = parse_native_inbound_bytes(&serde_json::to_vec(&clamped)?)?;
    match parsed {
        NativeInboundMessage::TelemetrySnapshot(payload) => {
            assert_eq!(payload.total_tabs, MAX_NATIVE_TABS_PER_SNAPSHOT as u32);
            assert_eq!(
                payload.domains[0].tab_count,
                MAX_NATIVE_TABS_PER_SNAPSHOT as u32
            );
        }
        other => return Err(format!("unexpected message: {other:?}").into()),
    }

    let unclamped = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": 1_766_550_000,
        "total_tabs": 2_500,
        "domains": []
    });
    assert!(matches!(
        parse_native_inbound_bytes(&serde_json::to_vec(&unclamped)?),
        Err(NativeProtocolError::InvalidPayload(_))
    ));
    Ok(())
}
