//! 浏览器管家（Browser Care）安全对抗集成测试，覆盖帧边界防护、扩展 ID 校验、符号链接阻断与同 UID 套接字鉴权。

use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

use omm_domain::{BrowserCareRegisterRequest, ChromiumBrowserKind, DomainError};
use omm_engine::{
    MAX_NATIVE_DOMAINS_PER_SNAPSHOT, MAX_NATIVE_MESSAGE_BYTES, MAX_NATIVE_TABS_PER_SNAPSHOT,
    NativeActionResultPayload, NativeProtocolError, NativeTelemetryPayload,
    ensure_secure_bridge_dir, inspect_host_installations_in, manifest_path_for_browser,
    parse_native_inbound_bytes, read_browser_snapshots, read_native_message,
    register_browser_care_host_in, unregister_browser_care_host_in, validate_action_result_payload,
    validate_chromium_extension_id, validate_host_executable_path, verify_unix_peer_uid,
    write_raw_native_frame, write_snapshot_atomic,
};
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};

type TestResult = Result<(), Box<dyn Error>>;

const VALID_EXTENSION_ID: &str = "abcdefghijklmnopabcdefghijklmnop"; // 合法的 32 位小写 a..=p 扩展 ID 基准样本

const INVALID_EXTENSION_IDS: &[&str] = &[
    // 各类非法或恶意 Chromium 扩展 ID 样本（通配符、长度错误、越界字符、路径穿越与注入）
    "",
    "*",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
    "abcdefghijklmnopabcdefghijklmno",
    "abcdefghijklmnopabcdefghijklmnopa",
    "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP",
    "abcdefghijklmnopabcdefghijklmnoq",
    "abcdefghijklmnopabcdefghijklmno1",
    " abcdefghijklmnopabcdefghijklmnop",
    "abcdefghijklmnopabcdefghijklmnop ",
    "../abcdefghijklmabcdefghijklmnop",
    "abcdef/ghijklmnoabcdefghijklmnop",
    "abcdef\0ghijklmnoabcdefghijklmnop",
];

/// 在临时目录中创建一个可执行宿主占位文件供清单安全测试使用。
fn create_executable_fixture(tmp: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = tmp.path().join(name);
    fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证 Native Messaging 帧读取器在分配内存前严格拒绝 0 字节、超 256 KiB、u32::MAX、截断帧与畸形载荷。
#[test]
fn framing_rejects_zero_oversized_u32_max_truncated_and_malformed_payloads() -> TestResult {
    let mut zero_len = Cursor::new(0u32.to_le_bytes().to_vec());
    assert!(matches!(
        read_native_message(&mut zero_len),
        Err(NativeProtocolError::EmptyPayload)
    ));

    let over_one = ((MAX_NATIVE_MESSAGE_BYTES + 1) as u32)
        .to_le_bytes()
        .to_vec();
    let mut over_cursor = Cursor::new(over_one);
    assert!(matches!(
        read_native_message(&mut over_cursor),
        Err(NativeProtocolError::PayloadTooLarge { .. })
    ));

    let mut max_u32_cursor = Cursor::new(u32::MAX.to_le_bytes().to_vec());
    assert!(matches!(
        read_native_message(&mut max_u32_cursor),
        Err(NativeProtocolError::PayloadTooLarge { .. })
    ));

    let mut short_hdr = Cursor::new(vec![0x01, 0x02]);
    assert!(matches!(
        read_native_message(&mut short_hdr),
        Err(NativeProtocolError::TruncatedHeader)
    ));

    let mut truncated_body = Vec::new();
    truncated_body.extend_from_slice(&20u32.to_le_bytes());
    truncated_body.extend_from_slice(b"{\"type\":\"ping\"");
    let mut trunc_cursor = Cursor::new(truncated_body);
    assert!(matches!(
        read_native_message(&mut trunc_cursor),
        Err(NativeProtocolError::TruncatedPayload)
    ));

    let mut invalid_utf8 = Vec::new();
    write_raw_native_frame(&mut invalid_utf8, &[0xff, 0xfe, 0xfd])?;
    let mut utf8_cursor = Cursor::new(invalid_utf8);
    assert!(matches!(
        read_native_message(&mut utf8_cursor),
        Err(NativeProtocolError::InvalidUtf8)
    ));

    assert!(matches!(
        parse_native_inbound_bytes(b"{not-json"),
        Err(NativeProtocolError::InvalidJson(_))
    ));
    assert!(matches!(
        parse_native_inbound_bytes(br#"{"type":"steal_cookies"}"#),
        Err(NativeProtocolError::UnknownOpcode(_))
    ));
    Ok(())
}

/// 验证遥测快照严格拒绝非法域名以及超过上限的标签数组与域名聚合数组。
#[test]
fn payload_validator_rejects_bad_domains_and_excessive_arrays() -> TestResult {
    let bad_domain = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": 1_766_550_000,
        "total_tabs": 1,
        "domains": [{
            "domain": "https://evil.com/path?token=1",
            "tab_count": 1,
            "duplicate_count": 0,
            "inactive_count": 0,
            "closable_count": 1
        }]
    });
    assert!(matches!(
        parse_native_inbound_bytes(&serde_json::to_vec(&bad_domain)?),
        Err(NativeProtocolError::InvalidPayload(_))
    ));

    let too_many_tabs = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": 1_766_550_000,
        "total_tabs": 10,
        "tabs": vec![serde_json::json!({"i": 1}); MAX_NATIVE_TABS_PER_SNAPSHOT + 1]
    });
    assert!(matches!(
        parse_native_inbound_bytes(&serde_json::to_vec(&too_many_tabs)?),
        Err(NativeProtocolError::InvalidPayload(_))
    ));

    let too_many_domains = serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": 1_766_550_000,
        "total_tabs": 10,
        "domains": (0..=MAX_NATIVE_DOMAINS_PER_SNAPSHOT)
            .map(|i| serde_json::json!({
                "domain": format!("d{i}.example.com"),
                "tab_count": 1,
                "duplicate_count": 0,
                "inactive_count": 0,
                "closable_count": 1
            }))
            .collect::<Vec<_>>()
    });
    assert!(matches!(
        parse_native_inbound_bytes(&serde_json::to_vec(&too_many_domains)?),
        Err(NativeProtocolError::InvalidPayload(_))
    ));
    Ok(())
}

/// 验证宿主清单安装器严格拒绝非法扩展 ID、非绝对路径、不可执行文件与各类符号链接劫持攻击。
#[test]
fn manifest_installer_rejects_bad_ids_non_exec_and_symlink_hijacking() -> TestResult {
    let tmp = TempDir::new()?;
    let app_support = tmp.path().join("app-support");
    let valid_bin = create_executable_fixture(&tmp, "omm")?;

    for bad_id in INVALID_EXTENSION_IDS {
        assert!(
            validate_chromium_extension_id(bad_id).is_err(),
            "must reject invalid extension ID: {bad_id:?}"
        );
        let req = BrowserCareRegisterRequest {
            extension_id: (*bad_id).to_string(),
            browsers: vec![ChromiumBrowserKind::Chrome],
            host_executable_path: Some(valid_bin.to_string_lossy().into_owned()),
        };
        assert!(register_browser_care_host_in(&app_support, &req).is_err());
    }

    assert!(validate_host_executable_path(PathBuf::from("relative/omm").as_path()).is_err());
    assert!(validate_host_executable_path(PathBuf::from("/usr/bin/../bin/omm").as_path()).is_err());

    let non_exec = tmp.path().join("non-exec-omm");
    fs::write(&non_exec, b"#!/bin/sh\n")?;
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))?;
    assert!(validate_host_executable_path(&non_exec).is_err());

    let group_writable = tmp.path().join("group-writable-omm");
    fs::write(&group_writable, b"#!/bin/sh\n")?;
    fs::set_permissions(&group_writable, fs::Permissions::from_mode(0o775))?;
    assert!(matches!(
        validate_host_executable_path(&group_writable),
        Err(DomainError::ProtectedPath { .. })
    ));

    let symlink_bin = tmp.path().join("omm-symlink");
    symlink(&valid_bin, &symlink_bin)?;
    assert!(matches!(
        validate_host_executable_path(&symlink_bin),
        Err(DomainError::ProtectedPath { .. })
    ));

    let decoy_dir = tmp.path().join("decoy-target");
    fs::create_dir_all(&decoy_dir)?;
    let chrome_dir = app_support.join("Google/Chrome");
    fs::create_dir_all(&chrome_dir)?;
    symlink(&decoy_dir, chrome_dir.join("NativeMessagingHosts"))?;

    let req = BrowserCareRegisterRequest {
        extension_id: VALID_EXTENSION_ID.to_string(),
        browsers: vec![ChromiumBrowserKind::Chrome],
        host_executable_path: Some(valid_bin.to_string_lossy().into_owned()),
    };
    assert!(matches!(
        register_browser_care_host_in(&app_support, &req),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        unregister_browser_care_host_in(&app_support, &[ChromiumBrowserKind::Chrome]),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(fs::read_dir(&decoy_dir)?.next().is_none());
    Ok(())
}

/// 验证桥接目录强制执行 0700 权限、拒绝符号链接桥接目录与快照文件，且同 UID 套接字鉴权通过。
#[tokio::test]
async fn bridge_dir_enforces_0700_no_symlinks_and_same_uid_socket_peer_cred() -> TestResult {
    let tmp = TempDir::new()?;

    let insecure_dir = tmp.path().join("world-readable-bridge");
    fs::create_dir_all(&insecure_dir)?;
    fs::set_permissions(&insecure_dir, fs::Permissions::from_mode(0o755))?;
    assert!(matches!(
        ensure_secure_bridge_dir(&insecure_dir),
        Err(DomainError::ProtectedPath { .. })
    ));

    let real_bridge = tmp.path().join("real-bridge");
    let created = ensure_secure_bridge_dir(&real_bridge)?;
    let mode = fs::symlink_metadata(&created)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);

    let symlink_bridge = tmp.path().join("symlink-bridge");
    symlink(&real_bridge, &symlink_bridge)?;
    assert!(matches!(
        ensure_secure_bridge_dir(&symlink_bridge),
        Err(DomainError::ProtectedPath { .. })
    ));

    let decoy_file = tmp.path().join("decoy.json");
    fs::write(&decoy_file, b"keep-me")?;
    symlink(&decoy_file, real_bridge.join("snapshot_chrome.json"))?;
    let payload = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Chrome,
        updated_epoch_secs: 1_766_550_000,
        total_tabs: 1,
        active_tabs: 1,
        pinned_tabs: 0,
        audible_tabs: 0,
        discarded_tabs: 0,
        duplicate_tabs: 0,
        inactive_tabs: 0,
        domains: Vec::new(),
        tabs: Vec::new(),
    };
    assert!(matches!(
        write_snapshot_atomic(&real_bridge, &payload),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert_eq!(fs::read_to_string(&decoy_file)?, "keep-me");

    let sock_path = real_bridge.join("peer_test.sock");
    let listener = UnixListener::bind(&sock_path)?;
    let accept_task = tokio::spawn(async move {
        let (server_stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
        verify_unix_peer_uid(&server_stream).map_err(|e| e.to_string())
    });
    let client_stream = UnixStream::connect(&sock_path).await?;
    verify_unix_peer_uid(&client_stream)?;
    accept_task.await?.map_err(std::io::Error::other)?;
    Ok(())
}

/// 验证被篡改权限、伪造浏览器身份与越界计数的磁盘快照会被安全丢弃并告警。
#[test]
fn tampered_disk_snapshots_with_wrong_mode_forged_browser_or_huge_counters_are_rejected()
-> TestResult {
    let tmp = TempDir::new()?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let now = 1_766_550_000i64;
    let chrome_path = bridge.join("snapshot_chrome.json");

    let forged_browser = serde_json::json!({
        "browser": "arc",
        "updated_epoch_secs": now,
        "total_tabs": 4,
        "domains": []
    });
    fs::write(&chrome_path, serde_json::to_vec(&forged_browser)?)?;
    fs::set_permissions(&chrome_path, fs::Permissions::from_mode(0o600))?;
    let (snaps_forged, warn_forged) = read_browser_snapshots(&bridge, now, 180);
    assert!(snaps_forged.is_empty());
    assert!(!warn_forged.is_empty());

    let valid_chrome = serde_json::json!({
        "browser": "chrome",
        "updated_epoch_secs": now,
        "total_tabs": 4,
        "domains": []
    });
    fs::write(&chrome_path, serde_json::to_vec(&valid_chrome)?)?;
    fs::set_permissions(&chrome_path, fs::Permissions::from_mode(0o644))?;
    let (snaps_mode, warn_mode) = read_browser_snapshots(&bridge, now, 180);
    assert!(snaps_mode.is_empty());
    assert!(!warn_mode.is_empty());

    let huge_counter = serde_json::json!({
        "browser": "chrome",
        "updated_epoch_secs": now,
        "total_tabs": 4,
        "duplicate_tabs": MAX_NATIVE_TABS_PER_SNAPSHOT + 5,
        "domains": []
    });
    fs::write(&chrome_path, serde_json::to_vec(&huge_counter)?)?;
    fs::set_permissions(&chrome_path, fs::Permissions::from_mode(0o600))?;
    let (snaps_counter, warn_counter) = read_browser_snapshots(&bridge, now, 180);
    assert!(snaps_counter.is_empty());
    assert!(!warn_counter.is_empty());
    Ok(())
}

/// 验证回执中的 ANSI 转义与控制字符被剥离，且含部分通配符的宿主清单被拒绝识别为有效安装。
#[test]
fn ansi_control_chars_are_stripped_and_partial_wildcard_manifest_is_rejected() -> TestResult {
    let mut dirty_reply = NativeActionResultPayload {
        request_id: "req-ansi".to_string(),
        browser: ChromiumBrowserKind::Chrome,
        action: "close_duplicates".to_string(),
        succeeded: true,
        affected_tabs: 2,
        skipped_protected_tabs: 0,
        summary: "\u{1b}[31mClosed 2\u{1b}[0m\r\n\u{0007}tabs".to_string(),
        error: Some("\u{1b}[2Jhidden\u{001b}err".to_string()),
        snapshot: None,
    };
    validate_action_result_payload(&mut dirty_reply)?;
    assert_eq!(dirty_reply.summary, "Closed 2tabs");
    assert_eq!(dirty_reply.error.as_deref(), Some("hiddenerr"));

    let tmp = TempDir::new()?;
    let app_support = tmp.path().join("as");
    let manifest_path = manifest_path_for_browser(&app_support, ChromiumBrowserKind::Chrome);
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let partial_wildcard = serde_json::json!({
        "name": "com.ohmymac.browser_care",
        "description": "test",
        "path": "/opt/homebrew/bin/omm",
        "type": "stdio",
        "allowed_origins": [
            format!("chrome-extension://{VALID_EXTENSION_ID}/"),
            "*"
        ]
    });
    fs::write(&manifest_path, serde_json::to_vec(&partial_wildcard)?)?;
    let inspected = inspect_host_installations_in(&app_support);
    assert!(
        inspected
            .iter()
            .find(|e| e.browser == ChromiumBrowserKind::Chrome)
            .is_some_and(|e| !e.installed)
    );
    Ok(())
}
