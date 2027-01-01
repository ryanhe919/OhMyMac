//! 覆盖浏览器管家协议编解码、清单安装校验、0700 私有桥接目录与多配置文件快照聚合测试。

use std::fs;
use std::io::{self, Cursor};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{BrowserCareRegisterRequest, ChromiumBrowserKind, DomainError};
use tempfile::tempdir;

use crate::browser_care_manifest::{
    ensure_no_symlink_components, inspect_host_installations_with_warnings_in,
    manifest_path_for_browser, register_browser_care_host_in, resolve_host_executable_from,
    unregister_browser_care_host_in, validate_chromium_extension_id, validate_host_executable_path,
    validate_well_known_cli_candidate, verify_manifest_host_executable,
};
use crate::browser_care_process::{
    detect_browser_from_process_path, detect_parent_chromium_browser,
};
use crate::browser_care_protocol::{
    MAX_NATIVE_DOMAINS_PER_SNAPSHOT, MAX_NATIVE_MESSAGE_BYTES, MAX_NATIVE_TABS_PER_SNAPSHOT,
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeProtocolError,
    NativeTelemetryDomain, NativeTelemetryPayload, parse_native_inbound_bytes,
    read_async_native_frame, read_native_message, read_raw_native_frame, sanitize_display_text,
    validate_action_opcode, validate_action_result_payload, validate_domain_label,
    validate_idle_minutes, validate_request_id, validate_telemetry_payload,
    write_async_native_frame, write_native_message, write_raw_native_frame,
};
use crate::browser_care_store::{
    SocketLiveness, claim_browser_socket_listener, ensure_secure_bridge_dir,
    parse_instance_filename, probe_unix_socket_liveness, read_browser_snapshots,
    reap_dead_socket_and_snapshot, resolve_bridge_dir, snapshot_path_for_instance,
    write_snapshot_atomic, write_snapshot_atomic_for_instance,
};

/// 构造用于浏览器管家协议与存储测试的标准遥测快照样本。
fn sample_telemetry(
    browser: ChromiumBrowserKind,
    updated_epoch_secs: i64,
) -> NativeTelemetryPayload {
    NativeTelemetryPayload {
        browser,
        updated_epoch_secs,
        total_tabs: 12,
        active_tabs: 2,
        pinned_tabs: 1,
        audible_tabs: 1,
        discarded_tabs: 2,
        duplicate_tabs: 3,
        inactive_tabs: 4,
        domains: vec![NativeTelemetryDomain {
            domain: "Example.COM".to_string(),
            tab_count: 6,
            duplicate_count: 2,
            inactive_count: 3,
            closable_count: 4,
        }],
        tabs: vec![serde_json::json!({"id": 1})],
    }
}

/// 验证 Native Messaging 协议错误展示、帧边界拦截、异步读写与净化逻辑。
#[tokio::test]
async fn browser_care_protocol_errors_framing_and_sanitization()
-> Result<(), Box<dyn std::error::Error>> {
    let errors = [
        NativeProtocolError::EmptyPayload,
        NativeProtocolError::PayloadTooLarge {
            length: 999_999,
            max: MAX_NATIVE_MESSAGE_BYTES,
        },
        NativeProtocolError::TruncatedHeader,
        NativeProtocolError::TruncatedPayload,
        NativeProtocolError::InvalidUtf8,
        NativeProtocolError::InvalidJson("bad".to_string()),
        NativeProtocolError::UnknownOpcode("drop_db".to_string()),
        NativeProtocolError::InvalidPayload("bad field".to_string()),
        NativeProtocolError::Io(io::Error::other("pipe broken")),
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
        let domain_err: DomainError = err.into();
        assert!(matches!(domain_err, DomainError::InvalidArgument(_)));
    }

    assert!(validate_domain_label("").is_err());
    assert!(validate_domain_label(&"a".repeat(254)).is_err());
    assert!(validate_domain_label(".bad.com").is_err());
    assert!(validate_domain_label("bad..com").is_err());
    assert!(validate_domain_label("https://evil.com/path").is_err());
    assert_eq!(validate_domain_label("  GitHub.COM ")?, "github.com");

    assert!(validate_request_id("").is_err());
    assert!(validate_request_id(&"x".repeat(129)).is_err());
    assert!(validate_request_id("bad id/1").is_err());
    assert_eq!(validate_request_id("req:1_a-b.2")?, "req:1_a-b.2");
    assert!(validate_action_opcode("ping").is_ok());
    assert!(validate_action_opcode("evil_op").is_err());
    assert!(validate_idle_minutes(0).is_err());
    assert!(validate_idle_minutes(20_000).is_err());
    assert_eq!(validate_idle_minutes(30)?, 30);

    let cleaned = sanitize_display_text("\u{1b}[31m红色\u{1b}[0m\u{1b}X\n\tOK", 10);
    assert_eq!(cleaned, "红色XOK");

    assert!(read_raw_native_frame(&mut Cursor::new(Vec::<u8>::new()))?.is_none());
    assert!(matches!(
        read_raw_native_frame(&mut Cursor::new(vec![1_u8, 2])),
        Err(NativeProtocolError::TruncatedHeader)
    ));
    assert!(matches!(
        read_raw_native_frame(&mut Cursor::new(0_u32.to_le_bytes().to_vec())),
        Err(NativeProtocolError::EmptyPayload)
    ));
    assert!(matches!(
        read_raw_native_frame(&mut Cursor::new(
            ((MAX_NATIVE_MESSAGE_BYTES as u32) + 1)
                .to_le_bytes()
                .to_vec()
        )),
        Err(NativeProtocolError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        read_raw_native_frame(&mut Cursor::new(vec![5, 0, 0, 0, b'a'])),
        Err(NativeProtocolError::TruncatedPayload)
    ));

    let mut sync_buf = Vec::new();
    let ping_out = NativeOutboundMessage::Pong {
        request_id: Some("r1".to_string()),
        host_version: "1.0.0".to_string(),
    };
    write_native_message(&mut sync_buf, &ping_out)?;
    assert!(read_raw_native_frame(&mut Cursor::new(sync_buf))?.is_some());

    let mut async_buf = Vec::new();
    write_async_native_frame(&mut async_buf, b"{\"type\":\"ping\"}").await?;
    let mut async_reader = Cursor::new(async_buf);
    let framed = read_async_native_frame(&mut async_reader)
        .await?
        .ok_or("expected frame")?;
    assert_eq!(framed, b"{\"type\":\"ping\"}");
    assert!(read_async_native_frame(&mut async_reader).await?.is_none());
    assert!(matches!(
        read_async_native_frame(&mut Cursor::new(vec![1_u8, 2])).await,
        Err(NativeProtocolError::TruncatedHeader)
    ));
    assert!(matches!(
        read_async_native_frame(&mut Cursor::new(vec![4_u8, 0, 0, 0, b'x'])).await,
        Err(NativeProtocolError::TruncatedPayload)
    ));
    Ok(())
}

/// 验证入站协议 JSON 校验、上限越界拦截与动作回执净化契约。
#[test]
fn browser_care_protocol_inbound_payload_validation_edges() -> Result<(), Box<dyn std::error::Error>>
{
    assert!(matches!(
        parse_native_inbound_bytes(&[0xFF, 0xFE]),
        Err(NativeProtocolError::InvalidUtf8)
    ));
    assert!(matches!(
        parse_native_inbound_bytes(b"not-json"),
        Err(NativeProtocolError::InvalidJson(_))
    ));
    assert!(matches!(
        parse_native_inbound_bytes(b"[]"),
        Err(NativeProtocolError::InvalidPayload(_))
    ));
    assert!(matches!(
        parse_native_inbound_bytes(b"{}"),
        Err(NativeProtocolError::InvalidPayload(_))
    ));
    assert!(matches!(
        parse_native_inbound_bytes(b"{\"type\":\"bad_op\"}"),
        Err(NativeProtocolError::UnknownOpcode(_))
    ));

    let ping_msg = parse_native_inbound_bytes(b"{\"type\":\"ping\",\"request_id\":\"p1\"}")?;
    assert_eq!(
        ping_msg,
        NativeInboundMessage::Ping {
            request_id: Some("p1".to_string())
        }
    );
    let mut ping_frame = Vec::new();
    write_raw_native_frame(&mut ping_frame, b"{\"type\":\"ping\"}")?;
    let parsed_ping = read_native_message(&mut Cursor::new(ping_frame))?;
    assert_eq!(
        parsed_ping,
        Some(NativeInboundMessage::Ping { request_id: None })
    );

    let mut over_tabs = sample_telemetry(ChromiumBrowserKind::Chrome, 1_750_000_000);
    over_tabs.tabs = vec![serde_json::json!(1); MAX_NATIVE_TABS_PER_SNAPSHOT + 1];
    assert!(validate_telemetry_payload(&mut over_tabs).is_err());

    let mut over_counter = sample_telemetry(ChromiumBrowserKind::Chrome, 1_750_000_000);
    over_counter.total_tabs = (MAX_NATIVE_TABS_PER_SNAPSHOT as u32) + 1;
    assert!(validate_telemetry_payload(&mut over_counter).is_err());

    let mut over_domains = sample_telemetry(ChromiumBrowserKind::Chrome, 1_750_000_000);
    over_domains.domains = (0..=MAX_NATIVE_DOMAINS_PER_SNAPSHOT)
        .map(|i| NativeTelemetryDomain {
            domain: format!("d{i}.example.com"),
            tab_count: 1,
            duplicate_count: 0,
            inactive_count: 0,
            closable_count: 0,
        })
        .collect();
    assert!(validate_telemetry_payload(&mut over_domains).is_err());

    let mut over_domain_tabs = sample_telemetry(ChromiumBrowserKind::Chrome, 1_750_000_000);
    over_domain_tabs.domains[0].tab_count = (MAX_NATIVE_TABS_PER_SNAPSHOT as u32) + 1;
    assert!(validate_telemetry_payload(&mut over_domain_tabs).is_err());

    let mut action = NativeActionResultPayload {
        request_id: "req-1".to_string(),
        browser: ChromiumBrowserKind::Brave,
        action: "close_duplicates".to_string(),
        succeeded: false,
        affected_tabs: 0,
        skipped_protected_tabs: 1,
        summary: "\u{1b}[31mDone\u{1b}[0m".to_string(),
        error: Some("\u{1b}[33mWarn\u{1b}[0m".to_string()),
        snapshot: Some(sample_telemetry(ChromiumBrowserKind::Brave, 1_750_000_000)),
    };
    validate_action_result_payload(&mut action)?;
    assert_eq!(action.summary, "Done");
    assert_eq!(action.error.as_deref(), Some("Warn"));
    assert!(action.snapshot.as_ref().is_some_and(|s| s.tabs.is_empty()));
    Ok(())
}

/// 验证宿主清单可执行文件解析、符号链接拦截、损坏清单警告与安装卸载边界。
#[test]
fn browser_care_manifest_resolution_inspection_and_security_guards()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(validate_chromium_extension_id("short").is_err());
    assert!(validate_chromium_extension_id(&"q".repeat(32)).is_err());
    let valid_ext = "a".repeat(32);
    assert_eq!(validate_chromium_extension_id(&valid_ext)?, valid_ext);

    let tmp = tempdir()?;
    let omm_bin = tmp.path().join("omm");
    fs::write(&omm_bin, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&omm_bin, fs::Permissions::from_mode(0o755))?;
    assert!(validate_host_executable_path(&omm_bin).is_ok());

    assert!(validate_host_executable_path(Path::new("")).is_err());
    assert!(validate_host_executable_path(Path::new("rel/omm")).is_err());
    assert!(ensure_no_symlink_components(Path::new("/tmp/../etc")).is_err());

    let world_writable = tmp.path().join("writable_omm");
    fs::write(&world_writable, b"#!/bin/sh\n")?;
    fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777))?;
    assert!(matches!(
        validate_host_executable_path(&world_writable),
        Err(DomainError::ProtectedPath { .. })
    ));

    let non_exec = tmp.path().join("noexec_omm");
    fs::write(&non_exec, b"#!/bin/sh\n")?;
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        validate_host_executable_path(&non_exec),
        Err(DomainError::InvalidArgument(_))
    ));

    let link_bin = tmp.path().join("link_omm");
    symlink(&omm_bin, &link_bin)?;
    assert!(matches!(
        validate_well_known_cli_candidate(&link_bin),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(validate_well_known_cli_candidate(&omm_bin).is_ok());

    assert!(resolve_host_executable_from(Some(&omm_bin), None, &[]).is_ok());
    let helper_root = tmp.path().join("OhMyMac.app/Contents");
    fs::create_dir_all(helper_root.join("MacOS"))?;
    fs::create_dir_all(helper_root.join("Helpers"))?;
    let helper_omm = helper_root.join("Helpers/omm");
    fs::write(&helper_omm, b"#!/bin/sh\n")?;
    fs::set_permissions(&helper_omm, fs::Permissions::from_mode(0o755))?;
    assert!(
        resolve_host_executable_from(Some(&helper_root.join("MacOS/OhMyMac")), None, &[]).is_ok()
    );
    assert!(resolve_host_executable_from(None, None, &[]).is_err());

    assert!(verify_manifest_host_executable(ChromiumBrowserKind::Chrome, "rel/omm").is_err());
    assert!(
        verify_manifest_host_executable(
            ChromiumBrowserKind::Chrome,
            &tmp.path().join("missing").to_string_lossy()
        )
        .is_err()
    );
    assert!(
        verify_manifest_host_executable(ChromiumBrowserKind::Chrome, &tmp.path().to_string_lossy())
            .is_err()
    );
    assert!(
        verify_manifest_host_executable(ChromiumBrowserKind::Chrome, &non_exec.to_string_lossy())
            .is_err()
    );

    let support = tmp.path().join("support");
    fs::create_dir_all(&support)?;
    let reg = register_browser_care_host_in(
        &support,
        &BrowserCareRegisterRequest {
            extension_id: valid_ext.clone(),
            browsers: Vec::new(),
            host_executable_path: Some(omm_bin.to_string_lossy().into_owned()),
        },
    )?;
    assert_eq!(reg.iter().filter(|e| e.installed).count(), 4);

    let edge_manifest = manifest_path_for_browser(&support, ChromiumBrowserKind::Edge);
    fs::write(
        &edge_manifest,
        format!(
            "{{\"name\":\"com.ohmymac.browser_care\",\"description\":\"d\",\"path\":\"{}\",\"type\":\"stdio\",\"allowed_origins\":[\"chrome-extension://{valid_ext}/\"]}}",
            non_exec.display()
        ),
    )?;
    let (_, warnings) = inspect_host_installations_with_warnings_in(&support);
    assert!(!warnings.is_empty());

    let unreg = unregister_browser_care_host_in(&support, &[])?;
    assert_eq!(unreg.iter().filter(|e| e.installed).count(), 0);
    Ok(())
}

/// 验证 0700 桥接目录安全校验、多配置文件快照合并、伪造身份拦截与死实例回收。
#[test]
fn browser_care_store_multi_profile_merging_and_reaping() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;
    assert!(ensure_secure_bridge_dir(Path::new("relative/bridge")).is_err());
    let file_as_dir = tmp.path().join("not_a_dir");
    fs::write(&file_as_dir, b"x")?;
    assert!(matches!(
        ensure_secure_bridge_dir(&file_as_dir),
        Err(DomainError::ProtectedPath { .. })
    ));

    let wide_dir = tmp.path().join("wide");
    fs::create_dir_all(&wide_dir)?;
    fs::set_permissions(&wide_dir, fs::Permissions::from_mode(0o755))?;
    let (_, wide_warns) = read_browser_snapshots(&wide_dir, 1_750_000_000, 180);
    assert!(!wide_warns.is_empty());

    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    assert_eq!(resolve_bridge_dir(Some(&bridge))?, bridge);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000);

    let sock1 = claim_browser_socket_listener(&bridge, ChromiumBrowserKind::Chrome)?;
    let sock2 = claim_browser_socket_listener(&bridge, ChromiumBrowserKind::Chrome)?;
    let mut p1 = sample_telemetry(ChromiumBrowserKind::Chrome, now);
    validate_telemetry_payload(&mut p1)?;
    let mut p2 = sample_telemetry(ChromiumBrowserKind::Chrome, now);
    validate_telemetry_payload(&mut p2)?;
    write_snapshot_atomic(&bridge, &p1)?;
    write_snapshot_atomic_for_instance(&bridge, &p2, sock2.instance_id.as_deref())?;

    let (snaps, warns) = read_browser_snapshots(&bridge, now, 180);
    assert!(warns.is_empty());
    assert_eq!(snaps.len(), 1);
    assert!(snaps[0].connected);
    assert_eq!(snaps[0].total_tabs, 24);
    assert_eq!(snaps[0].domains[0].tab_count, 12);

    let forged_path = snapshot_path_for_instance(&bridge, ChromiumBrowserKind::Arc, None);
    let mut forged = sample_telemetry(ChromiumBrowserKind::Chrome, now);
    validate_telemetry_payload(&mut forged)?;
    fs::write(&forged_path, serde_json::to_vec(&forged)?)?;
    fs::set_permissions(&forged_path, fs::Permissions::from_mode(0o600))?;
    let malformed_path = snapshot_path_for_instance(&bridge, ChromiumBrowserKind::Edge, None);
    fs::write(&malformed_path, b"{bad json")?;
    fs::set_permissions(&malformed_path, fs::Permissions::from_mode(0o600))?;
    let bad_perm_path = snapshot_path_for_instance(&bridge, ChromiumBrowserKind::Brave, None);
    fs::write(&bad_perm_path, b"{}")?;
    fs::set_permissions(&bad_perm_path, fs::Permissions::from_mode(0o644))?;

    let (_, audit_warns) = read_browser_snapshots(&bridge, now, 180);
    assert!(audit_warns.len() >= 3);

    let sock2_path = sock2.sock_path.clone();
    drop(sock2);
    reap_dead_socket_and_snapshot(&sock2_path);
    assert!(!sock2_path.exists());
    drop(sock1);

    assert_eq!(
        parse_instance_filename("bc_chrome_1234.sock", "bc_", ".sock"),
        Some((ChromiumBrowserKind::Chrome, Some("1234".to_string())))
    );
    assert_eq!(
        parse_instance_filename("bc_chrome_bad$.sock", "bc_", ".sock"),
        None
    );
    assert_eq!(
        probe_unix_socket_liveness(&tmp.path().join("missing.sock")),
        SocketLiveness::Missing
    );
    assert_eq!(
        probe_unix_socket_liveness(&file_as_dir),
        SocketLiveness::Missing
    );

    assert_eq!(
        detect_browser_from_process_path("/Applications/Arc.app/Contents/MacOS/Arc"),
        Some(ChromiumBrowserKind::Arc)
    );
    assert_eq!(
        detect_browser_from_process_path("/Applications/Brave Browser.app/Contents/MacOS/Brave"),
        Some(ChromiumBrowserKind::Brave)
    );
    assert_eq!(
        detect_browser_from_process_path("/Applications/Microsoft Edge.app/Contents/MacOS/Edge"),
        Some(ChromiumBrowserKind::Edge)
    );
    assert_eq!(
        detect_browser_from_process_path("/Applications/Google Chrome.app/Contents/MacOS/Chrome"),
        Some(ChromiumBrowserKind::Chrome)
    );
    assert_eq!(detect_browser_from_process_path(""), None);
    assert_eq!(detect_browser_from_process_path("/usr/bin/zsh"), None);
    let _ = detect_parent_chromium_browser();
    Ok(())
}
