//! 覆盖恶意软件路径移除对账、规则更新历史、浏览器管家清单/快照/套接字与废纸篓告警联动边界测试。

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener as StdUnixListener;

use omm_domain::{
    ActivityModule, BrowserCareRegisterRequest, ChromiumBrowserKind, DomainError,
    MalwareRuleUpdateResult, MalwareScanMode, MalwareScanRequest,
};
use tempfile::tempdir_in;

use crate::OhMyMacEngine;
use crate::browser_care_manifest::{
    inspect_host_installations_with_warnings_in, manifest_path_for_browser,
    register_browser_care_host_in, resolve_host_executable_from, unregister_browser_care_host_in,
};
use crate::browser_care_protocol::{
    NativeTelemetryDomain, NativeTelemetryPayload, validate_telemetry_payload,
};
use crate::browser_care_store::{
    claim_browser_socket_listener, ensure_secure_bridge_dir, read_browser_snapshots,
    snapshot_path_for_instance, socket_path_for_instance, write_snapshot_atomic,
    write_snapshot_atomic_for_instance,
};

/// 验证恶意软件扫描威胁在物理文件删除对账后被同步剪枝，及规则更新活动日志落盘。
#[tokio::test]
async fn malware_reconcile_pruning_and_rule_update_activity()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let threat_file = tmp.path().join("eicar_reconcile.txt");
    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    fs::write(&threat_file, eicar)?;
    let scan_report = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Quick,
                custom_paths: vec![tmp.path().to_string_lossy().to_string()],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert_eq!(scan_report.threats.len(), 1);
    let threat_path = scan_report.threats[0].file_path.clone();

    fs::remove_file(&threat_file)?;
    let _ = engine.reconcile_removed_paths(Vec::new(), vec![threat_path], false)?;
    let after = engine
        .last_malware_scan_report()
        .ok_or("expected malware report")?;
    assert!(after.threats.is_empty());

    engine.record_rule_update_activity(&MalwareRuleUpdateResult {
        updated: true,
        previous_version: 1,
        active_version: 2,
        rule_count: 15,
        hash_count: 60,
        key_id: "k1".to_string(),
        bundle_sha256_hex: "aa".repeat(32),
        message: "updated".to_string(),
    });
    engine.record_rule_update_activity(&MalwareRuleUpdateResult {
        updated: false,
        previous_version: 2,
        active_version: 2,
        rule_count: 15,
        hash_count: 60,
        key_id: "k1".to_string(),
        bundle_sha256_hex: "aa".repeat(32),
        message: "already latest".to_string(),
    });
    assert!(
        engine
            .list_activities(10, Some(ActivityModule::Protection))?
            .len()
            >= 2
    );
    Ok(())
}

/// 验证浏览器管家清单在非法内容、超大文件、符号链接、目录占位与 well_known 解析下的边界行为。
#[test]
fn browser_care_manifest_malformed_entries_and_well_known_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let omm_bin = tmp.path().join("omm");
    fs::write(&omm_bin, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&omm_bin, fs::Permissions::from_mode(0o755))?;
    assert_eq!(
        resolve_host_executable_from(None, None, &[omm_bin.as_path()])?,
        fs::canonicalize(&omm_bin)?
    );

    let file_root = tmp.path().join("not_a_dir");
    fs::write(&file_root, b"x")?;
    assert!(matches!(
        register_browser_care_host_in(
            &file_root,
            &BrowserCareRegisterRequest {
                extension_id: "a".repeat(32),
                browsers: vec![ChromiumBrowserKind::Chrome],
                host_executable_path: Some(omm_bin.to_string_lossy().into_owned()),
            },
        ),
        Err(DomainError::ProtectedPath { .. })
    ));

    let support = tmp.path().join("support");
    for (browser, payload) in [
        (
            ChromiumBrowserKind::Chrome,
            r#"{"name":"wrong.host","description":"d","path":"/bin/sh","type":"stdio","allowed_origins":["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]}"#,
        ),
        (
            ChromiumBrowserKind::Arc,
            r#"{"name":"com.ohmymac.browser_care","description":"d","path":"/bin/sh","type":"stdio","allowed_origins":["https://bad-origin/"]}"#,
        ),
        (
            ChromiumBrowserKind::Edge,
            r#"{"name":"com.ohmymac.browser_care","description":"d","path":"/bin/sh","type":"stdio","allowed_origins":["chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/"]}"#,
        ),
    ] {
        let p = manifest_path_for_browser(&support, browser);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, payload)?;
    }
    let brave_p = manifest_path_for_browser(&support, ChromiumBrowserKind::Brave);
    if let Some(parent) = brave_p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&brave_p, vec![b' '; 70_000])?;

    let (entries, _) = inspect_host_installations_with_warnings_in(&support);
    assert!(entries.iter().all(|e| !e.installed));

    fs::remove_file(&brave_p)?;
    fs::create_dir_all(&brave_p)?;
    assert!(matches!(
        unregister_browser_care_host_in(&support, &[ChromiumBrowserKind::Brave]),
        Err(DomainError::ProtectedPath { .. })
    ));
    Ok(())
}

/// 验证浏览器管家孤儿死套接字回收、过期离线主快照回退、符号链接拦截与套接字路径上限校验。
#[test]
fn browser_care_store_and_socket_orphan_reaping_and_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;

    let orphan_sock = socket_path_for_instance(&bridge, ChromiumBrowserKind::Brave, None);
    let orphan_listener = StdUnixListener::bind(&orphan_sock)?;
    drop(orphan_listener);
    assert!(orphan_sock.exists());

    let mut stale_primary = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Chrome,
        updated_epoch_secs: 1_000,
        total_tabs: 4,
        active_tabs: 1,
        pinned_tabs: 0,
        audible_tabs: 0,
        discarded_tabs: 0,
        duplicate_tabs: 1,
        inactive_tabs: 2,
        domains: vec![NativeTelemetryDomain {
            domain: "rust-lang.org".to_string(),
            tab_count: 4,
            duplicate_count: 1,
            inactive_count: 2,
            closable_count: 3,
        }],
        tabs: Vec::new(),
    };
    validate_telemetry_payload(&mut stale_primary)?;
    write_snapshot_atomic(&bridge, &stale_primary)?;
    write_snapshot_atomic_for_instance(&bridge, &stale_primary, Some("99999"))?;

    let (snaps, _) = read_browser_snapshots(&bridge, 1_750_000_000, 180);
    assert!(!orphan_sock.exists());
    assert_eq!(snaps.len(), 1);
    assert!(!snaps[0].connected);
    assert!(
        !snapshot_path_for_instance(&bridge, ChromiumBrowserKind::Chrome, Some("99999")).exists()
    );

    let sym_snap = snapshot_path_for_instance(&bridge, ChromiumBrowserKind::Edge, None);
    symlink(tmp.path().join("target.json"), &sym_snap)?;
    let mut edge_payload = stale_primary.clone();
    edge_payload.browser = ChromiumBrowserKind::Edge;
    assert!(matches!(
        write_snapshot_atomic(&bridge, &edge_payload),
        Err(DomainError::ProtectedPath { .. })
    ));

    let fake_sock_file = socket_path_for_instance(&bridge, ChromiumBrowserKind::Arc, None);
    fs::write(&fake_sock_file, b"not a socket")?;
    assert!(matches!(
        claim_browser_socket_listener(&bridge, ChromiumBrowserKind::Arc),
        Err(DomainError::ProtectedPath { .. })
    ));

    let deep_dir = tmp
        .path()
        .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        .join("cccccccccccccccccccccccccccccccc");
    fs::create_dir_all(&deep_dir)?;
    assert!(matches!(
        claim_browser_socket_listener(&deep_dir, ChromiumBrowserKind::Chrome),
        Err(DomainError::InvalidArgument(_))
    ));
    Ok(())
}

/// 验证废纸篓卸载残留提议在残留全部被外部清空后自动关闭提议并确认关联告警。
#[test]
fn daemon_trash_offer_auto_dismisses_when_all_leftovers_removed()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let trash = home.join(".Trash");
    let app = trash.join("VanishDemo.app");
    let cache = home.join("Library/Caches/com.example.vanishdemo");
    fs::create_dir_all(app.join("Contents"))?;
    fs::create_dir_all(&cache)?;
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.vanishdemo</string><key>CFBundleName</key><string>VanishDemo</string></dict></plist>"#,
    )?;
    fs::write(cache.join("blob.bin"), vec![3_u8; 1024])?;

    let started = engine.start_trash_app_watcher(Some(trash), Some(home.clone()))?;
    assert!(started.is_running);
    let offer = engine
        .inspect_trashed_app_now(&app, Some(&home))?
        .ok_or("expected trash offer")?;
    assert_eq!(offer.leftover_paths.len(), 1);
    assert_eq!(engine.list_health_alerts(20, true)?.len(), 1);

    fs::remove_dir_all(&cache)?;
    assert!(engine.list_trash_app_leftover_offers(true)?.is_empty());
    assert!(engine.list_health_alerts(20, true)?.is_empty());
    assert!(!engine.stop_trash_app_watcher()?.is_running);
    Ok(())
}
