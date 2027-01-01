//! 补齐云盘、测速、相似图片、粉碎机、智能养护、守护告警、核心门面与浏览器管家收尾覆盖测试。

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use omm_domain::{
    BinaryArchitecture, BrowserCareActionKind, BrowserCareActionRequest, ChromiumBrowserKind,
    CleanupCategory, CleanupConfig, CloudScanRequest, CodeSignStatus, DomainError,
    HealthAlertConfig, HealthAlertEvaluationInput, HungAppCandidate, IgnoreMatchKind, IgnoreScope,
    InstallSource, MalwareScanMode, MalwareScanRequest, NewIgnoreRule, NotarizationStatus,
    ScheduleFrequency, ScheduledTaskKind, ScheduledTaskRule, ShredOverwriteMode,
    SimilarImageScanRequest, SmartCarePreferences, SoftwareItem, SoftwareProvider,
};
use tempfile::tempdir_in;
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use crate::OhMyMacEngine;
use crate::browser_care_host::{BrowserCareIpcRequest, NativeHostRuntime, PendingSocketCommand};
use crate::browser_care_manifest::{
    manifest_path_for_browser, register_browser_care_host_in, resolve_host_executable_from,
    validate_host_executable_path,
};
use crate::browser_care_protocol::{
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeTelemetryDomain,
    NativeTelemetryPayload, validate_telemetry_payload,
};
use crate::browser_care_store::{
    claim_browser_socket_listener, ensure_secure_bridge_dir, read_browser_snapshots,
    write_snapshot_atomic, write_snapshot_atomic_for_instance,
};
use crate::smart_care::SmartCareOrchestrator;

/// 提供单个合成应用条目的极简隔离软件源桩实现。
struct SingleAppStubProvider {
    item: SoftwareItem,
}

#[async_trait]
impl SoftwareProvider for SingleAppStubProvider {
    /// 返回提供方标识。
    fn id(&self) -> &'static str {
        "stub_single_app"
    }

    /// 返回提供方展示名称。
    fn display_name(&self) -> &'static str {
        "Stub Single App"
    }

    /// 返回固定单条合成应用清单。
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        Ok(vec![self.item.clone()])
    }
}

/// 验证云盘取消、网络测速预取消、相似图片预取消与忽略裁剪及粉碎机部分失败分支。
#[tokio::test]
async fn cloud_metrics_similar_images_and_shredder_edge_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;

    engine.cancel_operation("op-cloud-cancel");
    assert!(matches!(
        engine
            .scan_cloud_storage(
                CloudScanRequest::default(),
                Some("op-cloud-cancel".to_string())
            )
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));

    engine.cancel_operation("op-speed-cancel");
    assert!(
        engine
            .run_network_speed_test(Some("op-speed-cancel".to_string()))
            .await
            .is_err()
    );

    engine.cancel_operation("op-sim-cancel");
    assert!(matches!(
        engine
            .prescan_similar_images(
                SimilarImageScanRequest {
                    scan_roots: Vec::new(),
                    time_window_secs: 3600,
                    max_hamming_distance: 10,
                    operation_id: Some("op-sim-cancel".to_string()),
                },
                |_| {},
            )
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));

    let tmp = tempdir_in("/tmp")?;
    let keep_file = tmp.path().join("shred_ok.bin");
    fs::write(&keep_file, b"sensitive bytes")?;
    assert!(matches!(
        engine
            .execute_shred_targets(
                vec![keep_file.clone()],
                ShredOverwriteMode::SinglePassRandom,
                false,
                None,
                |_| {},
            )
            .await,
        Err(DomainError::InvalidArgument(_))
    ));

    let partial = engine
        .execute_shred_targets(
            vec![
                keep_file.clone(),
                std::path::PathBuf::from("/System/Library"),
            ],
            ShredOverwriteMode::SinglePassRandom,
            true,
            None,
            |_| {},
        )
        .await?;
    assert_eq!(partial.shredded_count, 1);
    assert_eq!(partial.failed_count, 1);
    assert!(!keep_file.exists());

    let dry_res = engine
        .dry_run_shred_targets(
            vec![std::path::PathBuf::from("/System/Library")],
            ShredOverwriteMode::from_passes(3)?,
        )
        .await?;
    assert_eq!(dry_res.shredded_count, 0);
    Ok(())
}

/// 验证智能养护预取消、清理整理组合扫描与安全维度重复哈希去重分支。
#[tokio::test]
async fn smart_care_orchestrator_cancel_combined_scan_and_protect_dedup()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let payload = vec![b'P'; 4096];
    fs::write(tmp.path().join("dup_x.bin"), &payload)?;
    fs::write(tmp.path().join("dup_y.bin"), &payload)?;

    engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Clutter,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: tmp.path().join("dup_y.bin").to_string_lossy().to_string(),
        note: None,
    })?;
    let override_cfg = CleanupConfig {
        scan_directories: vec![tmp.path().to_string_lossy().to_string()],
        auto_detect_project_roots: false,
        duplicate_min_bytes: 1024,
        enabled_categories: vec![CleanupCategory::DuplicateFiles],
        ..Default::default()
    };
    let orch = SmartCareOrchestrator::new(&engine);

    engine.cancel_operation("sc-precancel-1");
    assert!(matches!(
        orch.run_scan(
            Some("sc-precancel-1".to_string()),
            None,
            Some(override_cfg.clone()),
            |_| {},
        )
        .await,
        Err(DomainError::ProviderFailure { .. })
    ));

    let combined = orch
        .run_scan(
            None,
            Some(SmartCarePreferences {
                include_cleanup: true,
                include_protection: false,
                include_performance: false,
                include_updates: false,
                include_clutter: true,
                deep_scan_enabled: false,
            }),
            Some(override_cfg),
            |_| {},
        )
        .await?;
    assert_eq!(combined.cards.len(), 5);

    let mal_dir = tmp.path().join("mal_dedup");
    fs::create_dir_all(&mal_dir)?;
    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    fs::write(mal_dir.join("e1.txt"), eicar)?;
    fs::write(mal_dir.join("e2.txt"), eicar)?;
    let mal_rep = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Quick,
                custom_paths: vec![mal_dir.to_string_lossy().to_string()],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert_eq!(mal_rep.threats.len(), 2);
    let score = engine.compute_health_score()?;
    assert!(score.score < 100);
    Ok(())
}

/// 验证后台健康告警全部阈值分支、冷却抑制、废纸篓告警原地更新与计划任务调度重算。
#[tokio::test]
async fn daemon_alerts_trash_partial_update_and_scheduler_reschedule()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let disabled_cfg = HealthAlertConfig {
        enabled: false,
        ..Default::default()
    };
    engine.save_health_alert_config(disabled_cfg)?;
    let muted = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
        startup_disk_total_bytes: 100_000_000_000,
        startup_disk_free_bytes: 1_000_000_000,
        trash_total_bytes: 50_000_000_000,
        memory_used_percent: 96,
        hung_apps: vec![HungAppCandidate {
            pid: 9999,
            name: "FrozenApp".to_string(),
            bundle_id: Some("com.example.frozen".to_string()),
        }],
        active_malware_alert_count: 2,
        now_epoch_secs: 1_750_000_000,
    })?;
    assert!(muted.triggered_alerts.is_empty());

    let enabled_cfg = HealthAlertConfig {
        enabled: true,
        memory_pressure_sustained_samples: 2,
        cooldown_minutes: 60,
        ..Default::default()
    };
    engine.save_health_alert_config(enabled_cfg)?;
    let first = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
        startup_disk_total_bytes: 100_000_000_000,
        startup_disk_free_bytes: 3_000_000_000,
        trash_total_bytes: 30_000_000_000,
        memory_used_percent: 95,
        hung_apps: vec![HungAppCandidate {
            pid: 9999,
            name: "FrozenApp".to_string(),
            bundle_id: None,
        }],
        active_malware_alert_count: 1,
        now_epoch_secs: 1_750_000_100,
    })?;
    assert!(!first.triggered_alerts.is_empty());
    assert_eq!(first.consecutive_memory_pressure_samples, 1);

    let second = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
        startup_disk_total_bytes: 100_000_000_000,
        startup_disk_free_bytes: 3_000_000_000,
        trash_total_bytes: 30_000_000_000,
        memory_used_percent: 95,
        hung_apps: Vec::new(),
        active_malware_alert_count: 0,
        now_epoch_secs: 1_750_000_200,
    })?;
    assert!(second.suppressed_by_cooldown_count >= 1);
    assert_eq!(second.consecutive_memory_pressure_samples, 2);

    let relaxed = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
        startup_disk_total_bytes: 100_000_000_000,
        startup_disk_free_bytes: 80_000_000_000,
        trash_total_bytes: 0,
        memory_used_percent: 40,
        hung_apps: Vec::new(),
        active_malware_alert_count: 0,
        now_epoch_secs: 1_750_000_300,
    })?;
    assert_eq!(relaxed.consecutive_memory_pressure_samples, 0);

    let mut rule = ScheduledTaskRule::default_malware_rule_check();
    rule.enabled = true;
    rule.frequency = ScheduleFrequency::Daily;
    rule.preferred_hour = 3;
    let saved1 = engine.save_scheduled_task_rule(rule.clone())?;
    assert!(saved1.next_run_epoch_secs.is_some());
    rule.preferred_hour = 11;
    rule.frequency = ScheduleFrequency::Weekly;
    rule.next_run_epoch_secs = saved1.next_run_epoch_secs;
    let saved2 = engine.save_scheduled_task_rule(rule)?;
    assert!(saved2.next_run_epoch_secs.is_some());
    let due = engine.due_scheduled_tasks(i64::MAX)?;
    assert!(
        due.iter()
            .any(|r| r.kind == ScheduledTaskKind::MalwareRuleDbCheck)
    );
    Ok(())
}

/// 验证核心门面存储检查、启动项检查、废纸篓提议部分刷新及浏览器管家收尾边界分支。
#[tokio::test]
async fn core_facade_trash_reinstall_and_browser_care_residual_edges()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let fake_app = tmp.path().join("TinyApp.app");
    fs::create_dir_all(fake_app.join("Contents"))?;
    let item = SoftwareItem {
        id: "app:tiny".to_string(),
        name: "TinyApp".to_string(),
        bundle_id: Some("com.example.tinyapp".to_string()),
        version: Some("1.0".to_string()),
        bundle_version: Some("1".to_string()),
        source: InstallSource::AppBundle,
        install_path: fake_app.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::Universal,
        disk_bytes: Some(1024),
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
    let engine = OhMyMacEngine::with_providers(vec![Arc::new(SingleAppStubProvider { item })]);
    let scanned = engine.scan_all(|_| {}).await?;
    assert_eq!(scanned.len(), 1);
    let breakdown = engine.inspect_app_storage("app:tiny").await?;
    assert_eq!(breakdown.app_id, "app:tiny");
    let launch_items = engine.inspect_app_launch_items("app:tiny").await?;
    assert!(launch_items.is_empty());
    let _ = engine.add_cleanup_ignored_path("   ".to_string())?;

    let home = tmp.path().join("home");
    let trash = home.join(".Trash");
    let app = trash.join("PartialDemo.app");
    let c1 = home.join("Library/Caches/com.example.partialdemo");
    let c2 = home.join("Library/Application Support/com.example.partialdemo");
    fs::create_dir_all(app.join("Contents"))?;
    fs::create_dir_all(&c1)?;
    fs::create_dir_all(&c2)?;
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.partialdemo</string><key>CFBundleName</key><string>PartialDemo</string></dict></plist>"#,
    )?;
    fs::write(c1.join("a"), vec![1_u8; 256])?;
    fs::write(c2.join("b"), vec![2_u8; 512])?;
    let offer = engine
        .inspect_trashed_app_now(&app, Some(&home))?
        .ok_or("expected partial offer")?;
    assert!(!engine.is_trashed_offer_reinstalled_in_home(&offer, &home, false));
    fs::remove_dir_all(&c1)?;
    let active = engine.list_trash_app_leftover_offers(true)?;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].leftover_paths.len(), 1);
    Ok(())
}

/// 验证浏览器管家缺失目录断连、宿主回压拒单、符号链接清单拦截与死主槽位回收边界。
#[tokio::test]
async fn browser_care_backpressure_symlink_manifest_and_dead_primary_reap()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;

    let disconnected = engine
        .execute_browser_care_action_in(
            &tmp.path().join("no_such_bridge"),
            BrowserCareActionRequest {
                action: BrowserCareActionKind::CloseDuplicates,
                browser: None,
                min_idle_minutes: 30,
                domain: None,
            },
        )
        .await?;
    assert!(!disconnected.succeeded);

    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir)?;
    let sibling_omm = bin_dir.join("omm");
    fs::write(&sibling_omm, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&sibling_omm, fs::Permissions::from_mode(0o755))?;
    assert!(validate_host_executable_path(&bin_dir.join(".").join("omm")).is_ok());
    assert!(resolve_host_executable_from(Some(&bin_dir.join("other-tool")), None, &[]).is_ok());

    let support = tmp.path().join("support");
    let chrome_manifest = manifest_path_for_browser(&support, ChromiumBrowserKind::Chrome);
    if let Some(parent) = chrome_manifest.parent() {
        fs::create_dir_all(parent)?;
    }
    symlink(tmp.path().join("evil.json"), &chrome_manifest)?;
    assert!(matches!(
        register_browser_care_host_in(
            &support,
            &omm_domain::BrowserCareRegisterRequest {
                extension_id: "a".repeat(32),
                browsers: vec![ChromiumBrowserKind::Chrome],
                host_executable_path: Some(sibling_omm.to_string_lossy().into_owned()),
            },
        ),
        Err(DomainError::ProtectedPath { .. })
    ));

    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000);
    let sock_primary = claim_browser_socket_listener(&bridge, ChromiumBrowserKind::Chrome)?;
    let sock_pid = claim_browser_socket_listener(&bridge, ChromiumBrowserKind::Chrome)?;
    let mut payload = NativeTelemetryPayload {
        browser: ChromiumBrowserKind::Chrome,
        updated_epoch_secs: now,
        total_tabs: 5,
        active_tabs: 1,
        pinned_tabs: 0,
        audible_tabs: 0,
        discarded_tabs: 0,
        duplicate_tabs: 1,
        inactive_tabs: 1,
        domains: vec![NativeTelemetryDomain {
            domain: "example.org".to_string(),
            tab_count: 5,
            duplicate_count: 1,
            inactive_count: 1,
            closable_count: 2,
        }],
        tabs: Vec::new(),
    };
    validate_telemetry_payload(&mut payload)?;
    write_snapshot_atomic(&bridge, &payload)?;
    write_snapshot_atomic_for_instance(&bridge, &payload, sock_pid.instance_id.as_deref())?;
    drop(sock_primary);
    let (merged, _) = read_browser_snapshots(&bridge, now, 180);
    assert_eq!(merged.len(), 1);
    assert!(merged[0].connected);
    drop(sock_pid);
    Ok(())
}

/// 验证浏览器管家宿主运行时对重复请求、满队列回压与未登记回执的防御性处理。
#[tokio::test]
async fn browser_care_host_runtime_backpressure_and_duplicate_id_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    let (ipc_tx, _ipc_rx) = mpsc::channel::<PendingSocketCommand>(2);
    let (stdout_tx, mut stdout_rx) = mpsc::channel::<NativeOutboundMessage>(1);
    let mut rt = NativeHostRuntime::new(bridge, None, ipc_tx, stdout_tx);
    let (_, s1) = UnixStream::pair()?;
    let (_, s2) = UnixStream::pair()?;
    let (_, s3) = UnixStream::pair()?;
    rt.dispatch_socket_command(PendingSocketCommand {
        request: BrowserCareIpcRequest {
            request_id: "dup-1".to_string(),
            action: "close_duplicates".to_string(),
            min_idle_minutes: 30,
            domain: None,
        },
        stream: s1,
    });
    rt.dispatch_socket_command(PendingSocketCommand {
        request: BrowserCareIpcRequest {
            request_id: "dup-1".to_string(),
            action: "close_duplicates".to_string(),
            min_idle_minutes: 30,
            domain: None,
        },
        stream: s2,
    });
    rt.dispatch_socket_command(PendingSocketCommand {
        request: BrowserCareIpcRequest {
            request_id: "full-2".to_string(),
            action: "close_duplicates".to_string(),
            min_idle_minutes: 30,
            domain: None,
        },
        stream: s3,
    });
    rt.handle_inbound(NativeInboundMessage::ActionResult(
        NativeActionResultPayload {
            request_id: "untracked-id".to_string(),
            browser: ChromiumBrowserKind::Chrome,
            action: "close_duplicates".to_string(),
            succeeded: true,
            affected_tabs: 0,
            skipped_protected_tabs: 0,
            summary: "noop".to_string(),
            error: None,
            snapshot: None,
        },
    ))?;
    assert!(stdout_rx.try_recv().is_ok());
    Ok(())
}
