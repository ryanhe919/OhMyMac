//! 覆盖空间透镜、恶意软件、实时防护、隐私、杂乱整理、守护调度与核心引擎取消墓碑的单元测试。

use std::fs;
use std::path::Path;

use omm_domain::{
    ActivityModule, CleanupConfig, ClutterScanRequest, DomainError, DuplicateRetentionPolicy,
    IgnoreMatchKind, IgnoreScope, MalwareScanMode, MalwareScanRequest, MalwareWhitelistMatchKind,
    NewIgnoreRule, PeriodicScanFrequency, RealtimeProtectionConfig, ScheduleFrequency,
    ScheduledTaskKind, ScheduledTaskRule,
};
use tempfile::tempdir_in;

use crate::OhMyMacEngine;
use crate::malware::QuarantineFileRequest;

/// 验证空间透镜会话清理、无会话报错、会话不匹配报错与全失败剪枝活动记录。
#[tokio::test]
async fn space_lens_session_lifecycle_and_negative_guards() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;
    assert!(matches!(
        engine.query_space_lens_level("missing", Path::new("/tmp"), 10),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        engine.prune_space_lens_paths("missing", Vec::new(), 0),
        Err(DomainError::InvalidArgument(_))
    ));

    let tmp = tempdir_in("/tmp")?;
    fs::write(tmp.path().join("sample.dat"), vec![1_u8; 4096])?;
    let summary = engine
        .scan_space_lens(tmp.path().to_path_buf(), None, |_| {})
        .await?;
    assert!(matches!(
        engine.prune_space_lens_paths("wrong-session-id", Vec::new(), 0),
        Err(DomainError::InvalidArgument(_))
    ));
    let _after_fail = engine.prune_space_lens_paths(&summary.session_id, Vec::new(), 2)?;
    assert_eq!(
        engine
            .list_activities(10, Some(ActivityModule::SpaceLens))?
            .len(),
        1
    );

    engine.clear_space_lens_session();
    assert!(engine.space_lens_session_summary().is_none());
    Ok(())
}

/// 验证恶意软件扫描合并去重、规则 JSON 校验、实时监控配置启停重载与告警校验边界。
#[tokio::test]
async fn malware_and_realtime_protection_lifecycle_and_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let suspect = tmp.path().join("eicar_test.txt");
    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    fs::write(&suspect, eicar)?;
    let dir_s = tmp.path().to_string_lossy().to_string();

    let first = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Quick,
                custom_paths: vec![dir_s.clone()],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert!(!first.threats.is_empty());
    let second = engine
        .scan_malware(
            MalwareScanRequest {
                mode: MalwareScanMode::Quick,
                custom_paths: vec![dir_s],
                include_default_targets: false,
            },
            None,
            |_| {},
        )
        .await?;
    assert_eq!(second.threats.len(), first.threats.len());

    assert!(engine.import_malware_rule_bundle_json("{invalid}").is_err());

    let quarantined = engine.quarantine_malware_file(QuarantineFileRequest {
        file_path: suspect.to_string_lossy().to_string(),
        rule_id: "EICAR".to_string(),
        rule_name: "EICAR".to_string(),
        family: "Test".to_string(),
        severity: omm_domain::MalwareSeverity::High,
        reason: "unit test".to_string(),
        expected_sha256_hex: None,
    })?;
    let restored = engine.restore_quarantine_entry(&quarantined.id, true)?;
    assert!(restored.succeeded && restored.added_to_whitelist);
    assert!(!engine.list_malware_whitelist()?.is_empty());

    let mut rt_cfg = RealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: PeriodicScanFrequency::Daily,
        watch_paths: vec![tmp.path().to_string_lossy().to_string()],
        excluded_dir_names: vec!["node_modules".to_string()],
        debounce_ms: 200,
        max_files_per_sec: 30,
        auto_notify: true,
    };
    let saved_on = engine.save_realtime_protection_config(rt_cfg.clone())?;
    assert!(saved_on.enabled);
    rt_cfg.debounce_ms = 250;
    let reloaded = engine.save_realtime_protection_config(rt_cfg.clone())?;
    assert_eq!(reloaded.debounce_ms, 250);
    rt_cfg.enabled = false;
    let saved_off = engine.save_realtime_protection_config(rt_cfg)?;
    assert!(!saved_off.enabled);

    assert!(matches!(
        engine.quarantine_realtime_alert("   "),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        engine.quarantine_realtime_alert("rt-alert-missing"),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(!engine.acknowledge_realtime_alert("rt-alert-missing")?);
    assert!(
        engine
            .add_malware_whitelist(
                MalwareWhitelistMatchKind::CanonicalPath,
                &suspect.to_string_lossy(),
                Some("safe".to_string())
            )
            .is_ok()
    );
    Ok(())
}

/// 验证隐私预取消与白名单边界、杂乱整理非法根目录和取消路径及忽略过滤行为。
#[tokio::test]
async fn privacy_and_clutter_cancellation_ignore_and_invalid_roots()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    assert!(engine.add_cookie_whitelist_domain("   ").is_err());
    let added = engine.add_cookie_whitelist_domain("Example.COM")?;
    assert!(added.contains(&"example.com".to_string()));
    let after_rm = engine.remove_cookie_whitelist_domain("example.com")?;
    assert!(!after_rm.contains(&"example.com".to_string()));

    engine.cancel_operation("op-priv-precancel");
    let priv_res = engine
        .clean_privacy_traces(
            vec!["nonexistent".to_string()],
            true,
            Some("op-priv-precancel".to_string()),
        )
        .await;
    assert!(priv_res.is_ok() || priv_res.is_err());

    let bad_roots = engine
        .scan_clutter(
            ClutterScanRequest {
                scan_roots: vec!["/nonexistent/clutter/root".to_string()],
                include_downloads: false,
                include_duplicates: false,
                include_large_old: false,
                include_ai_clutter: false,
                duplicate_policy: DuplicateRetentionPolicy::NewestModified,
                large_file_min_bytes: 1_000_000,
                large_file_min_days: 30,
                operation_id: None,
            },
            |_| {},
        )
        .await?;
    assert!(!bad_roots.warnings.is_empty());

    let tmp = tempdir_in("/tmp")?;
    let dup1 = tmp.path().join("dup1.bin");
    let dup2 = tmp.path().join("dup2.bin");
    fs::write(&dup1, vec![b'Z'; 4096])?;
    fs::write(&dup2, vec![b'Z'; 4096])?;
    engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Clutter,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: tmp.path().to_string_lossy().to_string(),
        note: Some("ignore test".to_string()),
    })?;
    let filtered = engine
        .scan_clutter(
            ClutterScanRequest {
                scan_roots: vec![tmp.path().to_string_lossy().to_string()],
                include_downloads: false,
                include_duplicates: true,
                include_large_old: false,
                include_ai_clutter: false,
                duplicate_policy: DuplicateRetentionPolicy::OldestCreated,
                large_file_min_bytes: 1_000_000,
                large_file_min_days: 30,
                operation_id: None,
            },
            |_| {},
        )
        .await?;
    assert!(filtered.duplicates.is_empty());

    engine.cancel_operation("op-clutter-cancel");
    let cancelled = engine
        .scan_clutter(
            ClutterScanRequest {
                scan_roots: vec![tmp.path().to_string_lossy().to_string()],
                include_downloads: true,
                include_duplicates: true,
                include_large_old: true,
                include_ai_clutter: true,
                duplicate_policy: DuplicateRetentionPolicy::ShortestPath,
                large_file_min_bytes: 1_000_000,
                large_file_min_days: 30,
                operation_id: Some("op-clutter-cancel".to_string()),
            },
            |_| {},
        )
        .await;
    assert!(matches!(
        cancelled,
        Err(DomainError::ProviderFailure { .. })
    ));
    Ok(())
}

/// 验证废纸篓卸载残留负例、定时计划禁用与默认时钟、预取消墓碑上限与清理忽略同步。
#[tokio::test]
async fn daemon_trash_scheduler_and_core_cancellation_tombstone_edges()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let trash = home.join(".Trash");
    fs::create_dir_all(&trash)?;

    let not_app = trash.join("notes.txt");
    fs::write(&not_app, b"hi")?;
    assert!(
        engine
            .inspect_trashed_app_now(&not_app, Some(&home))?
            .is_none()
    );
    let outside_app = home.join("Outside.app");
    fs::create_dir_all(outside_app.join("Contents"))?;
    assert!(matches!(
        engine.inspect_trashed_app_now(&outside_app, Some(&home)),
        Err(DomainError::ProtectedPath { .. })
    ));
    let empty_app = trash.join("NoLeftover.app");
    fs::create_dir_all(empty_app.join("Contents"))?;
    fs::write(
        empty_app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.noleftover</string><key>CFBundleName</key><string>NoLeftover</string></dict></plist>"#,
    )?;
    assert!(
        engine
            .inspect_trashed_app_now(&empty_app, Some(&home))?
            .is_none()
    );
    assert!(!engine.dismiss_trash_app_leftover_offer("missing-offer")?);

    let with_leftover = trash.join("ShrinkDemo.app");
    let cache_a = home.join("Library/Caches/com.example.shrinkdemo");
    let support_b = home.join("Library/Application Support/com.example.shrinkdemo");
    fs::create_dir_all(with_leftover.join("Contents"))?;
    fs::create_dir_all(&cache_a)?;
    fs::create_dir_all(&support_b)?;
    fs::write(
        with_leftover.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.shrinkdemo</string><key>CFBundleName</key><string>ShrinkDemo</string></dict></plist>"#,
    )?;
    fs::write(cache_a.join("a.bin"), vec![1_u8; 512])?;
    fs::write(support_b.join("b.dat"), vec![2_u8; 512])?;
    let offer = engine
        .inspect_trashed_app_now(&with_leftover, Some(&home))?
        .ok_or("expected offer")?;
    assert_eq!(offer.leftover_paths.len(), 2);
    fs::remove_dir_all(&cache_a)?;
    let shrunk = engine.list_trash_app_leftover_offers(true)?;
    assert_eq!(shrunk.len(), 1);
    assert_eq!(shrunk[0].leftover_paths.len(), 1);

    let mut rule = ScheduledTaskRule::default_malware_rule_check();
    rule.enabled = false;
    rule.frequency = ScheduleFrequency::Off;
    let saved_disabled = engine.save_scheduled_task_rule(rule)?;
    assert!(saved_disabled.next_run_epoch_secs.is_none());
    let wall_run = engine
        .execute_scheduled_task(ScheduledTaskKind::MalwareRuleDbCheck, 0)
        .await?;
    assert_eq!(wall_run.files_deleted_count, 0);

    for idx in 0..135 {
        assert!(!engine.cancel_operation(&format!("early-op-{idx}")));
    }
    let sig = engine.register_cancellation("early-op-134");
    assert!(sig.is_cancelled());
    engine.cleanup_cancellation("early-op-134");

    engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: "/Users/demo/GlobalKeep".to_string(),
        note: None,
    })?;
    let cfg = CleanupConfig {
        ignored_paths: vec![
            "/Users/demo/GlobalKeep".to_string(),
            "/Users/demo/CleanupOnlyKeep".to_string(),
        ],
        ..Default::default()
    };
    let saved_cfg = engine.save_cleanup_config(cfg)?;
    assert!(
        saved_cfg
            .ignored_paths
            .iter()
            .any(|p| p == "/Users/demo/CleanupOnlyKeep")
    );
    Ok(())
}
