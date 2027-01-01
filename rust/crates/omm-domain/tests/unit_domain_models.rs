//! 验证 omm-domain 守护告警、存储历史、杂乱整理、深度清理、恶意软件与浏览器管家领域模型与校验逻辑。

use std::error::Error;
use std::path::Path;

use omm_domain::{
    ActivityModule, ActivityStatus, BrowserCareActionKind, BrowserCareOverview,
    ChromiumBrowserKind, CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem,
    CleanupRiskLevel, ClutterAgeBucket, ClutterFileKind, ClutterScanRequest, ClutterSizeBucket,
    DownloadItemKind, DownloadSourceKind, DuplicateRetentionPolicy, HealthAlertConfig,
    HealthAlertKind, HealthAlertSeverity, IgnoreMatchKind, IgnoreRule, IgnoreScope,
    MalwareDetectionLayer, MalwareScanMode, MalwareScanRequest, MalwareSeverity,
    MalwareWhitelistMatchKind, NewActivityEvent, ScheduleFrequency, ScheduledTaskKind,
    ScheduledTaskRule, SmartCarePreferences, infer_ignore_match_kind, is_safe_one_click_item,
    normalize_ignore_target, normalize_malware_whitelist_value, normalize_whitelist_note,
    validate_new_activity, validate_quarantine_id,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证后台健康告警枚举、配置冷却与只读计划任务调度计算的正负例及边界条件。
#[test]
fn unit_daemon_models_and_schedule_calculations() -> TestResult {
    for (raw, expected) in [
        ("low_disk_space", HealthAlertKind::LowDiskSpace),
        ("low-disk", HealthAlertKind::LowDiskSpace),
        ("trash-overflow", HealthAlertKind::TrashOverflow),
        ("memory-pressure", HealthAlertKind::SustainedMemoryPressure),
        ("hung-app", HealthAlertKind::HungApplication),
        ("malware", HealthAlertKind::RealtimeMalwareThreat),
        ("trash-leftovers", HealthAlertKind::TrashAppLeftovers),
    ] {
        let parsed = HealthAlertKind::parse_str(raw)?;
        assert_eq!(parsed, expected);
        assert_eq!(HealthAlertKind::parse_str(parsed.as_str())?, expected);
    }
    assert!(HealthAlertKind::parse_str("invalid_kind").is_err());

    assert_eq!(HealthAlertSeverity::Info.as_str(), "info");
    assert_eq!(HealthAlertSeverity::Warning.as_str(), "warning");
    assert_eq!(HealthAlertSeverity::Critical.as_str(), "critical");

    let cfg = HealthAlertConfig::default();
    assert!(cfg.enabled);
    assert_eq!(cfg.cooldown_secs(), 3_600);

    for (raw, expected) in [
        ("smart-care", ScheduledTaskKind::SmartCareSilentScan),
        ("rule-check", ScheduledTaskKind::MalwareRuleDbCheck),
    ] {
        let parsed = ScheduledTaskKind::parse_str(raw)?;
        assert_eq!(parsed, expected);
        assert_eq!(ScheduledTaskKind::parse_str(parsed.as_str())?, expected);
        assert!(!parsed.default_rule_id().is_empty());
    }
    assert!(ScheduledTaskKind::parse_str("unknown_task").is_err());

    assert_eq!(ScheduleFrequency::default(), ScheduleFrequency::Off);
    for (raw, expected) in [
        ("off", ScheduleFrequency::Off),
        ("disabled", ScheduleFrequency::Off),
        ("daily", ScheduleFrequency::Daily),
        ("weekly", ScheduleFrequency::Weekly),
        ("monthly", ScheduleFrequency::Monthly),
    ] {
        let parsed = ScheduleFrequency::parse_str(raw)?;
        assert_eq!(parsed, expected);
        assert_eq!(ScheduleFrequency::parse_str(parsed.as_str())?, expected);
    }
    assert!(ScheduleFrequency::parse_str("yearly").is_err());
    assert_eq!(ScheduleFrequency::Off.interval_secs(), None);
    assert!(ScheduleFrequency::Weekly.interval_secs().is_some());
    assert!(ScheduleFrequency::Monthly.interval_secs().is_some());

    let mut rule = ScheduledTaskRule::default_malware_rule_check();
    rule.id = "   ".to_string();
    let disabled_sanitized = rule.sanitized();
    assert_eq!(disabled_sanitized.id, rule.kind.default_rule_id());
    assert_eq!(disabled_sanitized.next_run_epoch_secs, None);
    assert_eq!(
        disabled_sanitized.compute_next_run_epoch_secs(1_700_000_000),
        None
    );
    assert!(!disabled_sanitized.is_due_at(1_700_000_000));

    rule.enabled = true;
    rule.frequency = ScheduleFrequency::Off;
    assert!(!rule.is_due_at(1_700_000_000));
    assert_eq!(rule.compute_next_run_epoch_secs(1_700_000_000), None);

    rule.frequency = ScheduleFrequency::Daily;
    rule.preferred_hour = 2;
    assert!(rule.is_due_at(1_700_000_000));
    rule.next_run_epoch_secs = Some(1_700_000_500);
    assert!(!rule.is_due_at(1_700_000_499));
    assert!(rule.is_due_at(1_700_000_500));

    rule.next_run_epoch_secs = None;
    rule.last_run_epoch_secs = Some(1_700_000_000);
    assert!(
        rule.compute_next_run_epoch_secs_local(1_700_000_000)
            .is_some()
    );
    let next_future = rule
        .compute_next_run_epoch_secs_with_tz_offset(1_700_006_400 + 3600, 0)
        .ok_or("expected next run")?;
    assert!(next_future > 1_700_006_400 + 3600);
    let next_late_ref = rule
        .compute_next_run_epoch_secs_with_tz_offset(1_700_500_000, 28_800)
        .ok_or("expected next run after late ref")?;
    assert!(next_late_ref > 1_700_500_000);
    Ok(())
}

/// 验证操作历史、跨模块忽略清单与智能养护偏好的解析、前缀规范化及输入合法性校验。
#[test]
fn unit_storage_activity_and_ignore_rule_models() -> TestResult {
    for module in ActivityModule::all() {
        assert_eq!(ActivityModule::from_id(module.id()), Some(module));
    }
    assert_eq!(ActivityModule::from_id("unknown"), None);

    for status in [
        ActivityStatus::Succeeded,
        ActivityStatus::Partial,
        ActivityStatus::Failed,
        ActivityStatus::Cancelled,
    ] {
        assert_eq!(ActivityStatus::from_id(status.id()), Some(status));
    }
    assert_eq!(ActivityStatus::from_id("pending"), None);

    for scope in IgnoreScope::all() {
        assert_eq!(IgnoreScope::from_id(scope.id()), Some(scope));
    }
    assert_eq!(IgnoreScope::from_id("none"), None);

    for kind in [IgnoreMatchKind::PathPrefix, IgnoreMatchKind::ExactId] {
        assert_eq!(IgnoreMatchKind::from_id(kind.id()), Some(kind));
    }
    assert_eq!(IgnoreMatchKind::from_id("glob"), None);

    let exact_rule = IgnoreRule {
        id: "r1".to_string(),
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::ExactId,
        target: "com.example.keep".to_string(),
        note: None,
        created_at_epoch_secs: 1,
    };
    assert!(exact_rule.matches(IgnoreScope::Applications, "com.example.keep"));
    assert!(!exact_rule.matches(IgnoreScope::Applications, "   "));

    let private_rule = IgnoreRule {
        id: "r2".to_string(),
        scope: IgnoreScope::Cleanup,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: "/private/tmp/omm-keep".to_string(),
        note: None,
        created_at_epoch_secs: 1,
    };
    assert!(private_rule.matches(IgnoreScope::Cleanup, "/tmp/omm-keep/sub"));

    let root_rule = IgnoreRule {
        target: "/".to_string(),
        ..private_rule.clone()
    };
    assert!(!root_rule.matches(IgnoreScope::Cleanup, "/tmp/anything"));

    let rel_rule = IgnoreRule {
        target: "relative/dir/".to_string(),
        ..private_rule
    };
    assert!(rel_rule.matches(IgnoreScope::Cleanup, "relative/dir/child"));
    Ok(())
}

/// 验证忽略目标规范化、新活动记录字段校验、匹配方式推断与智能养护默认偏好。
#[test]
fn unit_storage_validators_and_smart_care_preferences() -> TestResult {
    assert_eq!(
        normalize_ignore_target(IgnoreMatchKind::ExactId, "  id.keep  ")?,
        "id.keep"
    );
    assert!(normalize_ignore_target(IgnoreMatchKind::ExactId, &"a".repeat(4097)).is_err());

    let valid_act = NewActivityEvent {
        module: ActivityModule::Cleanup,
        action: "trash_items".to_string(),
        title: "Cleaned caches".to_string(),
        detail: None,
        reclaimed_bytes: 1024,
        item_count: 2,
        status: ActivityStatus::Succeeded,
    };
    assert!(validate_new_activity(&valid_act).is_ok());
    assert!(
        validate_new_activity(&NewActivityEvent {
            action: " ".to_string(),
            ..valid_act.clone()
        })
        .is_err()
    );
    assert!(
        validate_new_activity(&NewActivityEvent {
            title: "bad\0title".to_string(),
            ..valid_act.clone()
        })
        .is_err()
    );
    assert!(
        validate_new_activity(&NewActivityEvent {
            action: "x".repeat(513),
            ..valid_act
        })
        .is_err()
    );

    assert_eq!(
        infer_ignore_match_kind("/Users/a/b"),
        IgnoreMatchKind::PathPrefix
    );
    assert_eq!(infer_ignore_match_kind("~"), IgnoreMatchKind::PathPrefix);
    assert_eq!(
        infer_ignore_match_kind("~/Downloads"),
        IgnoreMatchKind::PathPrefix
    );
    assert_eq!(
        infer_ignore_match_kind("com.example.app"),
        IgnoreMatchKind::ExactId
    );

    let prefs = SmartCarePreferences::default();
    assert!(prefs.include_cleanup && !prefs.deep_scan_enabled);
    Ok(())
}

/// 验证杂乱整理、深度清理安全一键判定、恶意软件与浏览器管家枚举及校验边界。
#[test]
fn unit_clutter_cleanup_malware_and_browser_care_models() -> TestResult {
    for p in DuplicateRetentionPolicy::all() {
        assert!(!p.display_name().is_empty());
    }
    for src in [
        DownloadSourceKind::Safari,
        DownloadSourceKind::Chrome,
        DownloadSourceKind::Arc,
        DownloadSourceKind::Edge,
        DownloadSourceKind::Firefox,
        DownloadSourceKind::Slack,
        DownloadSourceKind::WeChat,
        DownloadSourceKind::Mail,
        DownloadSourceKind::AirDrop,
        DownloadSourceKind::AppStoreOrInstaller,
        DownloadSourceKind::DirectOrUnknown,
    ] {
        assert!(!src.id().is_empty() && !src.display_name().is_empty());
    }
    for kind in [
        DownloadItemKind::Installer,
        DownloadItemKind::Archive,
        DownloadItemKind::Document,
        DownloadItemKind::Media,
        DownloadItemKind::Other,
    ] {
        assert!(!kind.id().is_empty() && !kind.display_name().is_empty());
    }
    assert_eq!(ClutterSizeBucket::Over100MB.min_bytes(), 100_000_000);
    assert_eq!(ClutterSizeBucket::Over500MB.min_bytes(), 500_000_000);
    assert_eq!(ClutterSizeBucket::Over1GB.min_bytes(), 1_000_000_000);
    assert_eq!(ClutterAgeBucket::Over1Month.min_days(), 30);
    assert_eq!(ClutterAgeBucket::Over6Months.min_days(), 180);
    assert_eq!(ClutterAgeBucket::Over1Year.min_days(), 365);
    for (ext, expected) in [
        (".MP4", ClutterFileKind::Video),
        ("flac", ClutterFileKind::Audio),
        ("heic", ClutterFileKind::Image),
        ("tar", ClutterFileKind::Archive),
        ("epub", ClutterFileKind::Document),
        ("iso", ClutterFileKind::DiskImage),
        ("bin", ClutterFileKind::Other),
    ] {
        assert_eq!(ClutterFileKind::from_extension(ext), expected);
        assert!(!expected.id().is_empty() && !expected.display_name().is_empty());
    }
    assert!(ClutterScanRequest::default().include_downloads);
    Ok(())
}

/// 验证深度清理分类枚举、忽略路径归一化与安全一键清理护栏边界。
#[test]
fn unit_cleanup_category_ignore_and_one_click_safety() -> TestResult {
    for cat in CleanupCategory::all() {
        assert!(!cat.id().is_empty() && !cat.display_name().is_empty());
    }
    let mut cfg = CleanupConfig::default();
    assert!(cfg.is_category_enabled(CleanupCategory::DuplicateFiles));
    cfg.ignored_paths.push("  ".to_string());
    cfg.ignored_paths.push("docker:img1".to_string());
    cfg.ignored_paths.push("/private/tmp/ignored".to_string());
    assert!(!cfg.is_ignored("   "));
    assert!(cfg.is_ignored("docker:img1"));
    assert!(cfg.is_ignored("/tmp/ignored/file"));

    let tmp = tempfile::tempdir_in("/tmp")?;
    let safe_path = tmp.path().join("cache.tmp");
    let base_item = CleanupItem {
        id: "i1".to_string(),
        category: CleanupCategory::DevToolCaches,
        subcategory: "npm".to_string(),
        title: "Cache".to_string(),
        target_path: safe_path.to_string_lossy().to_string(),
        resource_id: "r1".to_string(),
        size_bytes: 100,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: true,
        reason: "ok".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![],
    };
    assert!(is_safe_one_click_item(&base_item));
    assert!(!is_safe_one_click_item(&CleanupItem {
        is_group_primary: true,
        ..base_item.clone()
    }));
    assert!(!is_safe_one_click_item(&CleanupItem {
        target_path: " ".to_string(),
        ..base_item.clone()
    }));
    assert!(!is_safe_one_click_item(&CleanupItem {
        target_path: "rel/path".to_string(),
        ..base_item.clone()
    }));
    assert!(!is_safe_one_click_item(&CleanupItem {
        target_path: "/tmp/../etc".to_string(),
        ..base_item.clone()
    }));
    assert!(!is_safe_one_click_item(&CleanupItem {
        target_path: "/System/Library/x".to_string(),
        ..base_item
    }));
    Ok(())
}

/// 验证恶意软件枚举、白名单规范化、备注清理与浏览器管家领域模型边界。
#[test]
fn unit_malware_and_browser_care_domain_models() -> TestResult {
    assert_eq!(MalwareScanMode::Quick.id(), "quick");
    assert_eq!(MalwareScanMode::Balanced.id(), "balanced");
    assert_eq!(MalwareScanMode::Deep.id(), "deep");
    assert!(MalwareScanRequest::default().include_default_targets);
    for sev in [
        MalwareSeverity::Critical,
        MalwareSeverity::High,
        MalwareSeverity::Medium,
        MalwareSeverity::Low,
    ] {
        assert_eq!(MalwareSeverity::from_id(sev.id())?, sev);
    }
    assert!(MalwareSeverity::from_id("none").is_err());
    for layer in [
        MalwareDetectionLayer::YaraRule,
        MalwareDetectionLayer::Sha256Hash,
        MalwareDetectionLayer::HeuristicPersistence,
        MalwareDetectionLayer::HeuristicScript,
        MalwareDetectionLayer::ArchiveMember,
    ] {
        assert!(!layer.id().is_empty());
    }
    for mk in [
        MalwareWhitelistMatchKind::Sha256,
        MalwareWhitelistMatchKind::CanonicalPath,
    ] {
        assert_eq!(MalwareWhitelistMatchKind::from_id(mk.id())?, mk);
    }
    assert!(MalwareWhitelistMatchKind::from_id("path").is_ok());
    assert!(MalwareWhitelistMatchKind::from_id("other").is_err());
    assert!(
        normalize_malware_whitelist_value(MalwareWhitelistMatchKind::Sha256, &"a".repeat(64))
            .is_ok()
    );
    assert!(validate_quarantine_id(" padded ").is_err());
    assert_eq!(normalize_whitelist_note(None), None);
    assert_eq!(normalize_whitelist_note(Some("\n\t".to_string())), None);
    assert_eq!(
        normalize_whitelist_note(Some(format!("ok\x07{}", "z".repeat(300)))).map(|s| s.len()),
        Some(256)
    );

    for browser in ChromiumBrowserKind::all() {
        assert_eq!(ChromiumBrowserKind::from_id(browser.id()), Some(browser));
        assert!(!browser.display_name().is_empty());
        assert!(!browser.native_messaging_relative_dir().is_empty());
    }
    assert_eq!(
        ChromiumBrowserKind::from_id("google-chrome"),
        Some(ChromiumBrowserKind::Chrome)
    );
    assert_eq!(ChromiumBrowserKind::from_id("safari"), None);
    for action in [
        BrowserCareActionKind::CloseDuplicates,
        BrowserCareActionKind::DiscardInactive,
        BrowserCareActionKind::CloseDomainTabs,
    ] {
        assert_eq!(
            BrowserCareActionKind::from_opcode(action.opcode()),
            Some(action)
        );
    }
    assert_eq!(
        BrowserCareActionKind::from_opcode("close-domain"),
        Some(BrowserCareActionKind::CloseDomainTabs)
    );
    assert_eq!(BrowserCareActionKind::from_opcode("unknown"), None);
    assert_eq!(BrowserCareOverview::default().connected_browser_count, 0);
    let _ = Path::new("/tmp");
    Ok(())
}
