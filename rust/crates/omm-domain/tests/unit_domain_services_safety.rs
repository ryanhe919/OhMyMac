//! 验证 omm-domain 实时防护、隐私、智能养护、邮箱、扩展、云盘、软件、版本与安全护栏领域逻辑。

use std::cmp::Ordering;
use std::error::Error;
use std::path::Path;

use omm_domain::{
    ArtifactCategory, BinaryArchitecture, BrowserKind, CloudProviderKind, CloudScanRequest,
    CodeSignStatus, ExtensionCategory, ExtensionScope, HealthGrade, IncrementalScanRequest,
    MacOsSafetyGuard, MailCategory, MailProviderPresetKind, MailScanConfig, NotarizationStatus,
    PeriodicScanFrequency, PrivacyCategory, RealtimeAlertSource, RealtimeProtectionConfig,
    RealtimeProtectionStatus, RecommendationPriority, RemoteCloudProvider, RemoteCloudScanConfig,
    SafetyGuard, ShredOverwriteMode, SimilarImageScanRequest, SmartCareDimension,
    SmartCareDimensionStatus, compare_versions, cookie_host_matches_whitelist,
    expand_leading_tilde, is_protected_ai_user_data_path, is_protected_ai_user_data_path_in,
    is_protected_ai_user_dir, is_reserved_macos_volume_name, lexical_normalize_lower,
    normalize_cookie_domain, normalize_reconcile_path, validate_excluded_dir_name,
    validate_watch_path,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证实时防护配置、隐私类别与域名校验、智能养护与邮箱领域模型全部枚举与边界。
#[test]
fn unit_realtime_privacy_smart_care_and_mail_domain_models() -> TestResult {
    for freq in [
        PeriodicScanFrequency::Off,
        PeriodicScanFrequency::Every6Hours,
        PeriodicScanFrequency::Daily,
        PeriodicScanFrequency::Weekly,
    ] {
        assert_eq!(PeriodicScanFrequency::from_id(freq.id())?, freq);
    }
    assert_eq!(
        PeriodicScanFrequency::from_id("disabled")?,
        PeriodicScanFrequency::Off
    );
    assert_eq!(
        PeriodicScanFrequency::from_id("24h")?,
        PeriodicScanFrequency::Daily
    );
    assert_eq!(
        PeriodicScanFrequency::from_id("7d")?,
        PeriodicScanFrequency::Weekly
    );

    for src in [
        RealtimeAlertSource::FSEventsRealtime,
        RealtimeAlertSource::PeriodicIncremental,
    ] {
        assert_eq!(RealtimeAlertSource::from_id(src.id())?, src);
    }
    assert!(RealtimeAlertSource::from_id("invalid").is_err());
    assert!(!RealtimeProtectionStatus::default().is_running);
    assert!(IncrementalScanRequest::default().include_default_targets);

    assert!(validate_watch_path("").is_err());
    assert!(validate_watch_path(&format!("/{}", "a".repeat(1025))).is_err());
    assert!(validate_watch_path("/tmp/bad\npath").is_err());
    assert!(validate_excluded_dir_name("").is_err());
    assert!(validate_excluded_dir_name(&"a".repeat(129)).is_err());
    assert!(validate_excluded_dir_name("..").is_err());
    assert!(validate_excluded_dir_name("a\\b").is_err());
    assert!(validate_excluded_dir_name("bad\x01dir").is_err());

    let lossy = RealtimeProtectionConfig {
        watch_paths: vec![
            "/tmp/ok_dir".to_string(),
            "/tmp/ok_dir".to_string(),
            "relative/bad".to_string(),
        ],
        excluded_dir_names: vec![
            "node_modules".to_string(),
            "NODE_MODULES".to_string(),
            "bad/dir".to_string(),
        ],
        ..Default::default()
    }
    .sanitize_lossy();
    assert_eq!(lossy.watch_paths, vec!["/tmp/ok_dir".to_string()]);
    assert_eq!(lossy.excluded_dir_names, vec!["node_modules".to_string()]);
    Ok(())
}

/// 验证隐私痕迹分类、Cookie 域名边界、智能养护评级与邮箱预设领域模型。
#[test]
fn unit_privacy_smart_care_and_mail_domain_models() {
    for cat in [
        PrivacyCategory::BrowserHistory,
        PrivacyCategory::BrowserDownloads,
        PrivacyCategory::BrowserSearchHistory,
        PrivacyCategory::BrowserCookies,
        PrivacyCategory::BrowserAutofill,
        PrivacyCategory::BrowserCache,
        PrivacyCategory::BrowserSession,
        PrivacyCategory::SystemRecentItems,
        PrivacyCategory::WifiHistory,
    ] {
        assert!(!cat.id().is_empty());
        let expected_browser = !matches!(
            cat,
            PrivacyCategory::SystemRecentItems | PrivacyCategory::WifiHistory
        );
        assert_eq!(cat.is_browser_category(), expected_browser);
    }
    for browser in BrowserKind::all() {
        assert!(!browser.id().is_empty() && !browser.display_name().is_empty());
    }
    assert!(normalize_cookie_domain(&format!("{}.com", "a".repeat(251))).is_err());
    assert!(normalize_cookie_domain(&format!("{}.com", "a".repeat(64))).is_err());
    assert!(normalize_cookie_domain("bad.x").is_err());
    assert!(normalize_cookie_domain("bad-.com").is_err());
    assert!(normalize_cookie_domain("example.com.").is_err());
    assert!(!cookie_host_matches_whitelist(
        "example.com",
        &[String::new(), "other.org".to_string()]
    ));

    for dim in SmartCareDimension::all() {
        assert!(!dim.id().is_empty() && !dim.target_section().is_empty());
    }
    for status in [
        SmartCareDimensionStatus::Clean,
        SmartCareDimensionStatus::Actionable,
        SmartCareDimensionStatus::PlannedSlot,
        SmartCareDimensionStatus::Skipped,
        SmartCareDimensionStatus::Unavailable,
    ] {
        assert!(!status.id().is_empty());
    }
    for grade in [
        HealthGrade::Excellent,
        HealthGrade::Good,
        HealthGrade::Fair,
        HealthGrade::NeedsAttention,
    ] {
        assert!(!grade.id().is_empty());
    }
    for prio in [
        RecommendationPriority::High,
        RecommendationPriority::Medium,
        RecommendationPriority::Low,
    ] {
        assert!(!prio.id().is_empty());
    }

    for preset in MailProviderPresetKind::all() {
        assert_eq!(MailProviderPresetKind::from_id(preset.id()), Some(preset));
        assert_eq!(MailProviderPresetKind::from_id(preset.slug()), Some(preset));
        assert!(!preset.display_name().is_empty());
    }
    assert_eq!(MailProviderPresetKind::from_id("unknown"), None);
    for cat in MailCategory::all() {
        assert!(!cat.id().is_empty() && !cat.display_name().is_empty());
    }
    assert_eq!(MailScanConfig::default().promotion_min_age_days, 30);
}

/// 验证扩展、本地与远端云盘、软件产物分类、相似图、粉碎模式及自然版本比较边界。
#[test]
fn unit_extensions_cloud_software_shredder_and_version_models() {
    for cat in ExtensionCategory::all() {
        assert_eq!(ExtensionCategory::from_id(cat.id()), Some(cat));
    }
    assert_eq!(
        ExtensionCategory::from_id("appex"),
        Some(ExtensionCategory::AppExtensionAndWidget)
    );
    assert_eq!(
        ExtensionCategory::from_id("spotlight"),
        Some(ExtensionCategory::SpotlightImporter)
    );
    assert_eq!(
        ExtensionCategory::from_id("quicklook"),
        Some(ExtensionCategory::QuickLookPlugin)
    );
    assert_eq!(
        ExtensionCategory::from_id("prefpane"),
        Some(ExtensionCategory::PreferencePane)
    );
    assert_eq!(
        ExtensionCategory::from_id("input"),
        Some(ExtensionCategory::InputMethod)
    );
    assert_eq!(
        ExtensionCategory::from_id("screensaver"),
        Some(ExtensionCategory::ScreenSaver)
    );
    assert_eq!(
        ExtensionCategory::from_id("audio"),
        Some(ExtensionCategory::AudioPlugin)
    );
    assert_eq!(
        ExtensionCategory::from_id("browser"),
        Some(ExtensionCategory::BrowserExtension)
    );
    assert_eq!(ExtensionCategory::from_id("unknown"), None);
    for scope in [
        ExtensionScope::User,
        ExtensionScope::System,
        ExtensionScope::AppleBuiltIn,
    ] {
        assert!(!scope.id().is_empty());
    }

    for provider in CloudProviderKind::all() {
        assert_eq!(CloudProviderKind::from_id(provider.id()), Some(provider));
        assert!(!provider.display_name().is_empty());
    }
    assert_eq!(
        CloudProviderKind::from_id("gdrive"),
        Some(CloudProviderKind::GoogleDrive)
    );
    assert_eq!(
        CloudProviderKind::from_id("fileprovider"),
        Some(CloudProviderKind::OtherFileProvider)
    );
    assert_eq!(CloudProviderKind::from_id("unknown"), None);
    assert!(CloudProviderKind::ICloudDrive.supports_safe_eviction());
    assert!(!CloudProviderKind::Box.supports_safe_eviction());
    assert!(CloudScanRequest::default().include_dataless);

    for remote in RemoteCloudProvider::all() {
        assert_eq!(RemoteCloudProvider::from_id(remote.id()), Some(remote));
        assert_eq!(RemoteCloudProvider::from_id(remote.slug()), Some(remote));
        assert!(!remote.display_name().is_empty());
    }
    assert_eq!(
        RemoteCloudProvider::from_id("dbx"),
        Some(RemoteCloudProvider::Dropbox)
    );
    assert_eq!(RemoteCloudProvider::from_id("unknown"), None);
    assert_eq!(RemoteCloudScanConfig::default().stale_min_age_days, 180);
}

/// 验证软件产物分类安全标签、相似图默认请求、粉碎模式标识及自然版本全序边界。
#[test]
fn unit_software_shredder_similar_images_and_version_models() {
    for cat in [
        ArtifactCategory::AppBinary,
        ArtifactCategory::Cache,
        ArtifactCategory::Logs,
        ArtifactCategory::UserData,
        ArtifactCategory::Preferences,
        ArtifactCategory::Container,
        ArtifactCategory::GroupContainer,
        ArtifactCategory::LaunchAgent,
        ArtifactCategory::PrivilegedHelper,
        ArtifactCategory::ShipItUpdater,
        ArtifactCategory::HomebrewCache,
    ] {
        assert!(!cat.display_label().is_empty());
        let expected_safe = matches!(
            cat,
            ArtifactCategory::Cache
                | ArtifactCategory::Logs
                | ArtifactCategory::ShipItUpdater
                | ArtifactCategory::HomebrewCache
        );
        assert_eq!(cat.is_safe_cache(), expected_safe);
    }
    assert_eq!(BinaryArchitecture::default(), BinaryArchitecture::Unknown);
    assert_eq!(CodeSignStatus::default(), CodeSignStatus::Unknown);
    assert_eq!(NotarizationStatus::default(), NotarizationStatus::Unknown);
    assert_eq!(SimilarImageScanRequest::default().max_hamming_distance, 12);
    assert_eq!(
        ShredOverwriteMode::SinglePassRandom.id(),
        "single_pass_random"
    );
    assert_eq!(
        ShredOverwriteMode::ThreePassRandom.id(),
        "three_pass_random"
    );

    assert_eq!(compare_versions("1.0_2", "1.0_1"), Ordering::Greater);
    assert_eq!(compare_versions("1.0", "1.0_1"), Ordering::Less);
    assert_eq!(compare_versions("1.0,2", "1.0,1"), Ordering::Greater);
    assert_eq!(compare_versions("1.0", "1.0,1"), Ordering::Less);
    assert_eq!(compare_versions("1.0-dev.1", "1.0-pre.1"), Ordering::Less);
    assert_eq!(
        compare_versions("1.0-alpha.0", "1.0-alpha.1"),
        Ordering::Less
    );
    assert_eq!(
        compare_versions("999999999999999999999999", "1.0"),
        Ordering::Less
    );
}

/// 验证路径标准化、波浪号展开、保留卷识别、扫描根校验与 AI 数据守卫边界。
#[test]
fn unit_safety_home_ai_and_scan_root_boundaries() -> TestResult {
    assert!(is_reserved_macos_volume_name("Preboot"));
    assert!(is_reserved_macos_volume_name(" macOS Base System "));
    assert!(!is_reserved_macos_volume_name("ExternalSSD"));

    assert!(!expand_leading_tilde("~").is_empty());
    assert!(expand_leading_tilde("~/Downloads").ends_with("/Downloads"));
    assert_eq!(expand_leading_tilde("/tmp/plain"), "/tmp/plain");

    assert_eq!(normalize_reconcile_path("relative/path"), "");
    assert_eq!(normalize_reconcile_path("/"), "/");
    assert_eq!(normalize_reconcile_path("/private/var"), "/var");
    assert_eq!(normalize_reconcile_path("/private/var/log/a"), "/var/log/a");
    assert_eq!(normalize_reconcile_path("/private/tmp"), "/tmp");
    assert_eq!(
        normalize_reconcile_path("/private/tmp/a/../b/./c"),
        "/tmp/b/c"
    );

    assert_eq!(lexical_normalize_lower(Path::new("")), "");
    assert_eq!(lexical_normalize_lower(Path::new("/")), "/");
    assert_eq!(lexical_normalize_lower(Path::new("A/B/../C")), "a/c");

    assert!(MacOsSafetyGuard::check_protected_path(Path::new("/System/Library")).is_err());
    assert!(MacOsSafetyGuard::requires_admin(Path::new(
        "/Library/LaunchDaemons/com.x.plist"
    )));
    assert!(!MacOsSafetyGuard::requires_admin(Path::new(
        "/tmp/non_admin_file"
    )));

    let guard = MacOsSafetyGuard;
    assert!(MacOsSafetyGuard::validate_scan_root(Path::new("/System"), &guard).is_err());
    assert!(
        MacOsSafetyGuard::validate_scan_root(Path::new("/opt/homebrew/Cellar"), &guard).is_err()
    );
    assert!(MacOsSafetyGuard::validate_scan_root(Path::new("/tmp/repo/.git"), &guard).is_err());
    assert!(
        MacOsSafetyGuard::validate_scan_root(Path::new("/Users/demo/.claude/projects"), &guard)
            .is_err()
    );
    assert!(
        MacOsSafetyGuard::validate_scan_root(Path::new("/Users/demo/.ssh/keys"), &guard).is_err()
    );
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = Path::new(&home);
        assert!(MacOsSafetyGuard::validate_scan_root(home_path, &guard).is_err());
        assert!(
            MacOsSafetyGuard::validate_scan_root(
                &home_path.join("Library/Keychains/login"),
                &guard
            )
            .is_err()
        );
    }

    let tmp = tempfile::tempdir()?;
    let canon_tmp = std::fs::canonicalize(tmp.path())?;
    assert!(MacOsSafetyGuard::validate_scan_root(&canon_tmp, &guard).is_ok());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dangling = canon_tmp.join("dangling_sys");
        symlink("/System/Library/NonexistentTarget", &dangling)?;
        assert!(guard.validate_removable(&dangling).is_err());

        let parent_link = canon_tmp.join("parent_to_etc");
        symlink("/private/etc", &parent_link)?;
        assert!(
            guard
                .validate_removable(&parent_link.join("nonexistent_child"))
                .is_err()
        );
    }

    assert!(!is_protected_ai_user_dir(Path::new("/")));
    assert!(!is_protected_ai_user_data_path(Path::new("/")));
    assert!(is_protected_ai_user_data_path_in(
        Path::new("/home/alice/work/.env.local"),
        None
    ));
    assert!(is_protected_ai_user_data_path_in(
        Path::new("/home/alice/work/model.sqlite"),
        None
    ));
    assert!(is_protected_ai_user_data_path_in(
        Path::new("/home/alice/.codex/config.toml"),
        None
    ));
    Ok(())
}
