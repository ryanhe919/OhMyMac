//! 覆盖指标、恶意软件、扩展、维护、隐私、浏览器管家、邮件、进程、守护与智能养护 FFI 转换契约。

use omm_domain::{
    BackgroundItemKind, BrowserCareActionKind, BrowserCareBrowserSnapshot,
    BrowserCareDomainSummary, BrowserCareHostInstallEntry, BrowserKind, ChromiumBrowserKind,
    ExtensionCategory, ExtensionItem, ExtensionScope, ExtensionToggleResult, HealthAlertKind,
    HealthAlertSeverity, HealthGrade, MailCleanupActionKind, MailProviderPresetKind,
    MaintenanceRiskLevel, MaintenanceTaskId, MaintenanceTaskStatus, MalwareDetectionLayer,
    MalwareRuleUpdateResult, MalwareScanMode, MalwareSeverity, MalwareThreat,
    MalwareWhitelistMatchKind, MemoryPressureLevel, MetricsSamplingMode, NetworkSpeedTestResult,
    PeriodicScanFrequency, PrivacyCategory, ProcessActionResult, RealtimeAlertSource,
    RecommendationPriority, RemoteCloudDuplicateMatchKind, RemoteCloudProvider, ScheduleFrequency,
    SmartCareDimensionStatus, SmartHealthStatus,
};
use omm_ffi::{
    FfiBackgroundItemKind, FfiBrowserCareActionKind, FfiBrowserCareBrowserSnapshot,
    FfiBrowserCareDomainSummary, FfiBrowserCareHostInstallEntry, FfiBrowserKind,
    FfiChromiumBrowserKind, FfiExtensionCategory, FfiExtensionItem, FfiExtensionScope,
    FfiExtensionToggleResult, FfiHealthAlertKind, FfiHealthAlertSeverity, FfiHealthGrade,
    FfiMailCleanupActionKind, FfiMailProviderPresetKind, FfiMaintenanceRiskLevel,
    FfiMaintenanceTaskId, FfiMaintenanceTaskStatus, FfiMalwareDetectionLayer,
    FfiMalwareRuleUpdateResult, FfiMalwareScanMode, FfiMalwareSeverity, FfiMalwareThreat,
    FfiMalwareWhitelistMatchKind, FfiMemoryPressureLevel, FfiMetricsSamplingMode,
    FfiNetworkSpeedTestResult, FfiPeriodicScanFrequency, FfiPrivacyCategory,
    FfiProcessActionResult, FfiRealtimeAlertSource, FfiRecommendationPriority,
    FfiRemoteCloudDuplicateMatchKind, FfiRemoteCloudProvider, FfiScheduleFrequency,
    FfiSmartCareDimensionStatus, FfiSmartHealthStatus,
};

/// 验证系统实时指标与网络测速记录的枚举及结构体转换契约。
#[test]
fn metrics_conversions_cover_all_variants() {
    assert_eq!(
        FfiMetricsSamplingMode::from(MetricsSamplingMode::Background),
        FfiMetricsSamplingMode::Background
    );
    assert_eq!(
        FfiMetricsSamplingMode::from(MetricsSamplingMode::ActivePopover),
        FfiMetricsSamplingMode::ActivePopover
    );
    for (p, f) in [
        (MemoryPressureLevel::Normal, FfiMemoryPressureLevel::Normal),
        (
            MemoryPressureLevel::Warning,
            FfiMemoryPressureLevel::Warning,
        ),
        (
            MemoryPressureLevel::Critical,
            FfiMemoryPressureLevel::Critical,
        ),
        (
            MemoryPressureLevel::Unknown,
            FfiMemoryPressureLevel::Unknown,
        ),
    ] {
        assert_eq!(FfiMemoryPressureLevel::from(p), f);
    }
    for (s, f) in [
        (SmartHealthStatus::Verified, FfiSmartHealthStatus::Verified),
        (SmartHealthStatus::Failing, FfiSmartHealthStatus::Failing),
        (
            SmartHealthStatus::Unsupported,
            FfiSmartHealthStatus::Unsupported,
        ),
        (SmartHealthStatus::Unknown, FfiSmartHealthStatus::Unknown),
    ] {
        assert_eq!(FfiSmartHealthStatus::from(s), f);
    }
    let speed: FfiNetworkSpeedTestResult = NetworkSpeedTestResult {
        download_mbps: 500.5,
        upload_mbps: 120.2,
        responsiveness_rpm: Some(1800),
        interface_name: Some("en0".to_string()),
        duration_ms: 4200,
        measured_at_epoch_secs: 1_700_000_000,
    }
    .into();
    assert_eq!(speed.interface_name.as_deref(), Some("en0"));
    assert_eq!(speed.responsiveness_rpm, Some(1800));
}

/// 验证恶意软件扫描模式、严重度、检测层、威胁记录与规则更新结果转换契约。
#[test]
fn malware_conversions_cover_all_variants() {
    for (m, f) in [
        (MalwareScanMode::Quick, FfiMalwareScanMode::Quick),
        (MalwareScanMode::Balanced, FfiMalwareScanMode::Balanced),
        (MalwareScanMode::Deep, FfiMalwareScanMode::Deep),
    ] {
        assert_eq!(FfiMalwareScanMode::from(m), f);
        assert_eq!(MalwareScanMode::from(f), m);
    }
    for (s, f) in [
        (MalwareSeverity::Critical, FfiMalwareSeverity::Critical),
        (MalwareSeverity::High, FfiMalwareSeverity::High),
        (MalwareSeverity::Medium, FfiMalwareSeverity::Medium),
        (MalwareSeverity::Low, FfiMalwareSeverity::Low),
    ] {
        assert_eq!(FfiMalwareSeverity::from(s), f);
        assert_eq!(MalwareSeverity::from(f), s);
    }
    for (l, f) in [
        (
            MalwareDetectionLayer::YaraRule,
            FfiMalwareDetectionLayer::YaraRule,
        ),
        (
            MalwareDetectionLayer::Sha256Hash,
            FfiMalwareDetectionLayer::Sha256Hash,
        ),
        (
            MalwareDetectionLayer::HeuristicPersistence,
            FfiMalwareDetectionLayer::HeuristicPersistence,
        ),
        (
            MalwareDetectionLayer::HeuristicScript,
            FfiMalwareDetectionLayer::HeuristicScript,
        ),
        (
            MalwareDetectionLayer::ArchiveMember,
            FfiMalwareDetectionLayer::ArchiveMember,
        ),
    ] {
        assert_eq!(FfiMalwareDetectionLayer::from(l), f);
    }
    assert_eq!(
        FfiMalwareWhitelistMatchKind::from(MalwareWhitelistMatchKind::CanonicalPath),
        FfiMalwareWhitelistMatchKind::CanonicalPath
    );
    let threat: FfiMalwareThreat = MalwareThreat {
        id: "t-1".to_string(),
        rule_id: "R1".to_string(),
        rule_name: "TestRule".to_string(),
        family: "TestFam".to_string(),
        severity: MalwareSeverity::Medium,
        layer: MalwareDetectionLayer::ArchiveMember,
        file_path: "/tmp/a.zip".to_string(),
        archive_member: Some("bad.sh".to_string()),
        sha256_hex: "00".repeat(32),
        file_size_bytes: 64,
        description: "desc".to_string(),
        matched_indicators: vec!["ind".to_string()],
        can_quarantine: true,
        protection_reason: None,
        detected_at_epoch_secs: 1_700_000_000,
    }
    .into();
    assert_eq!(threat.layer, FfiMalwareDetectionLayer::ArchiveMember);
    let rule_upd: FfiMalwareRuleUpdateResult = MalwareRuleUpdateResult {
        updated: true,
        previous_version: 1,
        active_version: 2,
        rule_count: 20,
        hash_count: 100,
        key_id: "k1".to_string(),
        bundle_sha256_hex: "aa".repeat(32),
        message: "ok".to_string(),
    }
    .into();
    assert!(rule_upd.updated);
}

/// 验证扩展分类、作用域、扩展条目双向转换与状态切换回执映射。
#[test]
fn extensions_conversions_cover_all_variants() {
    for (c, f) in [
        (
            ExtensionCategory::AppExtensionAndWidget,
            FfiExtensionCategory::AppExtensionAndWidget,
        ),
        (
            ExtensionCategory::SpotlightImporter,
            FfiExtensionCategory::SpotlightImporter,
        ),
        (
            ExtensionCategory::QuickLookPlugin,
            FfiExtensionCategory::QuickLookPlugin,
        ),
        (
            ExtensionCategory::PreferencePane,
            FfiExtensionCategory::PreferencePane,
        ),
        (
            ExtensionCategory::InputMethod,
            FfiExtensionCategory::InputMethod,
        ),
        (
            ExtensionCategory::ScreenSaver,
            FfiExtensionCategory::ScreenSaver,
        ),
        (
            ExtensionCategory::AudioPlugin,
            FfiExtensionCategory::AudioPlugin,
        ),
        (
            ExtensionCategory::BrowserExtension,
            FfiExtensionCategory::BrowserExtension,
        ),
    ] {
        assert_eq!(FfiExtensionCategory::from(c), f);
        assert_eq!(ExtensionCategory::from(f), c);
    }
    for (s, f) in [
        (ExtensionScope::User, FfiExtensionScope::User),
        (ExtensionScope::System, FfiExtensionScope::System),
        (
            ExtensionScope::AppleBuiltIn,
            FfiExtensionScope::AppleBuiltIn,
        ),
    ] {
        assert_eq!(FfiExtensionScope::from(s), f);
        assert_eq!(ExtensionScope::from(f), s);
    }
    let ext_item = ExtensionItem {
        id: "ext-1".to_string(),
        name: "DemoExt".to_string(),
        identifier: Some("com.demo.ext".to_string()),
        category: ExtensionCategory::AudioPlugin,
        scope: ExtensionScope::System,
        path: "/Library/Audio/Plug-Ins/Demo.component".to_string(),
        host_app_name: Some("Demo".to_string()),
        host_bundle_id: Some("com.demo".to_string()),
        browser_name: None,
        version: Some("1.0".to_string()),
        size_bytes: 512,
        is_enabled: true,
        can_toggle: false,
        can_remove: true,
        is_protected: false,
        protection_reason: None,
        extension_point: None,
    };
    let ffi_ext: FfiExtensionItem = ext_item.into();
    let rt_ext: ExtensionItem = ffi_ext.into();
    assert_eq!(rt_ext.identifier.as_deref(), Some("com.demo.ext"));
    let toggle: FfiExtensionToggleResult = ExtensionToggleResult {
        extension_id: "ext-1".to_string(),
        identifier: "com.demo.ext".to_string(),
        enabled: false,
        succeeded: true,
        message: "disabled".to_string(),
    }
    .into();
    assert!(toggle.succeeded);
}

/// 验证系统维护任务与风险和状态枚举转换契约。
#[test]
fn maintenance_conversions_cover_all_variants() {
    for (t, f) in [
        (
            MaintenanceTaskId::FreeUpRam,
            FfiMaintenanceTaskId::FreeUpRam,
        ),
        (
            MaintenanceTaskId::FlushDnsCache,
            FfiMaintenanceTaskId::FlushDnsCache,
        ),
        (
            MaintenanceTaskId::ReindexSpotlight,
            FfiMaintenanceTaskId::ReindexSpotlight,
        ),
        (
            MaintenanceTaskId::FreeUpPurgeableSpace,
            FfiMaintenanceTaskId::FreeUpPurgeableSpace,
        ),
        (
            MaintenanceTaskId::SpeedUpMail,
            FfiMaintenanceTaskId::SpeedUpMail,
        ),
        (
            MaintenanceTaskId::VerifyStartupDisk,
            FfiMaintenanceTaskId::VerifyStartupDisk,
        ),
        (
            MaintenanceTaskId::RepairHomePermissionsAndLaunchServices,
            FfiMaintenanceTaskId::RepairHomePermissionsAndLaunchServices,
        ),
        (
            MaintenanceTaskId::PeriodicMaintenance,
            FfiMaintenanceTaskId::PeriodicMaintenance,
        ),
    ] {
        assert_eq!(FfiMaintenanceTaskId::from(t), f);
        assert_eq!(MaintenanceTaskId::from(f), t);
    }
    for (s, f) in [
        (
            MaintenanceTaskStatus::Succeeded,
            FfiMaintenanceTaskStatus::Succeeded,
        ),
        (
            MaintenanceTaskStatus::Partial,
            FfiMaintenanceTaskStatus::Partial,
        ),
        (
            MaintenanceTaskStatus::Failed,
            FfiMaintenanceTaskStatus::Failed,
        ),
        (
            MaintenanceTaskStatus::Blocked,
            FfiMaintenanceTaskStatus::Blocked,
        ),
        (
            MaintenanceTaskStatus::Cancelled,
            FfiMaintenanceTaskStatus::Cancelled,
        ),
    ] {
        assert_eq!(FfiMaintenanceTaskStatus::from(s), f);
    }
    assert_eq!(
        FfiMaintenanceRiskLevel::from(MaintenanceRiskLevel::DestructiveReview),
        FfiMaintenanceRiskLevel::DestructiveReview
    );
}

/// 验证隐私痕迹类别与浏览器类型枚举转换契约。
#[test]
fn privacy_conversions_cover_all_variants() {
    for (c, f) in [
        (
            PrivacyCategory::BrowserHistory,
            FfiPrivacyCategory::BrowserHistory,
        ),
        (
            PrivacyCategory::BrowserDownloads,
            FfiPrivacyCategory::BrowserDownloads,
        ),
        (
            PrivacyCategory::BrowserSearchHistory,
            FfiPrivacyCategory::BrowserSearchHistory,
        ),
        (
            PrivacyCategory::BrowserCookies,
            FfiPrivacyCategory::BrowserCookies,
        ),
        (
            PrivacyCategory::BrowserAutofill,
            FfiPrivacyCategory::BrowserAutofill,
        ),
        (
            PrivacyCategory::BrowserCache,
            FfiPrivacyCategory::BrowserCache,
        ),
        (
            PrivacyCategory::BrowserSession,
            FfiPrivacyCategory::BrowserSession,
        ),
        (
            PrivacyCategory::SystemRecentItems,
            FfiPrivacyCategory::SystemRecentItems,
        ),
        (
            PrivacyCategory::WifiHistory,
            FfiPrivacyCategory::WifiHistory,
        ),
    ] {
        assert_eq!(FfiPrivacyCategory::from(c), f);
    }
    for (b, f) in [
        (BrowserKind::Safari, FfiBrowserKind::Safari),
        (BrowserKind::Chrome, FfiBrowserKind::Chrome),
        (BrowserKind::Arc, FfiBrowserKind::Arc),
        (BrowserKind::Edge, FfiBrowserKind::Edge),
        (BrowserKind::Firefox, FfiBrowserKind::Firefox),
        (BrowserKind::Brave, FfiBrowserKind::Brave),
    ] {
        assert_eq!(FfiBrowserKind::from(b), f);
    }
}

/// 验证浏览器管家枚举、域名摘要、单浏览器快照与宿主安装条目转换契约。
#[test]
fn browser_care_conversions_cover_all_variants() {
    for (b, f) in [
        (ChromiumBrowserKind::Chrome, FfiChromiumBrowserKind::Chrome),
        (ChromiumBrowserKind::Arc, FfiChromiumBrowserKind::Arc),
        (ChromiumBrowserKind::Edge, FfiChromiumBrowserKind::Edge),
        (ChromiumBrowserKind::Brave, FfiChromiumBrowserKind::Brave),
    ] {
        assert_eq!(FfiChromiumBrowserKind::from(b), f);
        assert_eq!(ChromiumBrowserKind::from(f), b);
    }
    for (a, f) in [
        (
            BrowserCareActionKind::CloseDuplicates,
            FfiBrowserCareActionKind::CloseDuplicates,
        ),
        (
            BrowserCareActionKind::DiscardInactive,
            FfiBrowserCareActionKind::DiscardInactive,
        ),
        (
            BrowserCareActionKind::CloseDomainTabs,
            FfiBrowserCareActionKind::CloseDomainTabs,
        ),
    ] {
        assert_eq!(FfiBrowserCareActionKind::from(a), f);
        assert_eq!(BrowserCareActionKind::from(f), a);
    }
    let dom = BrowserCareDomainSummary {
        domain: "example.com".to_string(),
        tab_count: 5,
        duplicate_count: 2,
        inactive_count: 3,
        closable_count: 4,
    };
    let ffi_dom: FfiBrowserCareDomainSummary = dom.clone().into();
    assert_eq!(ffi_dom.domain, "example.com");
    let snap: FfiBrowserCareBrowserSnapshot = BrowserCareBrowserSnapshot {
        browser: ChromiumBrowserKind::Brave,
        display_name: "Brave".to_string(),
        connected: true,
        updated_epoch_secs: 1_700_000_000,
        total_tabs: 5,
        duplicate_tabs: 2,
        inactive_tabs: 3,
        discarded_tabs: 1,
        pinned_tabs: 1,
        audible_tabs: 0,
        domains: vec![dom],
    }
    .into();
    assert_eq!(snap.domains.len(), 1);
    let host: FfiBrowserCareHostInstallEntry = BrowserCareHostInstallEntry {
        browser: ChromiumBrowserKind::Edge,
        display_name: "Microsoft Edge".to_string(),
        manifest_path: "/tmp/manifest.json".to_string(),
        installed: true,
        executable_path: Some("/usr/local/bin/omm".to_string()),
        allowed_extension_ids: vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()],
    }
    .into();
    assert!(host.installed);
}

/// 验证邮件预设与清理动作、进程状态回执与守护调度枚举转换契约。
#[test]
fn mail_process_and_daemon_conversions() {
    for (p, f) in [
        (
            MailProviderPresetKind::ICloud,
            FfiMailProviderPresetKind::ICloud,
        ),
        (
            MailProviderPresetKind::Outlook,
            FfiMailProviderPresetKind::Outlook,
        ),
        (
            MailProviderPresetKind::QQMail,
            FfiMailProviderPresetKind::QQMail,
        ),
        (
            MailProviderPresetKind::NetEase163,
            FfiMailProviderPresetKind::NetEase163,
        ),
        (
            MailProviderPresetKind::GmailAppPassword,
            FfiMailProviderPresetKind::GmailAppPassword,
        ),
        (
            MailProviderPresetKind::GmailOAuthByo,
            FfiMailProviderPresetKind::GmailOAuthByo,
        ),
        (
            MailProviderPresetKind::CustomImap,
            FfiMailProviderPresetKind::CustomImap,
        ),
    ] {
        assert_eq!(FfiMailProviderPresetKind::from(p), f);
        assert_eq!(MailProviderPresetKind::from(f), p);
    }
    assert_eq!(
        FfiMailCleanupActionKind::from(MailCleanupActionKind::Archive),
        FfiMailCleanupActionKind::Archive
    );
    assert_eq!(
        FfiMailCleanupActionKind::from(MailCleanupActionKind::MoveToTrash),
        FfiMailCleanupActionKind::MoveToTrash
    );
    assert_eq!(
        FfiBackgroundItemKind::from(BackgroundItemKind::BtmBackgroundTask),
        FfiBackgroundItemKind::BtmBackgroundTask
    );
    let proc_res: FfiProcessActionResult = ProcessActionResult {
        pid: 1234,
        process_name: "demo".to_string(),
        succeeded: true,
        message: "ok".to_string(),
    }
    .into();
    assert_eq!(proc_res.pid, 1234);
    assert_eq!(
        FfiHealthAlertKind::from(HealthAlertKind::TrashAppLeftovers),
        FfiHealthAlertKind::TrashAppLeftovers
    );
    assert_eq!(
        FfiHealthAlertSeverity::from(HealthAlertSeverity::Info),
        FfiHealthAlertSeverity::Info
    );
    for (d, f) in [
        (ScheduleFrequency::Off, FfiScheduleFrequency::Off),
        (ScheduleFrequency::Daily, FfiScheduleFrequency::Daily),
        (ScheduleFrequency::Weekly, FfiScheduleFrequency::Weekly),
        (ScheduleFrequency::Monthly, FfiScheduleFrequency::Monthly),
    ] {
        assert_eq!(FfiScheduleFrequency::from(d), f);
        assert_eq!(ScheduleFrequency::from(f), d);
    }
}

/// 验证智能养护评级、实时防护频率与来源以及远程云盘提供方转换契约。
#[test]
fn smart_care_realtime_and_remote_cloud_conversions() {
    assert_eq!(
        FfiSmartCareDimensionStatus::from(SmartCareDimensionStatus::PlannedSlot),
        FfiSmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(
        FfiSmartCareDimensionStatus::from(SmartCareDimensionStatus::Unavailable),
        FfiSmartCareDimensionStatus::Unavailable
    );
    for (g, f) in [
        (HealthGrade::Excellent, FfiHealthGrade::Excellent),
        (HealthGrade::Good, FfiHealthGrade::Good),
        (HealthGrade::Fair, FfiHealthGrade::Fair),
        (HealthGrade::NeedsAttention, FfiHealthGrade::NeedsAttention),
    ] {
        assert_eq!(FfiHealthGrade::from(g), f);
    }
    assert_eq!(
        FfiRecommendationPriority::from(RecommendationPriority::Medium),
        FfiRecommendationPriority::Medium
    );
    for (d, f) in [
        (PeriodicScanFrequency::Off, FfiPeriodicScanFrequency::Off),
        (
            PeriodicScanFrequency::Every6Hours,
            FfiPeriodicScanFrequency::Every6Hours,
        ),
        (
            PeriodicScanFrequency::Daily,
            FfiPeriodicScanFrequency::Daily,
        ),
        (
            PeriodicScanFrequency::Weekly,
            FfiPeriodicScanFrequency::Weekly,
        ),
    ] {
        assert_eq!(FfiPeriodicScanFrequency::from(d), f);
        assert_eq!(PeriodicScanFrequency::from(f), d);
    }
    assert_eq!(
        FfiRealtimeAlertSource::from(RealtimeAlertSource::FSEventsRealtime),
        FfiRealtimeAlertSource::FSEventsRealtime
    );
    assert_eq!(
        FfiRemoteCloudProvider::from(RemoteCloudProvider::Dropbox),
        FfiRemoteCloudProvider::Dropbox
    );
    assert_eq!(
        RemoteCloudProvider::from(FfiRemoteCloudProvider::Dropbox),
        RemoteCloudProvider::Dropbox
    );
    assert_eq!(
        FfiRemoteCloudDuplicateMatchKind::from(RemoteCloudDuplicateMatchKind::NameAndSize),
        FfiRemoteCloudDuplicateMatchKind::NameAndSize
    );
}
