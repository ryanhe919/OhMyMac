//! 覆盖隐私、恶意软件、实时防护、隔离区与浏览器管家表格渲染器的全部分支。

use omm_domain::{
    BrowserCareBrowserSnapshot, BrowserCareDomainSummary, BrowserCareHostInstallEntry,
    BrowserCareOverview, BrowserKind, ChromiumBrowserKind, CleanupActionKind, CleanupCategory,
    CleanupItem, CleanupRiskLevel, ClutterScanReport, DuplicateRetentionPolicy, ExtensionCategory,
    ExtensionInventory, ExtensionItem, ExtensionScope, IncrementalScanReport,
    MalwareDetectionLayer, MalwareRuleDbInfo, MalwareScanMode, MalwareScanReport, MalwareSeverity,
    MalwareStatusOverview, MalwareThreat, PrivacyCategory, PrivacyCleanOutcome, PrivacyCleanReport,
    PrivacyFinding, PrivacyScanReport, QuarantineEntry, RealtimeProtectionConfig,
    RealtimeProtectionStatus, ShredTargetInspection, ShredTargetKind, ShredTargetSafety,
    SpaceLensNode, SpaceNodeKind,
};

use crate::commands_browser_care::print_overview_table;
use crate::commands_clutter::print_clutter_report;
use crate::commands_extensions::print_extensions_table;
use crate::commands_privacy::{print_clean_table, print_scan_table};
use crate::commands_protect::{
    print_malware_scan_table, print_quarantine_table, print_status_summary,
};
use crate::commands_protect_realtime::{
    print_incremental_scan_table, print_realtime_config, print_realtime_status,
};
use crate::commands_shredder::{format_target_flags, print_plan_row};
use crate::commands_space_lens::format_node_kind_flag;

/// 构造用于恶意软件与增量扫描表格渲染测试的威胁样本。
fn sample_threat() -> MalwareThreat {
    MalwareThreat {
        id: "thr-1".to_string(),
        rule_id: "OMM_TEST_RULE".to_string(),
        rule_name: "Test Malware Rule".to_string(),
        family: "TestTrojan".to_string(),
        severity: MalwareSeverity::Critical,
        layer: MalwareDetectionLayer::YaraRule,
        file_path: "/tmp/evil.sh".to_string(),
        archive_member: None,
        sha256_hex: "00".repeat(32),
        file_size_bytes: 128,
        description: "synthetic threat".to_string(),
        matched_indicators: vec!["bad_marker".to_string()],
        can_quarantine: true,
        protection_reason: None,
        detected_at_epoch_secs: 1_750_000_000,
    }
}

/// 验证隐私扫描与清理表格渲染器的运行中、锁定、就绪、成功、跳过与失败全分支。
#[test]
fn privacy_table_formatters_cover_all_branches() {
    print_scan_table(&PrivacyScanReport {
        findings: vec![
            PrivacyFinding {
                id: "p1".to_string(),
                category: PrivacyCategory::BrowserHistory,
                browser: Some(BrowserKind::Chrome),
                profile_name: Some("Default".to_string()),
                title: "Chrome History".to_string(),
                subtitle: "running".to_string(),
                target_path: Some("/tmp/History".to_string()),
                ssid: None,
                wifi_interface: None,
                size_bytes: 4096,
                item_count: 10,
                browser_running: true,
                requires_fda: false,
                whitelisted_cookie_count: 0,
                is_selectable: false,
            },
            PrivacyFinding {
                id: "p2".to_string(),
                category: PrivacyCategory::BrowserCookies,
                browser: Some(BrowserKind::Safari),
                profile_name: None,
                title: "Safari Cookies".to_string(),
                subtitle: "locked".to_string(),
                target_path: None,
                ssid: None,
                wifi_interface: None,
                size_bytes: 0,
                item_count: 0,
                browser_running: false,
                requires_fda: true,
                whitelisted_cookie_count: 2,
                is_selectable: false,
            },
            PrivacyFinding {
                id: "p3".to_string(),
                category: PrivacyCategory::SystemRecentItems,
                browser: None,
                profile_name: None,
                title: "Recent Docs".to_string(),
                subtitle: "ready".to_string(),
                target_path: Some("/tmp/recent.sfl3".to_string()),
                ssid: None,
                wifi_interface: None,
                size_bytes: 1024,
                item_count: 3,
                browser_running: false,
                requires_fda: false,
                whitelisted_cookie_count: 0,
                is_selectable: true,
            },
        ],
        cookie_whitelist: vec!["github.com".to_string()],
        running_browsers: vec![BrowserKind::Chrome],
        safari_fda_restricted: true,
        total_size_bytes: 5120,
        total_item_count: 13,
        warnings: Vec::new(),
        duration_ms: 15,
        scanned_at_epoch_secs: 1_750_000_000,
    });
}

/// 验证隐私清理表格渲染器的成功、跳过与失败三类回执分支。
#[test]
fn privacy_clean_table_formatter_covers_all_outcomes() {
    print_clean_table(&PrivacyCleanReport {
        dry_run: false,
        outcomes: vec![
            PrivacyCleanOutcome {
                finding_id: "p3".to_string(),
                succeeded: true,
                items_removed: 3,
                bytes_reclaimed: 1024,
                preserved_whitelisted_cookies: 1,
                skipped_reason: None,
                error: None,
            },
            PrivacyCleanOutcome {
                finding_id: "p1".to_string(),
                succeeded: false,
                items_removed: 0,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: Some("browser running".to_string()),
                error: None,
            },
            PrivacyCleanOutcome {
                finding_id: "p2".to_string(),
                succeeded: false,
                items_removed: 0,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: Some("permission denied".to_string()),
            },
        ],
        cleaned_count: 1,
        skipped_count: 1,
        failed_count: 1,
        total_reclaimed_bytes: 1024,
        warnings: Vec::new(),
        duration_ms: 10,
    });
}

/// 验证恶意软件查杀、状态摘要、隔离区与实时增量扫描表格渲染器的全分支。
#[test]
fn protect_and_realtime_table_formatters_cover_all_branches() {
    let rule_db = MalwareRuleDbInfo {
        version: 3,
        published_epoch_secs: 1_750_000_000,
        rule_count: 12,
        hash_count: 50,
        source: "builtin".to_string(),
        key_id: "k1".to_string(),
        bundle_sha256_hex: "aa".repeat(32),
    };
    let scan_report = MalwareScanReport {
        mode: MalwareScanMode::Quick,
        threats: vec![sample_threat()],
        scanned_file_count: 5,
        scanned_archive_entries: 1,
        skipped_whitelisted_count: 1,
        restricted_dir_count: 0,
        rule_db: rule_db.clone(),
        warnings: Vec::new(),
        duration_ms: 20,
        scanned_at_epoch_secs: 1_750_000_000,
    };
    print_malware_scan_table(&scan_report);
    print_status_summary(&MalwareStatusOverview {
        rule_db,
        quarantine_count: 1,
        quarantine_total_bytes: 128,
        whitelist_count: 1,
        last_scan_epoch_secs: Some(1_750_000_000),
        last_threat_count: 1,
        last_scanned_file_count: 5,
    });
    print_quarantine_table(&[QuarantineEntry {
        id: "q-1".to_string(),
        original_path: "/tmp/evil.sh".to_string(),
        file_name: "evil.sh".to_string(),
        sha256_hex: "00".repeat(32),
        file_size_bytes: 128,
        original_mode: 0o644,
        rule_id: "R1".to_string(),
        rule_name: "Rule1".to_string(),
        family: "Fam".to_string(),
        severity: MalwareSeverity::High,
        reason: "matched".to_string(),
        quarantined_at_epoch_secs: 1_750_000_000,
    }]);
    print_realtime_status(&RealtimeProtectionStatus {
        is_running: true,
        backend_name: "fsevents".to_string(),
        watched_path_count: 3,
        events_received: 10,
        events_debounced: 2,
        events_excluded: 1,
        events_rate_limited: 0,
        files_scanned: 7,
        threats_detected: 1,
        active_alert_count: 1,
        last_event_epoch_secs: Some(1_750_000_000),
        last_incremental_scan_epoch_secs: Some(1_750_000_000),
        last_incremental_skipped_unmodified: 4,
    });
    print_realtime_config(&RealtimeProtectionConfig::default());
    print_incremental_scan_table(&IncrementalScanReport {
        scan_report,
        skipped_unmodified_count: 4,
        cache_entries_count: 5,
        reindexed_due_to_rule_update: false,
        new_alerts: Vec::new(),
    });
}

/// 验证浏览器管家总览表格渲染器的在线、离线与宿主清单安装状态分支。
#[test]
fn browser_care_table_formatter_covers_online_and_offline() {
    print_overview_table(&BrowserCareOverview {
        browsers: vec![
            BrowserCareBrowserSnapshot {
                browser: ChromiumBrowserKind::Chrome,
                display_name: "Google Chrome".to_string(),
                connected: true,
                updated_epoch_secs: 1_750_000_000,
                total_tabs: 10,
                duplicate_tabs: 2,
                inactive_tabs: 4,
                discarded_tabs: 1,
                pinned_tabs: 1,
                audible_tabs: 0,
                domains: vec![BrowserCareDomainSummary {
                    domain: "example.com".to_string(),
                    tab_count: 4,
                    duplicate_count: 2,
                    inactive_count: 2,
                    closable_count: 3,
                }],
            },
            BrowserCareBrowserSnapshot {
                browser: ChromiumBrowserKind::Arc,
                display_name: "Arc".to_string(),
                connected: false,
                updated_epoch_secs: 0,
                total_tabs: 0,
                duplicate_tabs: 0,
                inactive_tabs: 0,
                discarded_tabs: 0,
                pinned_tabs: 0,
                audible_tabs: 0,
                domains: Vec::new(),
            },
        ],
        host_installations: vec![BrowserCareHostInstallEntry {
            browser: ChromiumBrowserKind::Chrome,
            display_name: "Google Chrome".to_string(),
            manifest_path: "/tmp/manifest.json".to_string(),
            installed: true,
            executable_path: Some("/usr/local/bin/omm".to_string()),
            allowed_extension_ids: vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()],
        }],
        total_tabs: 10,
        total_duplicate_tabs: 2,
        total_inactive_tabs: 4,
        total_discarded_tabs: 1,
        connected_browser_count: 1,
        stale_threshold_secs: 60,
        warnings: Vec::new(),
    });
}

/// 验证杂乱整理、扩展、粉碎机标志与空间透镜节点标志渲染器的全部边界分支。
#[test]
fn clutter_extensions_shredder_and_space_lens_formatters_cover_edges() {
    let cleanup_item = CleanupItem {
        id: "big-1".to_string(),
        category: CleanupCategory::LargeOldFiles,
        subcategory: "archive".to_string(),
        title: "old.tar.gz".to_string(),
        target_path: "/tmp/old.tar.gz".to_string(),
        resource_id: String::new(),
        size_bytes: 5_000_000,
        last_modified_epoch_secs: None,
        inactive_days: Some(200),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: "large old".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    };
    print_clutter_report(
        &ClutterScanReport {
            scanned_roots: vec!["/tmp".to_string()],
            available_volumes: Vec::new(),
            downloads: Vec::new(),
            duplicates: Vec::new(),
            large_old_files: vec![cleanup_item.clone()],
            ai_clutter: vec![cleanup_item],
            total_reclaimable_bytes: 10_000_000,
            warnings: vec!["partial root skipped".to_string()],
            duration_ms: 5,
            scanned_at_epoch_secs: 1_750_000_000,
        },
        DuplicateRetentionPolicy::NewestModified,
        10,
    );

    print_extensions_table(&ExtensionInventory {
        items: vec![
            ExtensionItem {
                id: "e1".to_string(),
                name: "LockedExt".to_string(),
                identifier: Some("com.apple.ext".to_string()),
                category: ExtensionCategory::AppExtensionAndWidget,
                scope: ExtensionScope::AppleBuiltIn,
                path: "/System/Library/Ext".to_string(),
                host_app_name: Some("Finder".to_string()),
                host_bundle_id: None,
                browser_name: None,
                version: None,
                size_bytes: 1024,
                is_enabled: true,
                can_toggle: false,
                can_remove: false,
                is_protected: true,
                protection_reason: Some("SIP".to_string()),
                extension_point: None,
            },
            ExtensionItem {
                id: "e2".to_string(),
                name: "DisabledExt".to_string(),
                identifier: None,
                category: ExtensionCategory::BrowserExtension,
                scope: ExtensionScope::User,
                path: "/Users/demo/ext".to_string(),
                host_app_name: None,
                host_bundle_id: None,
                browser_name: Some("Chrome".to_string()),
                version: None,
                size_bytes: 512,
                is_enabled: false,
                can_toggle: true,
                can_remove: true,
                is_protected: false,
                protection_reason: None,
                extension_point: None,
            },
        ],
        total_size_bytes: 1536,
        enabled_count: 1,
        removable_count: 1,
        warnings: vec!["safari extension unreadable".to_string()],
        scanned_at_epoch_secs: 1_750_000_000,
    });
}

/// 验证粉碎机标志与空间透镜节点标志渲染器的全部边界分支。
#[test]
fn shredder_and_space_lens_flag_formatters_cover_edges() {
    let base_target = ShredTargetInspection {
        path: "/tmp/link".to_string(),
        canonical_path: None,
        name: "link".to_string(),
        kind: ShredTargetKind::Symlink,
        size_bytes: 16,
        item_count: 1,
        safety: ShredTargetSafety::Allowed,
        is_user_immutable: false,
        is_system_immutable: true,
        occupying_processes: vec!["vim (pid 99)".to_string()],
    };
    assert_eq!(format_target_flags(&base_target), "SCHG");
    print_plan_row(&base_target);
    let mut t2 = base_target.clone();
    t2.is_system_immutable = false;
    t2.is_user_immutable = true;
    assert_eq!(format_target_flags(&t2), "UCHG,BUSY");
    t2.occupying_processes.clear();
    assert_eq!(format_target_flags(&t2), "UCHG");
    t2.is_user_immutable = false;
    t2.occupying_processes = vec!["cat".to_string()];
    assert_eq!(format_target_flags(&t2), "BUSY");

    let mut node = SpaceLensNode {
        id: "n1".to_string(),
        name: "Demo.app".to_string(),
        path: "/Applications/Demo.app".to_string(),
        parent_path: Some("/Applications".to_string()),
        kind: SpaceNodeKind::AppBundle,
        size_bytes: 1000,
        apparent_size_bytes: 1000,
        item_count: 5,
        share_of_parent: 0.5,
        is_protected: true,
        protection_reason: Some("SIP".to_string()),
        is_restricted: false,
        has_children: true,
        modified_epoch_secs: Some(1_750_000_000),
    };
    assert_eq!(format_node_kind_flag(&node), "PROTECTED");
    node.is_protected = false;
    node.is_restricted = true;
    assert_eq!(format_node_kind_flag(&node), "RESTRICTED");
    node.is_restricted = false;
    assert_eq!(format_node_kind_flag(&node), "APP");
}
