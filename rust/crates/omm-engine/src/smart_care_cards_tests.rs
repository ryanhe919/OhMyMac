//! 智能养护清理报告分区去重与安全一键清理条目聚合的单元测试。

use super::*;

/// 构造用于 SmartCare 分区去重单元测试的清理条目夹具。
fn make_partition_item(
    id: &str,
    category: CleanupCategory,
    path: &str,
    size_bytes: u64,
    risk: CleanupRiskLevel,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "test".to_string(),
        title: id.to_string(),
        target_path: path.to_string(),
        resource_id: path.to_string(),
        size_bytes,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: risk == CleanupRiskLevel::Safe,
        reason: "test".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    }
}

/// 验证 SmartCare 分区统计对同路径与父子覆盖条目严格去重且仅输出唯一安全条目 ID。
#[test]
fn partition_deduplicates_overlapping_and_descendant_paths() {
    let items = vec![
        make_partition_item(
            "dup",
            CleanupCategory::DuplicateFiles,
            "/Users/demo/Downloads/App-1.0.dmg",
            5_000,
            CleanupRiskLevel::Safe,
        ),
        make_partition_item(
            "inst",
            CleanupCategory::OldInstallers,
            "/Users/demo/Downloads/App-1.0.dmg",
            5_000,
            CleanupRiskLevel::Safe,
        ),
        make_partition_item(
            "lg",
            CleanupCategory::LargeOldFiles,
            "/Users/demo/Downloads/App-1.0.dmg",
            5_000,
            CleanupRiskLevel::ReviewRequired,
        ),
        make_partition_item(
            "cache-dir",
            CleanupCategory::SystemAndAppCaches,
            "/Users/demo/Library/Caches/Foo",
            9_000,
            CleanupRiskLevel::Safe,
        ),
        make_partition_item(
            "cache-sibling",
            CleanupCategory::SystemAndAppCaches,
            "/Users/demo/Library/Caches/Foo-extra",
            2_000,
            CleanupRiskLevel::Safe,
        ),
        make_partition_item(
            "cache-child",
            CleanupCategory::OrphanedAppLeftovers,
            "/Users/demo/Library/Caches/Foo/sub.bin",
            3_000,
            CleanupRiskLevel::Safe,
        ),
    ];
    let report = CleanupScanReport {
        items,
        category_summaries: Vec::new(),
        total_reclaimable_bytes: 16_000,
        safe_reclaimable_bytes: 16_000,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 1,
    };
    let (clean, declutter) = partition_cleanup_report(Some(&report));
    assert_eq!(clean.reclaimable_bytes, 11_000);
    assert_eq!(clean.safe_item_ids.len(), 2);
    assert_eq!(declutter.reclaimable_bytes, 5_000);
    assert_eq!(declutter.safe_reclaimable_bytes, 5_000);
    assert_eq!(declutter.safe_item_ids.len(), 1);
}

/// 验证存在历史干净均衡扫描缓存时，SmartCare 实时快速查杀检出的新恶意软件绝不会被静默丢弃。
#[test]
fn smart_care_malware_merge_preserves_live_detections_over_cached_balanced_scan() {
    use omm_domain::{
        MalwareDetectionLayer, MalwareRuleDbInfo, MalwareScanMode, MalwareScanReport,
        MalwareSeverity, MalwareThreat,
    };

    let engine = crate::OhMyMacEngine::with_providers(vec![]);
    let rule_db = MalwareRuleDbInfo {
        version: 1,
        published_epoch_secs: 1_700_000_000,
        rule_count: 7,
        hash_count: 3,
        source: "built-in".to_string(),
        key_id: "test".to_string(),
        bundle_sha256_hex: "a".repeat(64),
    };
    let cached_balanced = MalwareScanReport {
        mode: MalwareScanMode::Balanced,
        threats: Vec::new(),
        scanned_file_count: 10_000,
        scanned_archive_entries: 0,
        skipped_whitelisted_count: 0,
        restricted_dir_count: 0,
        rule_db: rule_db.clone(),
        warnings: Vec::new(),
        duration_ms: 500,
        scanned_at_epoch_secs: 1_700_000_000,
    };
    engine.store_malware_scan_report(&cached_balanced);

    let live_quick = MalwareScanReport {
        mode: MalwareScanMode::Quick,
        threats: vec![MalwareThreat {
            id: "thr-live-1".to_string(),
            rule_id: "OMM_HASH_EICAR".to_string(),
            rule_name: "EICAR".to_string(),
            family: "Test.EICAR".to_string(),
            severity: MalwareSeverity::High,
            layer: MalwareDetectionLayer::Sha256Hash,
            file_path: "/Users/demo/Downloads/new_eicar.com".to_string(),
            archive_member: None,
            sha256_hex: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
                .to_string(),
            file_size_bytes: 68,
            description: "live detection".to_string(),
            matched_indicators: vec!["sha256".to_string()],
            can_quarantine: true,
            protection_reason: None,
            detected_at_epoch_secs: 1_700_001_000,
        }],
        scanned_file_count: 800,
        scanned_archive_entries: 0,
        skipped_whitelisted_count: 0,
        restricted_dir_count: 0,
        rule_db,
        warnings: Vec::new(),
        duration_ms: 100,
        scanned_at_epoch_secs: 1_700_001_000,
    };

    let effective = engine.merge_and_store_smart_care_malware_scan(live_quick);
    assert_eq!(effective.threats.len(), 1);
    assert_eq!(effective.threats[0].id, "thr-live-1");
    let persisted = engine.last_malware_scan_report().expect("cached report");
    assert_eq!(persisted.threats.len(), 1);
}

/// 验证智能养护性能优化卡片将 128 GiB 物理内存格式化为 128 GB 而非十进制 137.44 GB。
#[test]
fn speed_up_card_formats_128_gib_physical_memory_in_binary_units() {
    let gib: u64 = 1_073_741_824;
    let available = (70.29 * (gib as f64)).round() as u64;
    let overview = MaintenanceOverview {
        tasks: Vec::new(),
        volumes: Vec::new(),
        ram_total_bytes: 128 * gib,
        ram_available_bytes: available,
        last_run_epoch_secs: None,
        recommended_task_count: 4,
    };

    let card = build_live_speed_up_card(&overview);
    assert!(
        card.detail.contains("70.29 GB / 128 GB"),
        "expected binary GiB formatting, got: {}",
        card.detail
    );
    assert!(
        !card.detail.contains("137.44 GB"),
        "must not format 128 GiB as decimal 137.44 GB: {}",
        card.detail
    );
}

/// 验证未运行智能养护扫描前，应用管理同步权威待更新数即可立即反映在健康评分与后续扫描中。
#[tokio::test]
async fn sync_software_updates_updates_pre_scan_health_score_and_subsequent_scan()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = crate::OhMyMacEngine::with_providers(vec![]);
    let pre_scan_score = engine.compute_health_score()?;
    let pre_factor = pre_scan_score
        .factors
        .iter()
        .find(|f| f.key == "outdated_software")
        .ok_or("missing outdated_software factor")?;
    assert_eq!(pre_factor.impact, 0);

    let pre_sync = engine.sync_smart_care_software_updates(
        143,
        vec![
            "brew:cask:orbstack".to_string(),
            "app:/Applications/Cursor.app".to_string(),
            "app:/Applications/Raycast.app".to_string(),
        ],
    )?;
    assert!(pre_sync.is_none());

    let score_before_scan = engine.compute_health_score()?;
    let factor_before_scan = score_before_scan
        .factors
        .iter()
        .find(|f| f.key == "outdated_software")
        .ok_or("missing outdated_software factor")?;
    assert_eq!(factor_before_scan.impact, -4);
    assert!(factor_before_scan.detail.contains("3 项"));

    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: false,
        include_performance: false,
        include_updates: true,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let scanned = engine
        .run_smart_care_scan(None, Some(prefs), |_| {})
        .await?;
    let scanned_update = scanned
        .cards
        .iter()
        .find(|c| c.dimension == SmartCareDimension::Update)
        .ok_or("missing update card after scan")?;
    assert_eq!(scanned_update.issue_count, 3);
    assert!(scanned_update.detail.contains("已盘点 143 项软件资产"));
    Ok(())
}

/// 验证应用管理同步权威待更新数与软件总数后，已有报告卡片、建议及冷重启持久化快照全部一致。
#[tokio::test]
async fn sync_software_updates_updates_report_recommendations_and_persists()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("smart-care-sync.sqlite3");
    let storage1 = std::sync::Arc::new(omm_storage::SqliteStorage::open(&db_path)?);
    let engine = crate::OhMyMacEngine::with_storage(vec![], storage1);
    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: false,
        include_performance: false,
        include_updates: true,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let _ = engine
        .run_smart_care_scan(None, Some(prefs), |_| {})
        .await?;

    let synced_three = engine
        .sync_smart_care_software_updates(
            143,
            vec![
                "brew:cask:orbstack".to_string(),
                "app:/Applications/Cursor.app".to_string(),
                "app:/Applications/Cursor.app".to_string(),
                "app:/Applications/Raycast.app".to_string(),
            ],
        )?
        .ok_or("expected report after syncing 3 updates")?;
    let three_card = synced_three
        .cards
        .iter()
        .find(|c| c.dimension == SmartCareDimension::Update)
        .ok_or("missing update card")?;
    assert_eq!(three_card.status, SmartCareDimensionStatus::Actionable);
    assert_eq!(three_card.issue_count, 3);
    assert_eq!(three_card.headline, "3 项可用更新");
    assert!(
        three_card
            .detail
            .contains("已盘点 143 项软件资产，其中 3 项")
    );
    assert!(
        synced_three
            .recommendations
            .iter()
            .any(|r| r.id == "rec:software_updates" && r.title.contains("3 项"))
    );

    let storage2 = std::sync::Arc::new(omm_storage::SqliteStorage::open(&db_path)?);
    let fresh_engine = crate::OhMyMacEngine::with_storage(vec![], storage2);
    let reloaded = fresh_engine
        .last_smart_care_report()?
        .ok_or("expected persisted smart_care_latest after cold restart")?;
    let reloaded_card = reloaded
        .cards
        .iter()
        .find(|c| c.dimension == SmartCareDimension::Update)
        .ok_or("missing update card on reload")?;
    assert_eq!(reloaded_card.issue_count, 3);
    assert!(reloaded_card.detail.contains("已盘点 143 项软件资产"));

    let synced_zero = fresh_engine
        .sync_smart_care_software_updates(143, vec![])?
        .ok_or("expected updated smart care report")?;
    let zero_card = synced_zero
        .cards
        .iter()
        .find(|c| c.dimension == SmartCareDimension::Update)
        .ok_or("missing update card")?;
    assert_eq!(zero_card.status, SmartCareDimensionStatus::Clean);
    assert_eq!(zero_card.issue_count, 0);
    assert!(!synced_zero.health_score.summary.contains("0 项"));
    assert!(
        !synced_zero
            .recommendations
            .iter()
            .any(|r| r.id == "rec:software_updates")
    );
    Ok(())
}

/// 验证统计用户可见软件总数时自动排除传递性 Homebrew Formula 依赖以与应用管理保持一致。
#[test]
fn count_primary_software_items_excludes_transitive_formula_dependencies() {
    let make_item = |id: &str,
                     source: omm_domain::InstallSource,
                     installed_on_request: Option<bool>|
     -> omm_domain::SoftwareItem {
        omm_domain::SoftwareItem {
            id: id.to_string(),
            name: id.to_string(),
            bundle_id: None,
            version: Some("1.0".to_string()),
            bundle_version: None,
            install_path: format!("/opt/homebrew/{id}"),
            resolved_path: None,
            source,
            architecture: omm_domain::BinaryArchitecture::AppleSilicon,
            disk_bytes: None,
            is_protected: false,
            brew_token: None,
            brew_tap: None,
            installed_on_request,
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: Vec::new(),
            last_used_epoch: None,
            app_group_ids: Vec::new(),
            requires_admin_upgrade: false,
            is_legacy_32bit: false,
            code_sign_status: omm_domain::CodeSignStatus::Unknown,
            signing_team_id: None,
            notarization_status: omm_domain::NotarizationStatus::Unknown,
        }
    };
    let items = vec![
        make_item("app1", omm_domain::InstallSource::AppBundle, None),
        make_item("cask1", omm_domain::InstallSource::HomebrewCask, Some(true)),
        make_item("fd", omm_domain::InstallSource::HomebrewFormula, Some(true)),
        make_item(
            "openssl",
            omm_domain::InstallSource::HomebrewFormula,
            Some(false),
        ),
    ];
    assert_eq!(crate::smart_care::count_primary_software_items(&items), 3);
}
