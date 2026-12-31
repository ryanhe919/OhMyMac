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
