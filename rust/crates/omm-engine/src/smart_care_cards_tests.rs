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
