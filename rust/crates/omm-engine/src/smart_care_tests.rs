//! 智能养护五维编排引擎、互斥分区统计与一键安全过滤单元测试。

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use omm_domain::{
    ActivityModule, ActivityStatus, CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem,
    CleanupRiskLevel, NewActivityEvent, SmartCareDimension, SmartCareDimensionStatus,
    SmartCarePreferences,
};

use crate::OhMyMacEngine;
use crate::smart_care_cards::{is_safe_one_click_item, partition_cleanup_report};

/// 构造用于测试安全过滤与分区逻辑的清理候选条目。
fn make_cleanup_item(
    id: &str,
    category: CleanupCategory,
    risk: CleanupRiskLevel,
    action: CleanupActionKind,
    is_group_primary: bool,
    recommended_selected: bool,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "Test".to_string(),
        title: format!("Item {id}"),
        target_path: format!("/private/tmp/{id}"),
        resource_id: format!("/private/tmp/{id}"),
        size_bytes: 4_096,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk,
        action,
        recommended_selected,
        reason: "Unit test fixture".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    }
}

/// 验证智能养护单次扫描互斥划分清理与杂乱整理、不重复计数、正确落盘且槽位诚实。
#[tokio::test]
async fn smart_care_scan_partitions_clean_and_declutter_without_double_counting()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x5Au8; 2_048];
    fs::write(docs.join("spec.pdf"), &payload)?;
    fs::write(downloads.join("spec (1).pdf"), &payload)?;
    fs::write(downloads.join("Tool-1.0.0.dmg"), vec![1u8; 4_096])?;
    fs::write(downloads.join("Tool-2.0.0.dmg"), vec![2u8; 4_096])?;

    let engine = OhMyMacEngine::with_providers(vec![]);
    let cleanup_cfg = CleanupConfig {
        stale_project_days: 30,
        project_roots: vec![],
        auto_detect_project_roots: false,
        scan_directories: vec![
            docs.to_string_lossy().to_string(),
            downloads.to_string_lossy().to_string(),
        ],
        duplicate_min_bytes: 1_024,
        large_file_min_bytes: 500_000_000,
        large_file_inactive_days: 90,
        docker_unused_days: 30,
        xcode_derived_data_days: 14,
        enabled_categories: CleanupCategory::all(),
        ignored_paths: vec![],
    };

    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: true,
        include_clutter: true,
        deep_scan_enabled: false,
    };

    let progress_count = AtomicUsize::new(0);
    let report = engine
        .run_smart_care_scan_with_cleanup_config(
            Some("op-sc-test".to_string()),
            Some(prefs),
            Some(cleanup_cfg),
            |_| {
                progress_count.fetch_add(1, Ordering::Relaxed);
            },
        )
        .await?;

    assert_eq!(report.cards.len(), 5);
    assert!(progress_count.load(Ordering::Relaxed) >= 4);
    assert_eq!(report.cards[0].dimension, SmartCareDimension::Clean);
    assert_eq!(report.cards[0].status, SmartCareDimensionStatus::Skipped);
    assert_eq!(report.cards[1].dimension, SmartCareDimension::Protect);
    assert_eq!(
        report.cards[1].status,
        SmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[1].issue_count, 0);
    assert_eq!(report.cards[2].dimension, SmartCareDimension::SpeedUp);
    assert_eq!(
        report.cards[2].status,
        SmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].reclaimable_bytes, 0);
    assert_eq!(report.cards[3].dimension, SmartCareDimension::Update);
    assert_eq!(report.cards[4].dimension, SmartCareDimension::Declutter);
    assert_eq!(report.cards[4].status, SmartCareDimensionStatus::Actionable);
    assert_eq!(
        report.total_reclaimable_bytes,
        report.cards[0].reclaimable_bytes + report.cards[4].reclaimable_bytes
    );
    assert_eq!(report.safe_actionable_item_ids.len(), 2);

    let reloaded = engine.last_smart_care_report()?;
    assert_eq!(reloaded, Some(report));

    let before_score = engine.compute_health_score()?;
    let _ = engine.record_activity(NewActivityEvent {
        module: ActivityModule::SmartCare,
        action: "smart_care_safe_clean".to_string(),
        title: "安全清理测试".to_string(),
        detail: None,
        reclaimed_bytes: 6_144,
        item_count: 2,
        status: ActivityStatus::Succeeded,
    })?;
    let after_score = engine.compute_health_score()?;
    assert!(after_score.score >= before_score.score);
    Ok(())
}

/// 验证安全一键可执行判定严格拒绝不可逆动作、需复核、受保护与主副本条目。
#[test]
fn safe_one_click_filter_rejects_unsafe_and_irreversible_items() {
    let safe_trash = make_cleanup_item(
        "safe-trash",
        CleanupCategory::SystemAndAppCaches,
        CleanupRiskLevel::Safe,
        CleanupActionKind::MoveToTrash,
        false,
        true,
    );
    assert!(is_safe_one_click_item(&safe_trash));

    let review_trash = make_cleanup_item(
        "review-trash",
        CleanupCategory::LargeOldFiles,
        CleanupRiskLevel::ReviewRequired,
        CleanupActionKind::MoveToTrash,
        false,
        true,
    );
    assert!(!is_safe_one_click_item(&review_trash));

    let protected = make_cleanup_item(
        "protected",
        CleanupCategory::StaleProjectArtifacts,
        CleanupRiskLevel::Protected,
        CleanupActionKind::MoveToTrash,
        false,
        true,
    );
    assert!(!is_safe_one_click_item(&protected));

    let group_primary = make_cleanup_item(
        "primary",
        CleanupCategory::DuplicateFiles,
        CleanupRiskLevel::Safe,
        CleanupActionKind::MoveToTrash,
        true,
        true,
    );
    assert!(!is_safe_one_click_item(&group_primary));

    for irreversible in [
        CleanupActionKind::EmptyTrashVolume,
        CleanupActionKind::TimeMachineThinSnapshots,
        CleanupActionKind::DockerImageRemove,
        CleanupActionKind::DockerVolumeRemove,
        CleanupActionKind::XcodeUnavailableSimulatorsPrune,
        CleanupActionKind::OllamaModelRemove,
        CleanupActionKind::AdvisoryOnly,
    ] {
        let item = make_cleanup_item(
            "irrev",
            CleanupCategory::SystemAndAppCaches,
            CleanupRiskLevel::Safe,
            irreversible,
            false,
            true,
        );
        assert!(!is_safe_one_click_item(&item));
    }

    let report = omm_domain::CleanupScanReport {
        items: vec![safe_trash, review_trash, protected, group_primary],
        category_summaries: Vec::new(),
        total_reclaimable_bytes: 8_192,
        safe_reclaimable_bytes: 4_096,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 1,
    };
    let (clean, declutter) = partition_cleanup_report(Some(&report));
    assert_eq!(clean.issue_count, 1);
    assert_eq!(clean.safe_item_count, 1);
    assert_eq!(clean.safe_item_ids, vec!["safe-trash".to_string()]);
    assert_eq!(declutter.issue_count, 1);
    assert_eq!(declutter.safe_item_count, 0);
    assert!(declutter.safe_item_ids.is_empty());
}
