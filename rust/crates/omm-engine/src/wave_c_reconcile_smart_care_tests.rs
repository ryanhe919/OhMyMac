//! 覆盖跨模块缓存对账、智能养护评分因子、五维卡片构建与实时维度同步剪枝的单元测试。

use std::fs;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel, CleanupScanReport, HealthGrade, RecommendationPriority,
    SmartCareDimension, SmartCareDimensionStatus, SmartCarePreferences,
};
use tempfile::tempdir;

use crate::OhMyMacEngine;
use crate::smart_care_cards::{
    PartitionMetrics, UpdateCheckOutcome, build_all_dimension_cards,
    build_smart_care_cleanup_config, extract_score_inputs, partition_cleanup_report,
    report_has_permission_warnings,
};
use crate::smart_care_score::{
    HealthScoreSignals, build_recommendations, compute_health_score_from_signals,
    format_compact_bytes, format_memory_bytes_binary, read_unix_statvfs,
};

/// 构造用于跨模块对账与智能养护测试的清理候选条目。
fn make_cleanup_item(
    id: &str,
    category: CleanupCategory,
    action: CleanupActionKind,
    target_path: &str,
    resource_id: &str,
    size_bytes: u64,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "fixture".to_string(),
        title: id.to_string(),
        target_path: target_path.to_string(),
        resource_id: resource_id.to_string(),
        size_bytes,
        last_modified_epoch_secs: Some(1_750_000_000),
        inactive_days: Some(30),
        risk: CleanupRiskLevel::Safe,
        action,
        recommended_selected: true,
        reason: "test fixture".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    }
}

/// 构造用于持久化快照与对账测试的完整深度清理扫描报告。
fn make_cleanup_report(items: Vec<CleanupItem>, warnings: Vec<String>) -> CleanupScanReport {
    let total: u64 = items.iter().map(|i| i.size_bytes).sum();
    CleanupScanReport {
        items,
        category_summaries: CleanupCategory::all()
            .into_iter()
            .map(|category| CategorySummary {
                category,
                item_count: 0,
                reclaimable_bytes: 0,
                protected_count: 0,
                status_note: None,
            })
            .collect(),
        total_reclaimable_bytes: total,
        safe_reclaimable_bytes: total,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings,
        duration_ms: 2,
    }
}

/// 构造覆盖废纸篓、应用瘦身、Docker 与 TimeMachine 动作的综合对账清理项列表。
fn make_reconcile_fixture_items(app_str: &str) -> Vec<CleanupItem> {
    vec![
        make_cleanup_item(
            "trash:vol1",
            CleanupCategory::SystemAndAppCaches,
            CleanupActionKind::EmptyTrashVolume,
            "/Volumes/Data/.Trash",
            "vol1",
            4096,
        ),
        make_cleanup_item(
            "slim:demo",
            CleanupCategory::SystemAndAppCaches,
            CleanupActionKind::ThinUniversalBinary,
            app_str,
            "slim:demo",
            8192,
        ),
        make_cleanup_item(
            "docker:img:1",
            CleanupCategory::DockerSlimming,
            CleanupActionKind::DockerImageRemove,
            "docker://img/1",
            "sha256:abc",
            16384,
        ),
        make_cleanup_item(
            "tm:delete:2026-01-01",
            CleanupCategory::SystemAndAppCaches,
            CleanupActionKind::TimeMachineThinSnapshots,
            "timemachine://snapshot/2026-01-01",
            "tm:delete:2026-01-01",
            1024,
        ),
        make_cleanup_item(
            "tm:delete:2026-01-02",
            CleanupCategory::SystemAndAppCaches,
            CleanupActionKind::TimeMachineThinSnapshots,
            "timemachine://snapshot/2026-01-02",
            "tm:delete:2026-01-02",
            1024,
        ),
        make_cleanup_item(
            "tm:thin:default",
            CleanupCategory::SystemAndAppCaches,
            CleanupActionKind::TimeMachineThinSnapshots,
            "timemachine://thin/default",
            "tm:thin:default",
            2048,
        ),
    ]
}

/// 验证深度清理动作回执对单卷废纸篓、应用瘦身、快照单删与通用资源标识的精确对账分支。
#[tokio::test]
async fn reconcile_cleanup_actions_and_space_lens_invalidation()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;
    let app_dir = tmp.path().join("Demo.app");
    fs::create_dir_all(&app_dir)?;
    fs::write(app_dir.join("bin"), vec![1_u8; 2048])?;
    let app_str = app_dir.to_string_lossy().to_string();

    let sl = engine
        .scan_space_lens(tmp.path().to_path_buf(), None, |_| {})
        .await?;
    assert!(!sl.session_id.is_empty());

    let report = make_cleanup_report(make_reconcile_fixture_items(&app_str), Vec::new());
    engine.persist_cleanup_snapshot(&report);

    engine.reconcile_cleanup_action_outcome(&CleanupActionRequest {
        item_id: "trash:vol1".to_string(),
        action: CleanupActionKind::EmptyTrashVolume,
        resource_id: "vol1".to_string(),
        target_path: "/Volumes/Data/.Trash".to_string(),
    });
    engine.reconcile_cleanup_action_outcome(&CleanupActionRequest {
        item_id: "docker:img:1".to_string(),
        action: CleanupActionKind::DockerImageRemove,
        resource_id: "sha256:abc".to_string(),
        target_path: "docker://img/1".to_string(),
    });
    engine.reconcile_cleanup_action_outcome(&CleanupActionRequest {
        item_id: "tm:delete:2026-01-01".to_string(),
        action: CleanupActionKind::TimeMachineThinSnapshots,
        resource_id: "tm:delete:2026-01-01".to_string(),
        target_path: "timemachine://snapshot/2026-01-01".to_string(),
    });
    engine.reconcile_cleanup_action_outcome(&CleanupActionRequest {
        item_id: "slim:demo".to_string(),
        action: CleanupActionKind::ThinUniversalBinary,
        resource_id: "slim:demo".to_string(),
        target_path: app_str,
    });
    assert!(engine.space_lens_session_summary().is_none());

    let remaining = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected persisted report")?;
    assert_eq!(remaining.items.len(), 2);
    assert!(
        remaining
            .items
            .iter()
            .any(|i| i.id == "tm:delete:2026-01-02")
    );
    assert!(remaining.items.iter().any(|i| i.id == "tm:thin:default"));
    Ok(())
}

/// 验证杂乱忽略定向裁剪、空废纸篓全局收集与 iCloud 驱逐对账不误伤无关维度。
#[tokio::test]
async fn reconcile_declutter_ignore_trash_empty_and_cloud_eviction()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    engine.prune_smart_care_declutter_for_ignored_target("");
    engine.prune_smart_care_declutter_for_ignored_target("/tmp/no-report");

    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: false,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let mut base_report = engine
        .run_smart_care_scan(Some("sc-rec-1".to_string()), Some(prefs), |_| {})
        .await?;
    base_report.cleanup_report = Some(make_cleanup_report(
        vec![
            make_cleanup_item(
                "dup:1",
                CleanupCategory::DuplicateFiles,
                CleanupActionKind::MoveToTrash,
                "/Users/demo/Downloads/dup.iso",
                "res-dup",
                10_000,
            ),
            make_cleanup_item(
                "trash:main",
                CleanupCategory::SystemAndAppCaches,
                CleanupActionKind::EmptyTrashVolume,
                "/Users/demo/.Trash",
                "trash-main",
                5_000,
            ),
            make_cleanup_item(
                "icloud:doc",
                CleanupCategory::LargeOldFiles,
                CleanupActionKind::MoveToTrash,
                "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/big.mov",
                "",
                20_000,
            ),
        ],
        Vec::new(),
    ));
    engine.store_smart_care_report(&base_report);

    engine.prune_smart_care_declutter_for_ignored_target("/Users/demo/Downloads/dup.iso");
    let after_ignore = engine
        .last_smart_care_report()?
        .ok_or("expected smart care report")?;
    let remaining_ids: Vec<&str> = after_ignore
        .cleanup_report
        .as_ref()
        .map(|r| r.items.iter().map(|i| i.id.as_str()).collect())
        .unwrap_or_default();
    assert!(!remaining_ids.contains(&"dup:1"));
    assert!(remaining_ids.contains(&"trash:main"));

    let after_evict = engine
        .reconcile_evicted_cloud_paths(vec![
            "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/big.mov".to_string(),
        ])?
        .ok_or("expected report after evict")?;
    assert_eq!(
        after_evict.cleanup_report.as_ref().map(|r| r.items.len()),
        Some(1)
    );

    let after_trash = engine
        .reconcile_removed_paths(Vec::new(), Vec::new(), true)?
        .ok_or("expected report after trash empty")?;
    assert_eq!(
        after_trash.cleanup_report.as_ref().map(|r| r.items.len()),
        Some(0)
    );
    Ok(())
}

/// 验证健康评分全区间边界因子、全部评级摘要分支、建议生成与字节容量格式化函数。
#[test]
fn smart_care_score_all_bands_recommendations_and_formatters() {
    #[cfg(unix)]
    {
        assert!(read_unix_statvfs("/").is_some());
        assert!(read_unix_statvfs("/nonexistent/statvfs/mount").is_none());
    }

    assert_eq!(format_compact_bytes(42), "42 B");
    assert_eq!(format_compact_bytes(2_500), "2 KB");
    assert_eq!(format_compact_bytes(3_500_000), "3.5 MB");
    assert_eq!(format_compact_bytes(4_250_000_000), "4.25 GB");

    assert_eq!(format_memory_bytes_binary(512), "512 B");
    assert_eq!(format_memory_bytes_binary(2048), "2 KB");
    assert_eq!(format_memory_bytes_binary(1_572_864), "1.5 MB");
    assert_eq!(format_memory_bytes_binary(17_179_869_184), "16 GB");
    assert_eq!(format_memory_bytes_binary(2_199_023_255_552), "2 TB");

    let healthy = HealthScoreSignals {
        disk_free_bytes: Some(400_000_000_000),
        disk_total_bytes: Some(500_000_000_000),
        days_since_last_cleanup: Some(2),
        outdated_count: 0,
        reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        declutter_issue_count: 0,
        malware_threat_count: 0,
        has_permission_warnings: false,
    };
    let score_ok = compute_health_score_from_signals(&healthy);
    assert_eq!(score_ok.score, 100);
    assert_eq!(score_ok.grade, HealthGrade::Excellent);
    let healthy_recs = build_recommendations(&healthy);
    assert_eq!(healthy_recs.len(), 1);
    assert_eq!(healthy_recs[0].id, "rec:healthy");
    assert_eq!(healthy_recs[0].priority, RecommendationPriority::Low);

    for (free, total, days, outdated, junk, threats) in [
        (None, None, None, 2, 0, 0),
        (Some(0), Some(0), Some(14), 5, 1_000_000_000, 0),
        (Some(18), Some(100), Some(30), 10, 5_000_000_000, 0),
        (Some(11), Some(100), Some(60), 0, 12_000_000_000, 0),
        (Some(6), Some(100), Some(1), 0, 0, 1),
        (Some(2), Some(100), Some(90), 12, 25_000_000_000, 2),
    ] {
        let sig = HealthScoreSignals {
            disk_free_bytes: free,
            disk_total_bytes: total,
            days_since_last_cleanup: days,
            outdated_count: outdated,
            reclaimable_bytes: junk,
            safe_reclaimable_bytes: junk / 2,
            declutter_issue_count: if junk > 0 { 3 } else { 0 },
            malware_threat_count: threats,
            has_permission_warnings: threats > 0,
        };
        let s = compute_health_score_from_signals(&sig);
        assert!(s.score <= 100);
        assert!(!s.summary.is_empty());
        assert!(!build_recommendations(&sig).is_empty());
    }
}

/// 验证智能养护深度配置收紧、非文件系统条目分区、五维卡片不可用态与更新缓存同步。
#[tokio::test]
async fn smart_care_cards_partition_and_prune_sync_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let prefs = SmartCarePreferences {
        include_cleanup: true,
        include_protection: true,
        include_performance: true,
        include_updates: true,
        include_clutter: true,
        deep_scan_enabled: true,
    };
    let clamped = build_smart_care_cleanup_config(CleanupConfig::default(), &prefs);
    assert!(clamped.stale_project_days <= 14);
    assert!(clamped.large_file_inactive_days <= 30);

    let mut protected_item = make_cleanup_item(
        "prot-1",
        CleanupCategory::SystemAndAppCaches,
        CleanupActionKind::MoveToTrash,
        "/System/Library",
        "",
        1024,
    );
    protected_item.risk = CleanupRiskLevel::Protected;
    let non_fs_declutter = make_cleanup_item(
        "nonfs:dup",
        CleanupCategory::DuplicateFiles,
        CleanupActionKind::MoveToTrash,
        "virtual://dup/1",
        "",
        2048,
    );
    let report = make_cleanup_report(
        vec![protected_item, non_fs_declutter],
        vec!["需要完全磁盘访问权限".to_string()],
    );
    assert!(report_has_permission_warnings(&report));
    let (clean_m, declutter_m) = partition_cleanup_report(Some(&report));
    assert_eq!(clean_m.issue_count, 0);
    assert_eq!(declutter_m.issue_count, 1);

    let cards = build_all_dimension_cards(
        &prefs,
        &PartitionMetrics::default(),
        &PartitionMetrics::default(),
        &UpdateCheckOutcome {
            installed_count: 10,
            outdated_count: 0,
            unavailable_reason: Some("offline".to_string()),
        },
        None,
        None,
    )
    .into_vec();
    assert_eq!(cards[0].status, SmartCareDimensionStatus::Clean);
    assert_eq!(cards[1].status, SmartCareDimensionStatus::Unavailable);
    assert_eq!(cards[2].status, SmartCareDimensionStatus::Unavailable);
    assert_eq!(cards[3].status, SmartCareDimensionStatus::Unavailable);
    assert_eq!(cards[4].status, SmartCareDimensionStatus::Clean);

    let engine = OhMyMacEngine::new_in_memory()?;
    assert!(
        engine
            .prune_smart_care_report(vec!["x".to_string()])?
            .is_none()
    );
    let _ = engine.sync_smart_care_software_updates(15, vec!["brew:rg".to_string()])?;
    let sc = engine
        .run_smart_care_scan(
            Some("sc-cache-hit".to_string()),
            Some(SmartCarePreferences {
                include_cleanup: false,
                include_protection: false,
                include_performance: false,
                include_updates: true,
                include_clutter: false,
                deep_scan_enabled: false,
            }),
            |_| {},
        )
        .await?;
    let (_, _, outdated_in, _, _) = extract_score_inputs(&engine, Some(&sc));
    assert_eq!(outdated_in, 1);
    let synced_live = engine
        .sync_smart_care_live_dimensions(false, 0)
        .await?
        .ok_or("expected live synced report")?;
    assert_eq!(synced_live.cards[3].dimension, SmartCareDimension::Update);
    let zero_upd = engine
        .sync_smart_care_software_updates(15, Vec::new())?
        .ok_or("expected zero-update synced report")?;
    assert_eq!(zero_upd.cards[3].issue_count, 0);
    Ok(())
}
