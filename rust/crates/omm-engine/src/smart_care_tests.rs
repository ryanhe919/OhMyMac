//! 智能养护五维编排引擎、路径安全过滤、剪枝落盘、清理间隔与部分降级单元测试。

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use omm_domain::{
    ActivityModule, ActivityStatus, CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem,
    CleanupRiskLevel, MaintenanceRunRequest, MaintenanceTaskId, MaintenanceTaskStatus,
    NewActivityEvent, SmartCareDimension, SmartCareDimensionStatus, SmartCarePreferences,
};
use omm_storage::SqliteStorage;

use crate::OhMyMacEngine;
use crate::smart_care_cards::{
    UpdateCheckOutcome, build_update_card, is_safe_one_click_item, partition_cleanup_report,
};
use crate::smart_care_prune::compute_days_since_last_cleanup;

/// 构造用于测试安全过滤与分区逻辑的清理候选条目。
fn make_cleanup_item(
    id: &str,
    category: CleanupCategory,
    target_path: &str,
    risk: CleanupRiskLevel,
    action: CleanupActionKind,
    is_group_primary: bool,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "Test".to_string(),
        title: format!("Item {id}"),
        target_path: target_path.to_string(),
        resource_id: target_path.to_string(),
        size_bytes: 4_096,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk,
        action,
        recommended_selected: true,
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

/// 构建指向指定沙盒目录的隔离深度清理测试配置。
fn make_sandbox_cleanup_config(dirs: Vec<String>) -> CleanupConfig {
    CleanupConfig {
        stale_project_days: 30,
        project_roots: vec![],
        auto_detect_project_roots: false,
        scan_directories: dirs,
        duplicate_min_bytes: 1_024,
        large_file_min_bytes: 500_000_000,
        large_file_inactive_days: 90,
        docker_unused_days: 30,
        xcode_derived_data_days: 14,
        enabled_categories: CleanupCategory::all(),
        ignored_paths: vec![],
        enable_binary_slimming: false,
        preserved_languages: vec![],
    }
}

/// 验证智能养护扫描持久化至 SQLite、清理剪枝重算评分建议并在全新引擎实例重启后保持一致。
#[tokio::test]
async fn smart_care_prune_and_sqlite_snapshot_survive_fresh_engine_restart()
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

    let db_path = root.join("ohmymac-test.sqlite3");
    let storage1 = Arc::new(SqliteStorage::open(&db_path)?);
    let engine1 = OhMyMacEngine::with_storage(vec![], storage1);
    let cleanup_cfg = make_sandbox_cleanup_config(vec![
        docs.to_string_lossy().to_string(),
        downloads.to_string_lossy().to_string(),
    ]);
    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: true,
        include_clutter: true,
        deep_scan_enabled: false,
    };

    let progress_count = AtomicUsize::new(0);
    let report = engine1
        .run_smart_care_scan_with_cleanup_config(None, Some(prefs), Some(cleanup_cfg), |_| {
            progress_count.fetch_add(1, Ordering::Relaxed);
        })
        .await?;

    assert_eq!(report.cards.len(), 5);
    assert!(progress_count.load(Ordering::Relaxed) >= 4);
    assert_eq!(report.cards[4].status, SmartCareDimensionStatus::Actionable);
    assert_eq!(report.safe_actionable_item_ids.len(), 2);

    let pruned = engine1
        .prune_smart_care_report(report.safe_actionable_item_ids.clone())?
        .ok_or("expected pruned smart care report")?;
    assert!(pruned.safe_actionable_item_ids.is_empty());
    assert_eq!(pruned.total_reclaimable_bytes, 0);
    assert_eq!(pruned.cards[4].status, SmartCareDimensionStatus::Clean);
    assert!(pruned.cards[4].detail.contains("未发现冗余"));

    let storage2 = Arc::new(SqliteStorage::open(&db_path)?);
    let fresh_engine = OhMyMacEngine::with_storage(vec![], storage2);
    let reloaded = fresh_engine
        .last_smart_care_report()?
        .ok_or("expected persisted smart_care_latest on fresh engine")?;
    assert_eq!(reloaded, pruned);
    assert!(reloaded.safe_actionable_item_ids.is_empty());
    assert_eq!(reloaded.total_reclaimable_bytes, 0);
    Ok(())
}

/// 验证部分维度智能养护扫描不会覆盖深度清理已缓存的完整扫描报告。
#[tokio::test]
async fn partial_smart_care_scan_does_not_overwrite_cached_deep_cleanup_report()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x77u8; 2_048];
    fs::write(docs.join("keep.pdf"), &payload)?;
    fs::write(downloads.join("keep (1).pdf"), &payload)?;

    let engine = OhMyMacEngine::with_providers(vec![]);
    let full_cfg = make_sandbox_cleanup_config(vec![
        docs.to_string_lossy().to_string(),
        downloads.to_string_lossy().to_string(),
    ]);
    let mut dup_only_cfg = full_cfg.clone();
    dup_only_cfg.enabled_categories = vec![CleanupCategory::DuplicateFiles];
    let baseline = engine.scan_deep_cleanup(Some(dup_only_cfg), |_| {}).await?;
    assert_eq!(baseline.items.len(), 2);

    let partial_prefs = SmartCarePreferences {
        include_cleanup: true,
        include_protection: false,
        include_performance: false,
        include_updates: false,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let empty_cfg = make_sandbox_cleanup_config(vec![]);
    let _ = engine
        .run_smart_care_scan_with_cleanup_config(None, Some(partial_prefs), Some(empty_cfg), |_| {})
        .await?;

    let cached_after = engine
        .cached_cleanup_report()
        .ok_or("baseline cached report must remain intact")?;
    assert_eq!(cached_after.items.len(), baseline.items.len());
    Ok(())
}

/// 验证清理间隔计算忽略应用更新与失败或零释放记录，且不被大量非清理事件遮蔽。
#[test]
fn cleanup_recency_ignores_non_cleanup_failed_and_zero_item_events()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::with_providers(vec![]);
    assert_eq!(compute_days_since_last_cleanup(&engine), None);

    let _ = engine.record_activity(NewActivityEvent {
        module: ActivityModule::Applications,
        action: "app_upgrade".to_string(),
        title: "Upgrade app".to_string(),
        detail: None,
        reclaimed_bytes: 50_000,
        item_count: 1,
        status: ActivityStatus::Succeeded,
    })?;
    let _ = engine.record_activity(NewActivityEvent {
        module: ActivityModule::SmartCare,
        action: "smart_care_safe_clean".to_string(),
        title: "Failed clean".to_string(),
        detail: None,
        reclaimed_bytes: 100_000,
        item_count: 2,
        status: ActivityStatus::Failed,
    })?;
    let _ = engine.record_activity(NewActivityEvent {
        module: ActivityModule::Cleanup,
        action: "deep_cleanup".to_string(),
        title: "Zero clean".to_string(),
        detail: None,
        reclaimed_bytes: 0,
        item_count: 0,
        status: ActivityStatus::Succeeded,
    })?;
    assert_eq!(compute_days_since_last_cleanup(&engine), None);

    let _ = engine.record_activity(NewActivityEvent {
        module: ActivityModule::Cleanup,
        action: "deep_cleanup".to_string(),
        title: "Valid cleanup".to_string(),
        detail: None,
        reclaimed_bytes: 8_192,
        item_count: 1,
        status: ActivityStatus::Partial,
    })?;
    for idx in 0..60 {
        let _ = engine.record_activity(NewActivityEvent {
            module: ActivityModule::Applications,
            action: "app_upgrade".to_string(),
            title: format!("App upgrade {idx}"),
            detail: None,
            reclaimed_bytes: 0,
            item_count: 1,
            status: ActivityStatus::Succeeded,
        })?;
    }
    assert_eq!(compute_days_since_last_cleanup(&engine), Some(0));
    Ok(())
}

/// 验证部分更新源降级时仍保留另一来源发现的有效待更新数量而不退化为零。
#[test]
fn update_card_preserves_discovered_updates_on_partial_source_failure() {
    let partial_outcome = UpdateCheckOutcome {
        installed_count: 24,
        outdated_count: 2,
        unavailable_reason: Some("Homebrew 更新检查超时".to_string()),
    };
    let card = build_update_card(true, &partial_outcome);
    assert_eq!(card.dimension, SmartCareDimension::Update);
    assert_eq!(card.status, SmartCareDimensionStatus::Actionable);
    assert_eq!(card.issue_count, 2);
    assert!(card.detail.contains("Homebrew 更新检查超时"));

    let total_fail = UpdateCheckOutcome {
        installed_count: 24,
        outdated_count: 0,
        unavailable_reason: Some("网络不可达".to_string()),
    };
    let unavailable_card = build_update_card(true, &total_fail);
    assert_eq!(
        unavailable_card.status,
        SmartCareDimensionStatus::Unavailable
    );
    assert_eq!(unavailable_card.issue_count, 0);
}

/// 验证安全一键可执行判定严格拒绝非安全路径、穿越路径、受保护路径与不可逆动作。
#[test]
fn safe_one_click_filter_rejects_unsafe_paths_and_irreversible_items() {
    let safe_trash = make_cleanup_item(
        "safe-trash",
        CleanupCategory::SystemAndAppCaches,
        "/private/tmp/omm-safe-cache",
        CleanupRiskLevel::Safe,
        CleanupActionKind::MoveToTrash,
        false,
    );
    assert!(is_safe_one_click_item(&safe_trash));

    let mut bad_paths: Vec<String> = vec![
        String::new(),
        "   ".to_string(),
        "relative/cache".to_string(),
        "/private/tmp/../System/Library".to_string(),
        "/private/tmp/./cache".to_string(),
        "/System/Applications/Safari.app".to_string(),
        "/private/etc/hosts".to_string(),
        "/Users/demo/repo/.git/HEAD".to_string(),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        bad_paths.push(
            std::path::PathBuf::from(home)
                .join(".ssh/id_ed25519")
                .to_string_lossy()
                .to_string(),
        );
    }
    for bad_path in &bad_paths {
        let item = make_cleanup_item(
            "bad-path",
            CleanupCategory::SystemAndAppCaches,
            bad_path,
            CleanupRiskLevel::Safe,
            CleanupActionKind::MoveToTrash,
            false,
        );
        assert!(
            !is_safe_one_click_item(&item),
            "must reject unsafe path: {bad_path:?}"
        );
    }

    for irreversible in [
        CleanupActionKind::EmptyTrashVolume,
        CleanupActionKind::TimeMachineThinSnapshots,
        CleanupActionKind::DockerImageRemove,
        CleanupActionKind::XcodeUnavailableSimulatorsPrune,
        CleanupActionKind::RemoveAppLanguages,
        CleanupActionKind::ThinUniversalBinary,
        CleanupActionKind::AdvisoryOnly,
    ] {
        let item = make_cleanup_item(
            "irrev",
            CleanupCategory::SystemAndAppCaches,
            "/private/tmp/omm-irrev",
            CleanupRiskLevel::Safe,
            irreversible,
            false,
        );
        assert!(!is_safe_one_click_item(&item));
    }

    let review_trash = make_cleanup_item(
        "review-trash",
        CleanupCategory::LargeOldFiles,
        "/private/tmp/omm-review",
        CleanupRiskLevel::ReviewRequired,
        CleanupActionKind::MoveToTrash,
        false,
    );
    let report = omm_domain::CleanupScanReport {
        items: vec![safe_trash, review_trash],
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
    assert_eq!(clean.safe_item_ids, vec!["safe-trash".to_string()]);
    assert!(declutter.safe_item_ids.is_empty());
}

/// 验证智能养护 SpeedUp 卡片已接入真实维护概览且性能维护运行后自动落盘活动历史。
#[tokio::test]
async fn smart_care_speed_up_slot_is_live_and_records_performance_activity()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::with_providers(vec![]);
    let overview = engine.maintenance_overview().await;
    assert_eq!(overview.tasks.len(), 8);
    assert_eq!(overview.recommended_task_count, 4);
    assert!(!overview.volumes.is_empty());

    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: false,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let report = engine
        .run_smart_care_scan_with_cleanup_config(
            None,
            Some(prefs),
            Some(make_sandbox_cleanup_config(vec![])),
            |_| {},
        )
        .await?;
    assert_eq!(report.cards[1].dimension, SmartCareDimension::Protect);
    assert_eq!(report.cards[1].target_section, "protection");
    assert_ne!(
        report.cards[1].status,
        SmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].dimension, SmartCareDimension::SpeedUp);
    assert_ne!(
        report.cards[2].status,
        SmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].target_section, "performance");
    assert_eq!(report.cards[2].status, SmartCareDimensionStatus::Actionable);

    assert!(
        engine
            .run_maintenance_tasks(
                MaintenanceRunRequest {
                    task_ids: vec![],
                    target_volume: None,
                    operation_id: None,
                },
                |_| {},
            )
            .await
            .is_err()
    );

    let blocked_report = engine
        .run_maintenance_tasks(
            MaintenanceRunRequest {
                task_ids: vec![MaintenanceTaskId::ReindexSpotlight],
                target_volume: Some("/System/Volumes/VM".to_string()),
                operation_id: Some("eng-maint-sec".to_string()),
            },
            |_| {},
        )
        .await?;
    assert_eq!(blocked_report.blocked_count, 1);
    assert_eq!(
        blocked_report.results[0].status,
        MaintenanceTaskStatus::Blocked
    );

    let perf_events = engine.list_activities(10, Some(ActivityModule::Performance))?;
    assert_eq!(perf_events.len(), 1);
    assert_eq!(perf_events[0].module, ActivityModule::Performance);

    let pre_cancel_id = "eng-early-cancel-op".to_string();
    assert!(!engine.cancel_operation(&pre_cancel_id));
    let cancelled_report = engine
        .run_maintenance_tasks(
            MaintenanceRunRequest {
                task_ids: vec![MaintenanceTaskId::PeriodicMaintenance],
                target_volume: None,
                operation_id: Some(pre_cancel_id),
            },
            |_| {},
        )
        .await?;
    assert_eq!(cancelled_report.blocked_count, 0);
    assert_eq!(
        cancelled_report.results[0].status,
        MaintenanceTaskStatus::Cancelled
    );
    let updated_perf = engine.list_activities(10, Some(ActivityModule::Performance))?;
    assert_eq!(updated_perf.len(), 2);
    assert_eq!(updated_perf[0].status, ActivityStatus::Cancelled);
    Ok(())
}

/// 验证只读定时扫描与巡检记录绝不重置清理养护间隔天数。
#[test]
fn cleanup_recency_excludes_read_only_scheduled_scan_and_check_actions()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::with_providers(vec![]);
    for action in [
        "scheduled_smart_care_scan",
        "scheduled_health_check",
        "manual_smart_care_scan",
        "deep_cleanup_check",
    ] {
        let _ = engine.record_activity(NewActivityEvent {
            module: ActivityModule::SmartCare,
            action: action.to_string(),
            title: format!("Read-only {action}"),
            detail: None,
            reclaimed_bytes: 0,
            item_count: 12,
            status: ActivityStatus::Succeeded,
        })?;
    }
    assert_eq!(compute_days_since_last_cleanup(&engine), None);

    let _ = engine.record_activity(NewActivityEvent {
        module: ActivityModule::SmartCare,
        action: "smart_care_safe_clean".to_string(),
        title: "Real cleanup".to_string(),
        detail: None,
        reclaimed_bytes: 4_096,
        item_count: 1,
        status: ActivityStatus::Succeeded,
    })?;
    assert_eq!(compute_days_since_last_cleanup(&engine), Some(0));
    Ok(())
}

/// 验证冷启动软件清单回填持有写锁并递增代际计数，且应用瘦身/TimeMachine/Homebrew 动作精准对账。
#[tokio::test]
async fn inventory_seed_bumps_generation_and_internal_action_reconcile_handles_special_actions()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let sample_app = omm_domain::SoftwareItem {
        id: "app:demo".to_string(),
        name: "Demo".to_string(),
        bundle_id: Some("com.example.demo".to_string()),
        version: Some("1.0".to_string()),
        bundle_version: Some("1".to_string()),
        install_path: "/Applications/Demo.app".to_string(),
        resolved_path: None,
        source: omm_domain::InstallSource::AppBundle,
        architecture: omm_domain::BinaryArchitecture::Universal,
        disk_bytes: Some(10_000),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        is_legacy_32bit: false,
        code_sign_status: omm_domain::CodeSignStatus::SignedValid,
        signing_team_id: Some("TEAM123".to_string()),
        notarization_status: omm_domain::NotarizationStatus::Notarized,
    };
    engine.persist_software_snapshot(std::slice::from_ref(&sample_app));
    let gen_before = engine.inventory_generation.load(Ordering::SeqCst);

    let orchestrator = crate::SmartCareOrchestrator::new(&engine);
    let cancel = crate::cancellation::CancellationSignal::new();
    let loaded = orchestrator
        .run_scan(
            None,
            Some(SmartCarePreferences {
                include_cleanup: false,
                include_protection: false,
                include_performance: false,
                include_updates: true,
                include_clutter: false,
                deep_scan_enabled: false,
            }),
            None,
            |_| {},
        )
        .await?;
    assert!(!loaded.cards.is_empty());
    assert!(engine.inventory_generation.load(Ordering::SeqCst) > gen_before);
    assert_eq!(engine.cached_software().len(), 1);
    assert!(!cancel.is_cancelled());

    let _ = engine
        .persistent_store
        .save_scan_snapshot("software_security_fingerprints", "{}");
    let _ = engine.persistent_store.save_scan_snapshot(
        crate::smart_care::SNAPSHOT_KEY_OUTDATED_CACHE,
        r#"{"ids":[]}"#,
    );

    let slim_req = omm_domain::CleanupActionRequest {
        item_id: "slim:demo".to_string(),
        action: CleanupActionKind::ThinUniversalBinary,
        resource_id: "slim:demo".to_string(),
        target_path: "/Applications/Demo.app".to_string(),
    };
    engine.reconcile_cleanup_action_outcome(&slim_req);
    assert!(
        engine
            .persistent_store
            .load_scan_snapshot("software_security_fingerprints")?
            .is_none()
    );
    assert!(
        engine
            .persistent_store
            .load_scan_snapshot(crate::smart_care::SNAPSHOT_KEY_OUTDATED_CACHE)?
            .is_none()
    );
    let cached_after = engine.cached_software();
    assert_eq!(cached_after.len(), 1);
    assert_eq!(
        cached_after[0].code_sign_status,
        omm_domain::CodeSignStatus::Unknown
    );
    assert!(cached_after[0].disk_bytes.is_none());
    Ok(())
}
