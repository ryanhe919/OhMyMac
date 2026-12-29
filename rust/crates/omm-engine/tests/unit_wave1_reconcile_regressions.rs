//! 验证波次 1 跨模块对账回归：冷启动快照裁剪、实时告警消解、iCloud 驱逐隔离、按卷废纸篓、粉碎与空间透镜联动。

use std::error::Error;
use std::fs;
use std::sync::Arc;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel,
    CleanupScanReport, MalwareDetectionLayer, MalwareSeverity, MalwareThreat, RealtimeAlertSource,
    RealtimeMalwareAlert, ShredOverwriteMode,
};
use omm_engine::OhMyMacEngine;
use omm_storage::SqliteStorage;

type TestResult = Result<(), Box<dyn Error>>;

/// 构造单条通用深度清理条目夹具。
fn make_cleanup_item(
    id: &str,
    category: CleanupCategory,
    target_path: &str,
    size_bytes: u64,
    action: CleanupActionKind,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "Test".to_string(),
        title: id.to_string(),
        target_path: target_path.to_string(),
        resource_id: target_path.to_string(),
        size_bytes,
        last_modified_epoch_secs: None,
        inactive_days: Some(30),
        risk: CleanupRiskLevel::Safe,
        action,
        recommended_selected: action == CleanupActionKind::MoveToTrash,
        reason: "fixture".to_string(),
        rebuild_hint: None,
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: Vec::new(),
    }
}

/// 构造包含给定条目的深度清理扫描报告夹具。
fn make_cleanup_report(items: Vec<CleanupItem>) -> CleanupScanReport {
    let total: u64 = items.iter().map(|i| i.size_bytes).sum();
    let summaries = CleanupCategory::all()
        .into_iter()
        .map(|category| CategorySummary {
            category,
            item_count: items.iter().filter(|i| i.category == category).count() as u32,
            reclaimable_bytes: items
                .iter()
                .filter(|i| i.category == category)
                .map(|i| i.size_bytes)
                .sum(),
            protected_count: 0,
            status_note: None,
        })
        .collect();
    CleanupScanReport {
        items,
        category_summaries: summaries,
        total_reclaimable_bytes: total,
        safe_reclaimable_bytes: total,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 4,
    }
}

/// 构造活跃实时恶意威胁告警夹具。
fn make_realtime_alert(id: &str, file_path: &str, sha256: &str) -> RealtimeMalwareAlert {
    RealtimeMalwareAlert {
        id: id.to_string(),
        source: RealtimeAlertSource::FSEventsRealtime,
        threat: MalwareThreat {
            id: format!("thr-{id}"),
            rule_id: "RULE_RT".to_string(),
            rule_name: "RT Threat".to_string(),
            family: "Test".to_string(),
            severity: MalwareSeverity::High,
            layer: MalwareDetectionLayer::Sha256Hash,
            file_path: file_path.to_string(),
            archive_member: None,
            sha256_hex: sha256.to_string(),
            file_size_bytes: 68,
            description: "fixture".to_string(),
            matched_indicators: Vec::new(),
            can_quarantine: true,
            protection_reason: None,
            detected_at_epoch_secs: 1_775_000_000,
        },
        detected_at_epoch_secs: 1_775_000_000,
        acknowledged: false,
        quarantined: false,
    }
}

/// 验证冷启动内存为空时 `reconcile_removed_paths` 会裁剪 SQLite 深度清理快照，并独立消解无扫描报告的实时告警。
#[test]
fn cold_start_reconcile_prunes_sqlite_cleanup_snapshot_and_resolves_realtime_alerts_without_scan()
-> TestResult {
    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let report = make_cleanup_report(vec![
        make_cleanup_item(
            "cache:1",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/omm-cold-target/a.bin",
            4_096,
            CleanupActionKind::MoveToTrash,
        ),
        make_cleanup_item(
            "cache:2",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/omm-cold-keep/b.bin",
            8_192,
            CleanupActionKind::MoveToTrash,
        ),
    ]);
    storage.save_snapshot_value("deep_cleanup_report", &report)?;

    let rt_alert = make_realtime_alert(
        "cold-rt-1",
        "/private/tmp/omm-cold-target/a.bin",
        &"c".repeat(64),
    );
    let _ = storage.upsert_realtime_alert(&rt_alert)?;

    let fresh_engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));
    assert!(fresh_engine.cached_cleanup_report().is_none());
    assert!(fresh_engine.last_malware_scan_report().is_none());

    let _ = fresh_engine.reconcile_removed_paths(
        Vec::new(),
        vec!["/tmp/omm-cold-target".to_string()],
        false,
    )?;

    let persisted = fresh_engine
        .load_persisted_cleanup_report()?
        .ok_or("expected persisted cleanup report after cold prune")?;
    assert_eq!(persisted.items.len(), 1);
    assert_eq!(persisted.items[0].id, "cache:2");
    assert_eq!(persisted.total_reclaimable_bytes, 8_192);

    let remaining_alerts = storage.list_realtime_alerts(20, true)?;
    assert!(remaining_alerts.is_empty());
    Ok(())
}

/// 验证按卷废纸篓对账仅移除目标卷而保留其他卷，且空范围 `trash_emptied = true` 执行全卷废纸篓清扫。
#[test]
fn per_volume_trash_reconcile_preserves_other_volumes_and_global_sweep_clears_all() -> TestResult {
    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let report = make_cleanup_report(vec![
        make_cleanup_item(
            "trash:volume:startup",
            CleanupCategory::SystemAndAppCaches,
            "/Users/demo/.Trash",
            10_000,
            CleanupActionKind::EmptyTrashVolume,
        ),
        make_cleanup_item(
            "trash:volume:BackupSSD",
            CleanupCategory::SystemAndAppCaches,
            "/Volumes/BackupSSD/.Trashes/501",
            20_000,
            CleanupActionKind::EmptyTrashVolume,
        ),
    ]);
    storage.save_snapshot_value("deep_cleanup_report", &report)?;

    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));
    let _ = engine.reconcile_removed_paths(
        vec!["trash:volume:startup".to_string()],
        Vec::new(),
        true,
    )?;

    let after_single = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected persisted report")?;
    assert_eq!(after_single.items.len(), 1);
    assert_eq!(after_single.items[0].id, "trash:volume:BackupSSD");

    let _ = engine.reconcile_removed_paths(Vec::new(), Vec::new(), true)?;
    let after_global = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected persisted report")?;
    assert!(after_global.items.is_empty());
    Ok(())
}

/// 验证 `reconcile_evicted_cloud_paths` 裁剪清理、智能养护与空间透镜并刷新摘要，且不误消解实时恶意告警。
#[tokio::test]
async fn reconcile_evicted_cloud_paths_updates_cleanup_and_space_lens_without_resolving_malware()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let cloud_file = root.join("large_cloud.mov");
    fs::write(&cloud_file, vec![0x5Au8; 16_384])?;
    let cloud_path = cloud_file.to_string_lossy().to_string();

    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let report = make_cleanup_report(vec![make_cleanup_item(
        "cloud:local-copy",
        CleanupCategory::LargeOldFiles,
        &cloud_path,
        16_384,
        CleanupActionKind::MoveToTrash,
    )]);
    storage.save_snapshot_value("deep_cleanup_report", &report)?;

    let rt_alert = make_realtime_alert("cloud-keep-alert", &cloud_path, &"d".repeat(64));
    let _ = storage.upsert_realtime_alert(&rt_alert)?;

    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));
    let before_summary = engine.scan_space_lens(root.clone(), None, |_| {}).await?;
    assert!(before_summary.total_scanned_bytes >= 16_384);

    let _ = engine.reconcile_evicted_cloud_paths(vec![cloud_path])?;

    let after_summary = engine
        .space_lens_session_summary()
        .ok_or("expected live space lens summary")?;
    assert!(after_summary.total_scanned_bytes < before_summary.total_scanned_bytes);

    let persisted = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected persisted cleanup snapshot")?;
    assert!(persisted.items.is_empty());

    let alerts = storage.list_realtime_alerts(20, true)?;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].id, "cloud-keep-alert");
    Ok(())
}

/// 验证文件粉碎执行完成与空间透镜剪枝均自动触发跨模块引擎对账（裁剪清理快照、空间透镜与实时告警）。
#[tokio::test]
async fn shredder_and_space_lens_mutations_reconcile_cross_module_state() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let shred_target = root.join("victim_shred.bin");
    let lens_target = root.join("victim_lens.bin");
    fs::write(&shred_target, vec![0x77u8; 8_192])?;
    fs::write(&lens_target, vec![0x88u8; 8_192])?;

    let shred_str = shred_target.to_string_lossy().to_string();
    let lens_str = lens_target.to_string_lossy().to_string();

    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let report = make_cleanup_report(vec![
        make_cleanup_item(
            "item:shred",
            CleanupCategory::LargeOldFiles,
            &shred_str,
            8_192,
            CleanupActionKind::MoveToTrash,
        ),
        make_cleanup_item(
            "item:lens",
            CleanupCategory::LargeOldFiles,
            &lens_str,
            8_192,
            CleanupActionKind::MoveToTrash,
        ),
    ]);
    storage.save_snapshot_value("deep_cleanup_report", &report)?;
    let _ = storage.upsert_realtime_alert(&make_realtime_alert(
        "shred-rt",
        &shred_str,
        &"e".repeat(64),
    ))?;
    let _ = storage.upsert_realtime_alert(&make_realtime_alert(
        "lens-rt",
        &lens_str,
        &"f".repeat(64),
    ))?;

    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));
    let space_summary = engine.scan_space_lens(root.clone(), None, |_| {}).await?;

    let shred_report = engine
        .execute_shred_targets(
            vec![shred_target.clone()],
            ShredOverwriteMode::SinglePassRandom,
            true,
            None,
            |_| {},
        )
        .await?;
    assert_eq!(shred_report.shredded_count, 1);

    let after_shred_cleanup = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected cleanup snapshot after shred")?;
    assert_eq!(after_shred_cleanup.items.len(), 1);
    assert_eq!(after_shred_cleanup.items[0].id, "item:lens");

    let after_shred_summary = engine
        .space_lens_session_summary()
        .ok_or("expected space lens summary")?;
    assert!(after_shred_summary.total_scanned_bytes < space_summary.total_scanned_bytes);
    assert_eq!(storage.list_realtime_alerts(20, true)?.len(), 1);

    let _ = engine.prune_space_lens_paths(&space_summary.session_id, vec![lens_str], 0)?;
    let after_lens_cleanup = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected cleanup snapshot after space lens prune")?;
    assert!(after_lens_cleanup.items.is_empty());
    assert!(storage.list_realtime_alerts(20, true)?.is_empty());
    Ok(())
}

/// 验证文件粉碎在中途被取消且已销毁至少一项文件时，仍对已销毁路径执行跨模块缓存对账。
#[tokio::test]
async fn shredder_partial_cancellation_reconciles_already_shredded_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let first = root.join("part_1.bin");
    let second = root.join("part_2.bin");
    fs::write(&first, vec![0x11u8; 4_096])?;
    fs::write(&second, vec![0x22u8; 4_096])?;
    let first_str = first.to_string_lossy().to_string();
    let second_str = second.to_string_lossy().to_string();

    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let report = make_cleanup_report(vec![
        make_cleanup_item(
            "part:1",
            CleanupCategory::LargeOldFiles,
            &first_str,
            4_096,
            CleanupActionKind::MoveToTrash,
        ),
        make_cleanup_item(
            "part:2",
            CleanupCategory::LargeOldFiles,
            &second_str,
            4_096,
            CleanupActionKind::MoveToTrash,
        ),
    ]);
    storage.save_snapshot_value("deep_cleanup_report", &report)?;

    let engine = Arc::new(OhMyMacEngine::with_storage(vec![], Arc::clone(&storage)));
    let cancel_engine = Arc::clone(&engine);
    let op_id = "shred-partial-cancel-op".to_string();
    let cancel_op_id = op_id.clone();

    let res = engine
        .execute_shred_targets(
            vec![first.clone(), second.clone()],
            ShredOverwriteMode::SinglePassRandom,
            true,
            Some(op_id),
            move |evt| {
                if evt.completed_steps >= 1 {
                    let _ = cancel_engine.cancel_operation(&cancel_op_id);
                }
            },
        )
        .await;
    assert!(res.is_err());
    assert!(!first.exists());

    let persisted = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected persisted cleanup report after partial cancel")?;
    assert!(
        persisted.items.iter().all(|item| item.id != "part:1"),
        "already shredded path must be reconciled even when batch is cancelled mid-flight"
    );
    Ok(())
}
