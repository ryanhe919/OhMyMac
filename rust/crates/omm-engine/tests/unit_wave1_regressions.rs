//! 验证波次 1 忽略规则隔离、配置差量同步、SmartCare Declutter 作用域与孤立子集扫描回归。

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem,
    CleanupRiskLevel, CleanupScanReport, IgnoreMatchKind, IgnoreScope, MalwareDetectionLayer,
    MalwareSeverity, MalwareThreat, NewIgnoreRule, RealtimeAlertSource, RealtimeMalwareAlert,
    SmartCarePreferences,
};
use omm_engine::OhMyMacEngine;
use omm_storage::SqliteStorage;

type TestResult = Result<(), Box<dyn Error>>;

/// 构造指向沙盒目录的深度清理测试配置。
fn sandbox_cleanup_config(dirs: Vec<String>, categories: Vec<CleanupCategory>) -> CleanupConfig {
    CleanupConfig {
        stale_project_days: 30,
        project_roots: Vec::new(),
        auto_detect_project_roots: false,
        scan_directories: dirs,
        duplicate_min_bytes: 1_024,
        large_file_min_bytes: 500_000_000,
        large_file_inactive_days: 90,
        docker_unused_days: 30,
        xcode_derived_data_days: 14,
        enabled_categories: categories,
        ignored_paths: Vec::new(),
        enable_binary_slimming: false,
        preserved_languages: Vec::new(),
    }
}

/// 构造包含单条文件的最小深度清理报告快照用于持久化测试。
fn sample_cleanup_snapshot(items: Vec<CleanupItem>) -> CleanupScanReport {
    let total: u64 = items
        .iter()
        .filter(|i| !i.is_group_primary)
        .map(|i| i.size_bytes)
        .sum();
    let summaries = CleanupCategory::all()
        .into_iter()
        .map(|category| CategorySummary {
            category,
            item_count: items.iter().filter(|i| i.category == category).count() as u32,
            reclaimable_bytes: items
                .iter()
                .filter(|i| i.category == category && !i.is_group_primary)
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
        duration_ms: 5,
    }
}

/// 构造单条活跃实时恶意威胁告警夹具。
fn sample_realtime_alert(id: &str, file_path: &str, sha256: &str) -> RealtimeMalwareAlert {
    RealtimeMalwareAlert {
        id: id.to_string(),
        source: RealtimeAlertSource::FSEventsRealtime,
        threat: MalwareThreat {
            id: format!("thr-{id}"),
            rule_id: "TEST_RULE".to_string(),
            rule_name: "Test".to_string(),
            family: "Test".to_string(),
            severity: MalwareSeverity::High,
            layer: MalwareDetectionLayer::Sha256Hash,
            file_path: file_path.to_string(),
            archive_member: None,
            sha256_hex: sha256.to_string(),
            file_size_bytes: 128,
            description: "fixture alert".to_string(),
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

/// 验证新增忽略规则仅裁剪清理与智能养护缓存，绝不触碰空间透镜目录树或恶意软件实时告警。
#[tokio::test]
async fn add_ignore_rule_prunes_cleanup_and_smart_care_without_touching_space_lens_or_malware()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x33u8; 4_096];
    let file_a = docs.join("dup.pdf");
    let file_b = downloads.join("dup_copy.pdf");
    fs::write(&file_a, &payload)?;
    fs::write(&file_b, &payload)?;

    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));

    let alert = sample_realtime_alert("ign-protect", &file_b.to_string_lossy(), &"a".repeat(64));
    let _ = storage.upsert_realtime_alert(&alert)?;

    let space_summary = engine.scan_space_lens(root.clone(), None, |_| {}).await?;
    assert!(space_summary.total_scanned_bytes >= 8_192);

    let cfg = sandbox_cleanup_config(
        vec![
            docs.to_string_lossy().to_string(),
            downloads.to_string_lossy().to_string(),
        ],
        vec![CleanupCategory::DuplicateFiles],
    );
    let scanned = engine.scan_deep_cleanup(Some(cfg.clone()), |_| {}).await?;
    assert_eq!(scanned.items.len(), 2);

    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: file_b.to_string_lossy().to_string(),
        note: Some("keep file".to_string()),
    })?;

    let pruned = engine
        .cached_cleanup_report()
        .ok_or("expected cached cleanup report")?;
    assert!(pruned.items.is_empty());

    let space_after = engine
        .space_lens_session_summary()
        .ok_or("space lens session must remain active")?;
    assert_eq!(
        space_after.total_scanned_bytes,
        space_summary.total_scanned_bytes
    );

    let active_alerts = storage.list_realtime_alerts(20, true)?;
    assert_eq!(active_alerts.len(), 1);
    assert_eq!(active_alerts[0].id, "ign-protect");
    Ok(())
}

/// 验证 `save_cleanup_config` 不将全局规则复制进清理作用域，并为新增项同步裁剪清理与智能养护缓存。
#[tokio::test]
async fn save_cleanup_config_does_not_duplicate_global_rules_and_prunes_newly_added_entries()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x44u8; 4_096];
    let file_a = docs.join("doc.pdf");
    let file_b = downloads.join("doc_copy.pdf");
    fs::write(&file_a, &payload)?;
    fs::write(&file_b, &payload)?;

    let engine = OhMyMacEngine::new_in_memory()?;
    let global_path = root.join("global_keep").to_string_lossy().to_string();
    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: global_path.clone(),
        note: None,
    })?;

    let scan_cfg = sandbox_cleanup_config(
        vec![
            docs.to_string_lossy().to_string(),
            downloads.to_string_lossy().to_string(),
        ],
        vec![CleanupCategory::DuplicateFiles],
    );
    let initial = engine.scan_deep_cleanup(Some(scan_cfg), |_| {}).await?;
    assert_eq!(initial.items.len(), 2);

    let mut edited = engine.cleanup_config();
    assert!(edited.ignored_paths.contains(&global_path));
    edited
        .ignored_paths
        .push(file_b.to_string_lossy().to_string());
    let saved = engine.save_cleanup_config(edited)?;
    assert!(saved.ignored_paths.contains(&global_path));

    let cleanup_rules = engine.list_ignore_rules(Some(IgnoreScope::Cleanup))?;
    assert!(
        cleanup_rules.iter().all(|r| r.target != global_path),
        "Global rule must never be duplicated into Cleanup scope"
    );
    assert_eq!(cleanup_rules.len(), 1);
    assert_eq!(cleanup_rules[0].target, file_b.to_string_lossy());

    let pruned = engine
        .cached_cleanup_report()
        .ok_or("expected pruned cached report after save_cleanup_config")?;
    assert!(pruned.items.is_empty());
    Ok(())
}

/// 验证 `remove_ignore_rule` 在仍被其他规则覆盖时保留配置、否则规范化移除，并对称失效更新缓存。
#[test]
fn remove_ignore_rule_preserves_covered_targets_and_invalidates_outdated_cache_symmetrically()
-> TestResult {
    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));

    let target_dir = "/tmp/omm-dual-ignore-target";
    let global_rule = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: target_dir.to_string(),
        note: None,
    })?;
    let cleanup_rule = storage.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Cleanup,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: target_dir.to_string(),
        note: None,
    })?;
    let _ = engine.add_cleanup_ignored_path(target_dir.to_string())?;

    assert!(engine.remove_ignore_rule(&cleanup_rule.id)?);
    assert!(
        engine
            .cleanup_config()
            .ignored_paths
            .iter()
            .any(|entry| entry == target_dir)
    );

    let _ =
        storage.save_scan_snapshot("smart_care_outdated_cache", r#"{"ids":["brew:cask:x"]}"#)?;
    assert!(engine.remove_ignore_rule(&global_rule.id)?);
    assert!(
        storage
            .load_scan_snapshot("smart_care_outdated_cache")?
            .is_none()
    );
    assert!(
        !engine
            .cleanup_config()
            .ignored_paths
            .iter()
            .any(|entry| entry == target_dir)
    );

    let app_rule = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Applications,
        match_kind: IgnoreMatchKind::ExactId,
        target: "brew:cask:demo".to_string(),
        note: None,
    })?;
    let _ =
        storage.save_scan_snapshot("smart_care_outdated_cache", r#"{"ids":["brew:cask:y"]}"#)?;
    assert!(engine.remove_ignore_rule(&app_rule.id)?);
    assert!(
        storage
            .load_scan_snapshot("smart_care_outdated_cache")?
            .is_none()
    );
    Ok(())
}

/// 构造用于验证隔离扫描不覆盖全局快照的基线清理条目夹具。
fn sample_baseline_item() -> CleanupItem {
    CleanupItem {
        id: "baseline:keep".to_string(),
        category: CleanupCategory::DevToolCaches,
        subcategory: "Test".to_string(),
        title: "Baseline".to_string(),
        target_path: "/tmp/omm-baseline-cache".to_string(),
        resource_id: "/tmp/omm-baseline-cache".to_string(),
        size_bytes: 99_999,
        last_modified_epoch_secs: None,
        inactive_days: Some(10),
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: true,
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

/// 验证 SmartCare Declutter 遵守 Clutter 作用域忽略并在忽略主副本时提升幸存副本，且子集隔离扫描不覆盖全局快照。
#[tokio::test]
async fn smart_care_declutter_honors_clutter_scope_and_isolated_scan_preserves_global_snapshot()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x66u8; 4_096];
    let p_primary = docs.join("manual.pdf");
    let p_copy1 = downloads.join("manual_1.pdf");
    let p_copy2 = downloads.join("manual_2.pdf");
    fs::write(&p_primary, &payload)?;
    fs::write(&p_copy1, &payload)?;
    fs::write(&p_copy2, &payload)?;

    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));

    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Clutter,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: p_primary.to_string_lossy().to_string(),
        note: None,
    })?;

    let full_cfg = sandbox_cleanup_config(
        vec![
            docs.to_string_lossy().to_string(),
            downloads.to_string_lossy().to_string(),
        ],
        vec![CleanupCategory::DuplicateFiles],
    );
    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: false,
        include_performance: false,
        include_updates: false,
        include_clutter: true,
        deep_scan_enabled: false,
    };

    let smart = engine
        .run_smart_care_scan_with_cleanup_config(None, Some(prefs), Some(full_cfg.clone()), |_| {})
        .await?;
    let declutter_report = smart
        .cleanup_report
        .ok_or("expected cleanup_report in smart care")?;
    assert_eq!(declutter_report.items.len(), 2);
    assert!(
        declutter_report
            .items
            .iter()
            .all(|i| i.target_path != p_primary.to_string_lossy())
    );
    let primaries: Vec<&CleanupItem> = declutter_report
        .items
        .iter()
        .filter(|i| i.is_group_primary)
        .collect();
    assert_eq!(primaries.len(), 1);

    let baseline = sample_cleanup_snapshot(vec![sample_baseline_item()]);
    storage.save_snapshot_value("deep_cleanup_report", &baseline)?;

    let isolated = engine
        .scan_deep_cleanup_isolated(Some(full_cfg), |_| {})
        .await?;
    assert_eq!(isolated.items.len(), 3);

    let persisted_after = engine
        .load_persisted_cleanup_report()?
        .ok_or("global deep_cleanup_report must remain intact after isolated scan")?;
    assert_eq!(persisted_after.items.len(), 1);
    assert_eq!(persisted_after.items[0].id, "baseline:keep");
    let _ = PathBuf::from(&persisted_after.items[0].target_path);
    Ok(())
}
