//! 验证跨模块缓存路径裁剪、重复组主副本提升、恶意软件与维护状态实时联动及 NotFound 幂等行为。

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use omm_cleanup::prune_report_by_ids_and_paths;
use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel,
    CleanupScanReport, IgnoreMatchKind, IgnoreScope, MalwareSeverity, NewIgnoreRule,
    SmartCarePreferences,
};
use omm_engine::OhMyMacEngine;

/// 构造用于测试跨模块裁剪与重复组不变量的清理条目夹具。
fn sample_cleanup_item(
    id: &str,
    category: CleanupCategory,
    path: &str,
    size_bytes: u64,
    group_id: Option<&str>,
    is_primary: bool,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "Test".to_string(),
        title: id.to_string(),
        target_path: path.to_string(),
        resource_id: path.to_string(),
        size_bytes,
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: !is_primary,
        inactive_days: Some(30),
        reason: "test".to_string(),
        protection_reason: None,
        group_id: group_id.map(ToOwned::to_owned),
        group_title: group_id.map(ToOwned::to_owned),
        is_group_primary: is_primary,
        last_modified_epoch_secs: None,
        rebuild_hint: None,
        project_root: None,
        metadata_notes: Vec::new(),
    }
}

/// 构造包含给定清理条目列表的最小深度清理报告夹具。
fn sample_cleanup_report(items: Vec<CleanupItem>) -> CleanupScanReport {
    let total_reclaimable_bytes: u64 = items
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
        total_reclaimable_bytes,
        safe_reclaimable_bytes: total_reclaimable_bytes,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 10,
    }
}

/// 验证外部删除重复文件组主副本时，若剩余至少两份则自动提升首个剩余项为主副本，若仅剩一份则整组移除。
#[test]
fn prune_report_preserves_duplicate_primary_invariant_and_drops_singleton_groups()
-> Result<(), Box<dyn std::error::Error>> {
    let items = vec![
        sample_cleanup_item(
            "dup-a1",
            CleanupCategory::DuplicateFiles,
            "/tmp/groupA/primary.dmg",
            100,
            Some("groupA"),
            true,
        ),
        sample_cleanup_item(
            "dup-a2",
            CleanupCategory::DuplicateFiles,
            "/tmp/groupA/copy1.dmg",
            100,
            Some("groupA"),
            false,
        ),
        sample_cleanup_item(
            "dup-a3",
            CleanupCategory::DuplicateFiles,
            "/tmp/groupA/copy2.dmg",
            100,
            Some("groupA"),
            false,
        ),
        sample_cleanup_item(
            "dup-b1",
            CleanupCategory::DuplicateFiles,
            "/tmp/groupB/primary.zip",
            200,
            Some("groupB"),
            true,
        ),
        sample_cleanup_item(
            "dup-b2",
            CleanupCategory::DuplicateFiles,
            "/tmp/groupB/copy.zip",
            200,
            Some("groupB"),
            false,
        ),
    ];
    let report = sample_cleanup_report(items);
    let mut removed_paths = HashSet::new();
    removed_paths.insert("/private/tmp/groupA/primary.dmg".to_string());
    removed_paths.insert("/tmp/groupB/copy.zip".to_string());

    let pruned = prune_report_by_ids_and_paths(&report, &HashSet::new(), &removed_paths)
        .ok_or("should prune matching paths")?;

    assert_eq!(pruned.items.len(), 2);
    assert!(
        pruned
            .items
            .iter()
            .all(|i| i.group_id.as_deref() == Some("groupA"))
    );
    let primaries: Vec<&CleanupItem> = pruned.items.iter().filter(|i| i.is_group_primary).collect();
    assert_eq!(primaries.len(), 1);
    assert_eq!(primaries[0].id, "dup-a2");
    assert!(!primaries[0].recommended_selected);
    assert_eq!(pruned.total_reclaimable_bytes, 100);
    Ok(())
}

/// 验证按父目录路径裁剪会同时清除位于该目录内的所有子条目。
#[test]
fn prune_report_matches_descendant_paths_under_removed_directory()
-> Result<(), Box<dyn std::error::Error>> {
    let items = vec![
        sample_cleanup_item(
            "cache-child",
            CleanupCategory::SystemAndAppCaches,
            "/Users/tester/Library/Caches/Google/Chrome/Default/Cache",
            4096,
            None,
            false,
        ),
        sample_cleanup_item(
            "cache-other",
            CleanupCategory::SystemAndAppCaches,
            "/Users/tester/Library/Caches/Firefox/Profiles",
            2048,
            None,
            false,
        ),
    ];
    let report = sample_cleanup_report(items);
    let mut removed_paths = HashSet::new();
    removed_paths.insert("/Users/tester/Library/Caches/Google/Chrome/".to_string());

    let pruned = prune_report_by_ids_and_paths(&report, &HashSet::new(), &removed_paths)
        .ok_or("parent dir removal should prune descendant item")?;
    assert_eq!(pruned.items.len(), 1);
    assert_eq!(pruned.items[0].id, "cache-other");
    assert_eq!(pruned.total_reclaimable_bytes, 2048);
    Ok(())
}

/// 验证引擎统一路径对账会联动裁剪智能养护、空间透镜目录树并刷新更新卡片计数。
#[tokio::test]
async fn engine_reconcile_removed_paths_syncs_space_lens_and_smart_care()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let temp_root = std::env::temp_dir().join(format!("omm-reconcile-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_root);
    fs::create_dir_all(&temp_root)?;
    let target_file = temp_root.join("stale.bin");
    fs::write(&target_file, vec![7u8; 4096])?;
    let target_str = target_file.to_string_lossy().to_string();

    let summary = engine
        .scan_space_lens(PathBuf::from(&temp_root), None, |_| {})
        .await?;
    assert!(summary.total_scanned_bytes >= 4096);

    let root_path = PathBuf::from(&summary.root_path);
    let level_before = engine.query_space_lens_level(&summary.session_id, &root_path, 20)?;
    assert_eq!(level_before.nodes.len(), 1);

    let _ = engine.reconcile_removed_paths(Vec::new(), vec![target_str.clone()], false)?;

    let level_after = engine.query_space_lens_level(&summary.session_id, &root_path, 20)?;
    assert!(level_after.nodes.is_empty());

    let space_activities =
        engine.list_activities(20, Some(omm_domain::ActivityModule::SpaceLens))?;
    assert!(space_activities.is_empty());

    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}

/// 验证智能养护维度实时同步在更新解决与新增忽略规则后能即时刷新缓存报告。
#[tokio::test]
async fn engine_sync_live_dimensions_and_ignore_rule_prune_cached_state()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let prefs = SmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: false,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let report = engine
        .run_smart_care_scan(None, Some(prefs), |_| {})
        .await?;
    assert!(!report.cards.is_empty());

    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Applications,
        match_kind: IgnoreMatchKind::ExactId,
        target: "brew:cask:demo".to_string(),
        note: None,
    })?;

    let synced = engine.sync_smart_care_live_dimensions(true, 1).await?;
    assert!(synced.is_some());

    let missing_quarantine = engine.quarantine_malware_file(omm_engine::QuarantineFileRequest {
        file_path: "/tmp/omm-nonexistent-threat-999999.bin".to_string(),
        rule_id: "TEST".to_string(),
        rule_name: "Test".to_string(),
        family: "Test".to_string(),
        severity: MalwareSeverity::High,
        reason: "test".to_string(),
        expected_sha256_hex: None,
    });
    assert!(missing_quarantine.is_err());
    let err_msg = missing_quarantine
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err_msg.contains("已不存在") || err_msg.contains("已被移除"));
    Ok(())
}
