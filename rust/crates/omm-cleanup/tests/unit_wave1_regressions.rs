//! 验证波次 1 深度清理与领域规则回归：波浪号忽略展开、Docker/Ollama 标识匹配、安全可回收口径对齐与分组主副本提升。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use omm_cleanup::{DeepCleanupService, prune_report_by_ids_and_paths, reconcile_grouped_items};
use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem,
    CleanupRiskLevel, CleanupScanReport, DomainError, IgnoreMatchKind, IgnoreRule, IgnoreScope,
    SafetyGuard, is_protected_orphan_identifier, is_safe_one_click_item, normalize_ignore_target,
    normalize_reconcile_path,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于测试清理报告聚合、剪枝与分组不变量的通用清理条目夹具。
fn make_item(
    id: &str,
    category: CleanupCategory,
    target_path: &str,
    resource_id: &str,
    size_bytes: u64,
    action: CleanupActionKind,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "Test".to_string(),
        title: id.to_string(),
        target_path: target_path.to_string(),
        resource_id: resource_id.to_string(),
        size_bytes,
        last_modified_epoch_secs: None,
        inactive_days: Some(30),
        risk: CleanupRiskLevel::Safe,
        action,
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

/// 构造包含给定条目列表的最小深度清理报告夹具。
fn make_report(items: Vec<CleanupItem>) -> CleanupScanReport {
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
        total_reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 1,
    }
}

/// 模拟拒绝指定精确路径的自定义安全守卫，用于验证过滤主副本后的提升行为。
struct BlockingGuard {
    blocked_path: PathBuf,
}

impl SafetyGuard for BlockingGuard {
    /// 拒绝与预设路径匹配的候选文件并放行其余路径。
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError> {
        if path == self.blocked_path {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "blocked by test guard".to_string(),
            });
        }
        Ok(())
    }
}

/// 验证 `~/` 前导波浪号在忽略目标归一化、规则匹配与 CleanupConfig 中正确展开为 HOME 绝对路径。
#[test]
fn ignore_rules_expand_leading_tilde_and_normalize_private_prefixes() -> TestResult {
    let Some(home_os) = std::env::var_os("HOME") else {
        return Ok(());
    };
    let home = home_os.to_string_lossy().trim_end_matches('/').to_string();
    if home.is_empty() || home == "/" {
        return Ok(());
    }

    let normalized = normalize_ignore_target(IgnoreMatchKind::PathPrefix, "~/Projects/keep/")?;
    assert_eq!(normalized, format!("{home}/Projects/keep"));

    let legacy_tilde_rule = IgnoreRule {
        id: "ign:tilde".to_string(),
        scope: IgnoreScope::Cleanup,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: "~/Projects/keep".to_string(),
        note: None,
        created_at_epoch_secs: 1_730_000_000,
    };
    assert!(legacy_tilde_rule.matches(IgnoreScope::Cleanup, &format!("{home}/Projects/keep")));
    assert!(legacy_tilde_rule.matches(
        IgnoreScope::Cleanup,
        &format!("{home}/Projects/keep/.venv/bin")
    ));
    assert!(
        !legacy_tilde_rule.matches(IgnoreScope::Cleanup, &format!("{home}/Projects/keep-other"))
    );

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths.push("~/Downloads/important/".to_string());
    cfg.ignored_paths.push("/private/tmp/omm-keep".to_string());
    assert!(cfg.is_ignored(&format!("{home}/Downloads/important")));
    assert!(cfg.is_ignored(&format!("{home}/Downloads/important/sub.dmg")));
    assert!(!cfg.is_ignored(&format!("{home}/Downloads/important2")));
    assert!(cfg.is_ignored("/tmp/omm-keep/file.bin"));

    assert_eq!(
        normalize_reconcile_path("///private///tmp//a/./b/../c/"),
        "/tmp/a/c"
    );
    assert_eq!(
        normalize_reconcile_path("/private/var/folders/x/y/"),
        "/var/folders/x/y"
    );
    Ok(())
}

/// 验证报告剪枝同时匹配 `item.id` 与 `item.resource_id`，并使安全可回收统计排除不可逆命令行动作。
#[test]
fn report_prune_matches_resource_id_and_aligns_safe_reclaimable_bytes() -> TestResult {
    let docker_img = make_item(
        "docker:image:abcdef123456",
        CleanupCategory::DockerSlimming,
        "docker://image/abcdef123456",
        "sha256:abcdef1234567890",
        500_000,
        CleanupActionKind::DockerImageRemove,
    );
    let ollama_model = make_item(
        "ai:ollama:llama3:latest",
        CleanupCategory::AiModelsAndCaches,
        "ollama://llama3:latest",
        "llama3:latest",
        800_000,
        CleanupActionKind::OllamaModelRemove,
    );
    let safe_trash = make_item(
        "cache:safe-1",
        CleanupCategory::SystemAndAppCaches,
        "/tmp/omm-safe-reclaim-test",
        "/tmp/omm-safe-reclaim-test",
        250_000,
        CleanupActionKind::MoveToTrash,
    );
    let keep_docker = make_item(
        "docker:build_cache",
        CleanupCategory::DockerSlimming,
        "docker://build-cache",
        "docker:build_cache",
        400_000,
        CleanupActionKind::DockerBuildCachePrune,
    );

    assert!(!is_safe_one_click_item(&docker_img));
    assert!(!is_safe_one_click_item(&keep_docker));
    assert!(is_safe_one_click_item(&safe_trash));

    let report = make_report(vec![docker_img, ollama_model, safe_trash, keep_docker]);
    let mut removed_ids = HashSet::new();
    removed_ids.insert("sha256:abcdef1234567890".to_string());
    removed_ids.insert("llama3:latest".to_string());

    let pruned = prune_report_by_ids_and_paths(&report, &removed_ids, &HashSet::new())
        .ok_or("expected docker and ollama items to be pruned via resource_id")?;
    assert_eq!(pruned.items.len(), 2);
    assert!(
        pruned
            .items
            .iter()
            .all(|i| i.id != "docker:image:abcdef123456")
    );
    assert!(
        pruned
            .items
            .iter()
            .all(|i| i.id != "ai:ollama:llama3:latest")
    );
    assert_eq!(pruned.total_reclaimable_bytes, 650_000);
    assert_eq!(pruned.safe_reclaimable_bytes, 250_000);
    Ok(())
}

/// 验证 `DeepCleanupService::new_in_memory()` 与宿主机配置文件完全隔离且不写盘。
#[test]
fn deep_cleanup_in_memory_service_never_persists_to_host_disk() -> TestResult {
    let svc = DeepCleanupService::new_in_memory();
    let sentinel = format!("/tmp/omm-inmem-sentinel-{}", std::process::id());
    let updated = svc.add_ignored_path(sentinel.clone(), true)?;
    assert!(updated.ignored_paths.contains(&sentinel));

    if let Some(host_cfg_path) = omm_cleanup::config::default_config_path()
        && host_cfg_path.exists()
    {
        let raw = fs::read_to_string(&host_cfg_path)?;
        assert!(
            !raw.contains(&sentinel),
            "in-memory DeepCleanupService must never write to host cleanup_config.json"
        );
    }
    Ok(())
}

/// 验证 `reconcile_grouped_items` 与安全过滤在移除主副本时提升幸存副本为受保护主副本并丢弃单元素伪组。
#[tokio::test]
async fn reconcile_grouped_items_and_filter_removable_promote_primary_and_drop_singletons()
-> TestResult {
    let mut dup1 = make_item(
        "dup-1",
        CleanupCategory::DuplicateFiles,
        "/tmp/g1/a.bin",
        "/tmp/g1/a.bin",
        100,
        CleanupActionKind::MoveToTrash,
    );
    dup1.group_id = Some("g1".to_string());
    dup1.is_group_primary = false;
    let mut dup2 = make_item(
        "dup-2",
        CleanupCategory::DuplicateFiles,
        "/tmp/g1/b.bin",
        "/tmp/g1/b.bin",
        100,
        CleanupActionKind::MoveToTrash,
    );
    dup2.group_id = Some("g1".to_string());
    let mut single = make_item(
        "dup-solo",
        CleanupCategory::DuplicateFiles,
        "/tmp/g2/only.bin",
        "/tmp/g2/only.bin",
        100,
        CleanupActionKind::MoveToTrash,
    );
    single.group_id = Some("g2".to_string());

    let reconciled = reconcile_grouped_items(vec![dup1, dup2, single]);
    assert_eq!(reconciled.len(), 2);
    assert_eq!(reconciled[0].id, "dup-1");
    assert!(reconciled[0].is_group_primary);
    assert!(!reconciled[0].recommended_selected);
    assert_eq!(reconciled[0].risk, CleanupRiskLevel::Protected);
    assert_eq!(reconciled[0].action, CleanupActionKind::AdvisoryOnly);
    assert!(!reconciled[1].is_group_primary);

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let dl = root.join("Downloads");
    fs::create_dir_all(&dl)?;
    let newest = dl.join("SampleApp-3.0.0.dmg");
    let mid = dl.join("SampleApp-2.0.0.dmg");
    let oldest = dl.join("SampleApp-1.0.0.dmg");
    fs::write(&newest, vec![3u8; 4096])?;
    fs::write(&mid, vec![2u8; 4096])?;
    fs::write(&oldest, vec![1u8; 4096])?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.auto_detect_project_roots = false;
    cfg.project_roots.clear();
    cfg.scan_directories = vec![dl.to_string_lossy().to_string()];
    cfg.enabled_categories = vec![CleanupCategory::OldInstallers];

    let guard = Arc::new(BlockingGuard {
        blocked_path: newest.clone(),
    });
    let svc = DeepCleanupService::new(guard, cfg.clone());
    let report = svc.scan_isolated(Some(cfg), |_| {}).await?;
    assert_eq!(report.items.len(), 2);
    let primaries: Vec<&CleanupItem> = report.items.iter().filter(|i| i.is_group_primary).collect();
    assert_eq!(primaries.len(), 1);
    assert_eq!(primaries[0].target_path, mid.to_string_lossy());
    assert!(!primaries[0].recommended_selected);
    Ok(())
}

/// 验证共享孤立残留白名单一致保护系统组件、OhMyMac 与主流生态工具且放行普通卸载应用。
#[test]
fn shared_orphan_allowlist_protects_apple_system_and_allows_removed_third_party_apps() {
    assert!(is_protected_orphan_identifier("com.apple.Finder"));
    assert!(is_protected_orphan_identifier("group.com.apple.notes"));
    assert!(is_protected_orphan_identifier("dev.ohmymac.helper"));
    assert!(is_protected_orphan_identifier("com.nssurge.surge-mac"));
    assert!(is_protected_orphan_identifier("homebrew"));
    assert!(!is_protected_orphan_identifier("com.removed.demoapp"));
}
