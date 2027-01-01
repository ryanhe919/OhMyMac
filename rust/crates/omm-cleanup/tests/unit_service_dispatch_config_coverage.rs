//! 系统化覆盖深度清理服务编排、分类调度、配置读写、报告剪枝与系统缓存日志扫描。

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use omm_cleanup::active_guard::ActiveUsageSnapshot;
use omm_cleanup::config::{
    expand_tilde, load_config_from, load_default_config, resolve_project_roots,
    resolve_scan_directories, save_default_config,
};
use omm_cleanup::system_app_caches::{
    SystemCacheThresholds, scan_system_and_app_caches_in,
    scan_system_and_app_caches_with_context_diagnostics,
};
use omm_cleanup::{DeepCleanupService, prune_report_by_ids_and_paths};
use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel, CleanupScanReport,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

static SERVICE_ENV_LOCK: Mutex<()> = Mutex::new(()); // 串行化服务与配置测试环境变量切换的全局锁

/// 在独立沙盒目录中隔离切换 `HOME` 与 `PATH` 并在退出时自动还原的守卫。
struct IsolatedServiceEnv {
    _lock: MutexGuard<'static, ()>,
    _tmp: TempDir,
    home: PathBuf,
    bin_dir: PathBuf,
    prev_home: Option<OsString>,
    prev_path: Option<OsString>,
}

impl IsolatedServiceEnv {
    /// 创建沙盒主目录与空命令目录并切换进程环境变量。
    fn enter() -> Result<Self, Box<dyn Error>> {
        let lock = SERVICE_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let home = root.join("home");
        let bin_dir = root.join("bin");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&bin_dir)?;
        let prev_home = std::env::var_os("HOME");
        let prev_path = std::env::var_os("PATH");
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("PATH", &bin_dir);
        }
        Ok(Self {
            _lock: lock,
            _tmp: tmp,
            home,
            bin_dir,
            prev_home,
            prev_path,
        })
    }
}

impl Drop for IsolatedServiceEnv {
    /// 退出作用域时自动恢复原始环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.prev_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
            match &self.prev_path {
                Some(prev) => std::env::set_var("PATH", prev),
                None => std::env::remove_var("PATH"),
            }
        }
    }
}

/// 创建父目录并写入指定字节长度的测试文件。
fn write_bytes(path: &Path, size: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![0x66u8; size])?;
    Ok(())
}

/// 将文件修改时间回拨指定天数。
fn backdate_days(path: &Path, days: u64) -> TestResult {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    fs::File::open(path)?.set_modified(target)?;
    Ok(())
}

/// 构造用于报告剪枝与跨分类重叠校验的清理条目夹具。
fn make_cleanup_item(
    id: &str,
    category: CleanupCategory,
    path: &str,
    risk: CleanupRiskLevel,
    is_primary: bool,
) -> CleanupItem {
    CleanupItem {
        id: id.to_string(),
        category,
        subcategory: "Test".to_string(),
        title: id.to_string(),
        target_path: path.to_string(),
        resource_id: path.to_string(),
        size_bytes: 10_000,
        last_modified_epoch_secs: None,
        inactive_days: Some(30),
        risk,
        action: if risk == CleanupRiskLevel::Protected {
            CleanupActionKind::AdvisoryOnly
        } else {
            CleanupActionKind::MoveToTrash
        },
        recommended_selected: risk == CleanupRiskLevel::Safe && !is_primary,
        reason: "fixture".to_string(),
        rebuild_hint: None,
        group_id: Some("grp:overlap".to_string()),
        group_title: None,
        is_group_primary: is_primary,
        project_root: None,
        protection_reason: (risk == CleanupRiskLevel::Protected)
            .then(|| "locked-reason".to_string()),
        metadata_notes: Vec::new(),
    }
}

/// 验证配置加载、默认保存、空分类回退、波浪号展开与项目及扫描目录解析。
#[test]
fn config_persistence_tilde_expansion_and_directory_resolution_cover_all_edges() -> TestResult {
    let env = IsolatedServiceEnv::enter()?;
    let home = &env.home;

    assert!(expand_tilde("").is_none());
    assert!(expand_tilde("   ").is_none());
    assert_eq!(expand_tilde("~"), Some(home.clone()));
    assert_eq!(expand_tilde("~/Projects"), Some(home.join("Projects")));
    assert_eq!(expand_tilde("/tmp/abs"), Some(PathBuf::from("/tmp/abs")));

    let missing_cfg = load_config_from(&home.join("missing.json"));
    assert!(!missing_cfg.enabled_categories.is_empty());

    let corrupt_path = home.join("corrupt.json");
    fs::write(&corrupt_path, "{broken json")?;
    assert!(
        !load_config_from(&corrupt_path)
            .enabled_categories
            .is_empty()
    );

    let empty_cats_path = home.join("empty_cats.json");
    let mut cfg = CleanupConfig::default_macos();
    cfg.enabled_categories.clear();
    fs::write(&empty_cats_path, serde_json::to_string(&cfg)?)?;
    assert_eq!(
        load_config_from(&empty_cats_path).enabled_categories.len(),
        CleanupCategory::all().len()
    );

    cfg.stale_project_days = 77;
    cfg.enabled_categories = vec![CleanupCategory::DevToolCaches];
    save_default_config(&cfg)?;
    let reloaded = load_default_config();
    assert_eq!(reloaded.stale_project_days, 77);

    fs::create_dir_all(home.join("Projects"))?;
    fs::create_dir_all(home.join("Documents/Code"))?;
    fs::create_dir_all(home.join("Downloads"))?;
    let mut resolve_cfg = CleanupConfig::default_macos();
    resolve_cfg.project_roots = vec![
        "~/Projects".to_string(),
        home.join("Projects").to_string_lossy().to_string(),
        "~/MissingProj".to_string(),
    ];
    resolve_cfg.auto_detect_project_roots = true;
    resolve_cfg.scan_directories = vec![
        "~/Downloads".to_string(),
        home.join("Downloads").to_string_lossy().to_string(),
        "~/NoSuchScanDir".to_string(),
    ];

    let proj_roots = resolve_project_roots(&resolve_cfg);
    assert_eq!(proj_roots.len(), 2);
    let scan_dirs = resolve_scan_directories(&resolve_cfg);
    assert_eq!(scan_dirs.len(), 1);
    Ok(())
}

/// 验证深度清理服务的默认构造、配置更新、缓存剪枝、协作取消与全分类扫描调度。
#[tokio::test]
async fn deep_cleanup_service_scan_cancel_cache_prune_and_cli_dispatch() -> TestResult {
    let env = IsolatedServiceEnv::enter()?;
    let home = &env.home;
    let dl = home.join("Downloads");
    write_bytes(&dl.join("Sample-2.0.dmg"), 8_192)?;
    write_bytes(&dl.join("Sample-1.0.dmg"), 8_192)?;
    let fake_docker = env.bin_dir.join("docker");
    fs::write(&fake_docker, "#!/bin/sh\nexit 1\n")?;
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755))?;

    let svc = DeepCleanupService::default();
    assert!(svc.cached_report().is_none());
    let updated = svc.add_ignored_path("  /tmp/keep-me  ".to_string(), true)?;
    assert!(updated.ignored_paths.contains(&"/tmp/keep-me".to_string()));
    let same = svc.add_ignored_path("/tmp/keep-me".to_string(), false)?;
    assert_eq!(same.ignored_paths, updated.ignored_paths);

    let mut cfg = CleanupConfig::default_macos();
    cfg.auto_detect_project_roots = false;
    cfg.project_roots.clear();
    cfg.scan_directories = vec![dl.to_string_lossy().to_string()];
    cfg.enable_binary_slimming = false;
    cfg.enabled_categories = CleanupCategory::all();

    let cancelled = Arc::new(AtomicBool::new(true));
    assert!(
        svc.scan_with_cancel(Some(cfg.clone()), Some(Arc::clone(&cancelled)), |_| {})
            .await
            .is_err()
    );
    assert!(
        svc.scan_isolated_with_cancel(Some(cfg.clone()), Some(cancelled), |_| {})
            .await
            .is_err()
    );
    assert!(svc.cached_report().is_none());

    let report = svc.scan(Some(cfg), |_| {}).await?;
    assert!(svc.cached_report().is_some());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("未自动发现常见代码目录"))
    );

    assert!(svc.prune_cached_items(&HashSet::new()).is_none());
    let mut ids = HashSet::new();
    ids.insert("non-existent-id".to_string());
    assert!(svc.prune_cached_items(&ids).is_none());

    if let Some(first_id) = report.items.first().map(|i| i.id.clone()) {
        let mut drop_ids = HashSet::new();
        drop_ids.insert(first_id);
        let pruned = svc.prune_cached_items(&drop_ids);
        assert!(pruned.is_some());
    }

    for (action, resource, target) in [
        (CleanupActionKind::MoveToTrash, "x", "/tmp/x"),
        (CleanupActionKind::AdvisoryOnly, "x", "/tmp/x"),
        (CleanupActionKind::DockerImageRemove, "-bad", "docker://x"),
        (CleanupActionKind::OllamaModelRemove, "-bad", "ollama://x"),
        (
            CleanupActionKind::XcodeUnavailableSimulatorsPrune,
            "bad-id",
            "/tmp/x",
        ),
        (CleanupActionKind::EmptyTrashVolume, "x", "relative/path"),
        (CleanupActionKind::TimeMachineThinSnapshots, "bad", "tm://x"),
        (CleanupActionKind::RemoveAppLanguages, "bad", "/tmp/noapp"),
        (CleanupActionKind::ThinUniversalBinary, "bad", "/tmp/noapp"),
    ] {
        let outcome = svc
            .execute_cli_action(&CleanupActionRequest {
                item_id: "id".to_string(),
                action,
                resource_id: resource.to_string(),
                target_path: target.to_string(),
            })
            .await;
        assert!(!outcome.succeeded, "expected failure for {action:?}");
    }
    Ok(())
}

/// 构造包含主副本重叠、保护重叠、复核重叠与子路径待裁剪条目的测试报告。
fn build_overlap_report_fixture() -> CleanupScanReport {
    let items = vec![
        make_cleanup_item(
            "dup:primary",
            CleanupCategory::DuplicateFiles,
            "/tmp/overlap/shared.bin",
            CleanupRiskLevel::Safe,
            true,
        ),
        make_cleanup_item(
            "dup:copy",
            CleanupCategory::DuplicateFiles,
            "/tmp/overlap/copy.bin",
            CleanupRiskLevel::Safe,
            false,
        ),
        make_cleanup_item(
            "cache:same-primary",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/overlap/shared.bin",
            CleanupRiskLevel::Safe,
            false,
        ),
        make_cleanup_item(
            "prot:1",
            CleanupCategory::StaleProjectArtifacts,
            "/tmp/overlap/protected.dat",
            CleanupRiskLevel::Protected,
            false,
        ),
        make_cleanup_item(
            "cache:same-prot",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/overlap/protected.dat",
            CleanupRiskLevel::Safe,
            false,
        ),
        make_cleanup_item(
            "rev:1",
            CleanupCategory::OrphanedAppLeftovers,
            "/tmp/overlap/review.dat",
            CleanupRiskLevel::ReviewRequired,
            false,
        ),
        make_cleanup_item(
            "cache:same-review",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/overlap/review.dat",
            CleanupRiskLevel::Safe,
            false,
        ),
        make_cleanup_item(
            "cache:child",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/removed_root/nested/a.bin",
            CleanupRiskLevel::Safe,
            false,
        ),
    ];
    let mut notes = HashMap::new();
    notes.insert(
        CleanupCategory::DockerSlimming,
        "Docker 状态提示".to_string(),
    );
    let summaries = CleanupCategory::all()
        .into_iter()
        .map(|cat| CategorySummary {
            category: cat,
            item_count: 0,
            reclaimable_bytes: 0,
            protected_count: 0,
            status_note: notes.get(&cat).cloned(),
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

/// 验证报告剪枝按祖先路径裁剪、保留分类说明并跨分类传播主副本锁定、保护与复核级别。
#[test]
fn report_prune_handles_prefix_removal_status_notes_and_cross_category_overlaps() -> TestResult {
    let report = build_overlap_report_fixture();
    assert!(prune_report_by_ids_and_paths(&report, &HashSet::new(), &HashSet::new()).is_none());

    let mut removed_paths = HashSet::new();
    removed_paths.insert("/tmp/removed_root".to_string());
    let pruned = prune_report_by_ids_and_paths(&report, &HashSet::new(), &removed_paths)
        .ok_or("expected child under removed dir to be pruned")?;

    assert!(pruned.items.iter().all(|i| i.id != "cache:child"));
    let locked_by_primary = pruned
        .items
        .iter()
        .find(|i| i.id == "cache:same-primary")
        .ok_or("missing primary overlap item")?;
    assert_eq!(locked_by_primary.risk, CleanupRiskLevel::Protected);
    assert_eq!(locked_by_primary.action, CleanupActionKind::AdvisoryOnly);

    let locked_by_prot = pruned
        .items
        .iter()
        .find(|i| i.id == "cache:same-prot")
        .ok_or("missing protected overlap item")?;
    assert_eq!(locked_by_prot.risk, CleanupRiskLevel::Protected);

    let downgraded = pruned
        .items
        .iter()
        .find(|i| i.id == "cache:same-review")
        .ok_or("missing review overlap item")?;
    assert_eq!(downgraded.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!downgraded.recommended_selected);

    assert!(pruned.category_summaries.iter().any(|s| {
        s.category == CleanupCategory::DockerSlimming
            && s.status_note.as_deref() == Some("Docker 状态提示")
    }));
    Ok(())
}

/// 构造包含用户缓存、系统只读缓存、过期/大日志及受限废纸篓的综合测试目录夹具。
fn populate_system_cache_and_log_fixture(
    home: &Path,
    sys_lib: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn Error>> {
    write_bytes(&home.join("Library/Caches/Google/Chrome/c.bin"), 16_384)?;
    write_bytes(&home.join("Library/Caches/Firefox/f.bin"), 16_384)?;
    write_bytes(&home.join("Library/Caches/com.custom.idle/i.bin"), 16_384)?;
    write_bytes(
        &home.join("Library/Caches/com.custom.running/r.bin"),
        16_384,
    )?;
    write_bytes(
        &home.join("Library/Caches/com.apple.Safari/skip.bin"),
        16_384,
    )?;

    let aged_log_dir = home.join("Library/Logs/OldAppLog");
    write_bytes(&aged_log_dir.join("nested/old.log"), 12_288)?;
    backdate_days(&aged_log_dir.join("nested/old.log"), 60)?;
    backdate_days(&aged_log_dir.join("nested"), 60)?;
    backdate_days(&aged_log_dir, 60)?;
    write_bytes(&home.join("Library/Logs/FreshBigApp/big.log"), 32_768)?;
    write_bytes(&home.join("Library/Logs/RunningApp/live.log"), 32_768)?;
    write_bytes(
        &home.join("Library/Logs/DiagnosticReports/skip.ips"),
        32_768,
    )?;

    let sys_writable_cache = sys_lib.join("Caches/com.vendor.writable");
    let sys_readonly_cache = sys_lib.join("Caches/com.vendor.readonly");
    let sys_running_cache = sys_lib.join("Caches/com.vendor.running");
    write_bytes(&sys_writable_cache.join("w.bin"), 16_384)?;
    write_bytes(&sys_readonly_cache.join("r.bin"), 16_384)?;
    write_bytes(&sys_running_cache.join("live.bin"), 16_384)?;
    fs::set_permissions(&sys_readonly_cache, fs::Permissions::from_mode(0o555))?;

    let sys_writable_log = sys_lib.join("Logs/VendorWritableLog");
    let sys_readonly_log = sys_lib.join("Logs/VendorReadonlyLog");
    write_bytes(&sys_writable_log.join("a.log"), 32_768)?;
    write_bytes(&sys_readonly_log.join("b.log"), 32_768)?;
    fs::set_permissions(&sys_readonly_log, fs::Permissions::from_mode(0o555))?;
    symlink(&sys_writable_log, sys_lib.join("Logs/LinkLog"))?;

    let locked_trash = home.join(".Trash");
    fs::create_dir_all(&locked_trash)?;
    fs::set_permissions(&locked_trash, fs::Permissions::from_mode(0o000))?;
    Ok((sys_readonly_cache, sys_readonly_log, locked_trash))
}

/// 验证系统与应用缓存扫描覆盖运行中保护、系统只读缓存/日志、过期与大体积日志及权限受限状态提示。
#[test]
fn system_app_caches_and_logs_cover_running_readonly_aged_and_diagnostics() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let sys_lib = root.join("SysLib");
    let (sys_readonly_cache, sys_readonly_log, locked_trash) =
        populate_system_cache_and_log_fixture(&home, &sys_lib)?;

    let active_guard = ActiveUsageSnapshot::default().with_running_apps(vec![
        (
            Some("org.mozilla.firefox".to_string()),
            "Firefox".to_string(),
        ),
        (
            Some("com.custom.running".to_string()),
            "RunningApp".to_string(),
        ),
        (
            Some("com.vendor.running".to_string()),
            "VendorRunning".to_string(),
        ),
    ]);
    let cfg = CleanupConfig::default_macos();
    let thresholds = SystemCacheThresholds {
        app_cache_min_bytes: 8_192,
        general_cache_min_bytes: 8_192,
        large_log_min_bytes: 20_480,
        aged_log_min_bytes: 8_192,
        aged_log_min_days: 30,
    };

    let output = scan_system_and_app_caches_with_context_diagnostics(
        &home,
        Some(&sys_lib),
        &cfg,
        &active_guard,
        thresholds,
    );

    fs::set_permissions(&sys_readonly_cache, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&sys_readonly_log, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&locked_trash, fs::Permissions::from_mode(0o755))?;

    assert!(output.status_note.is_some());
    assert!(!output.warnings.is_empty());
    assert!(
        output
            .items
            .iter()
            .any(|i| i.id == "syscache:chrome_cache" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(
        output
            .items
            .iter()
            .any(|i| i.id == "syscache:firefox_cache" && i.risk == CleanupRiskLevel::Protected)
    );
    assert!(
        output
            .items
            .iter()
            .any(|i| i.id == "syscache:user:com.custom.idle" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(output.items.iter().any(|i| {
        i.id == "syscache:user:com.custom.running" && i.risk == CleanupRiskLevel::Protected
    }));
    assert!(output.items.iter().any(|i| {
        i.id == "syscache:system:com.vendor.readonly" && i.risk == CleanupRiskLevel::Protected
    }));
    assert!(output.items.iter().any(|i| {
        i.id == "syscache:system:com.vendor.writable" && i.risk == CleanupRiskLevel::ReviewRequired
    }));
    assert!(
        output
            .items
            .iter()
            .any(|i| i.id == "syscache:log:OldAppLog" && i.risk == CleanupRiskLevel::Safe)
    );
    assert!(output.items.iter().any(|i| {
        i.id == "syscache:log:FreshBigApp" && i.risk == CleanupRiskLevel::ReviewRequired
    }));
    assert!(
        output
            .items
            .iter()
            .any(|i| i.id == "syscache:log:RunningApp" && i.risk == CleanupRiskLevel::Protected)
    );
    assert!(output.items.iter().any(|i| {
        i.id == "syscache:syslog:VendorReadonlyLog" && i.risk == CleanupRiskLevel::Protected
    }));

    assert!(!scan_system_and_app_caches_in(&home, &cfg, 8_192).is_empty());
    Ok(())
}
