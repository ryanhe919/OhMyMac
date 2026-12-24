//! 深度清理模块安全集成测试，覆盖命令注入拦截、符号链接隔离与受保护路径防护。

use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use omm_cleanup::DeepCleanupService;
use omm_cleanup::active_guard::ActiveUsageSnapshot;
use omm_cleanup::broken_launch_items::scan_broken_launch_items_in;
use omm_cleanup::broken_prefs::scan_broken_preferences_in;
use omm_cleanup::duplicates::scan_duplicate_files;
use omm_cleanup::installers::scan_old_installers;
use omm_cleanup::ios_backups::scan_ios_backups_and_firmware_in;
use omm_cleanup::media_versions::scan_media_and_versions_in;
use omm_cleanup::stale_projects::scan_stale_projects_with_threshold;
use omm_cleanup::system_app_caches::{
    SystemCacheThresholds, scan_system_and_app_caches_with_context,
};
use omm_domain::{
    CleanupActionKind, CleanupActionRequest, CleanupCategory, CleanupConfig, CleanupRiskLevel,
    DomainError, MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::now_epoch_secs;

type TestResult = Result<(), Box<dyn Error>>;

const MALICIOUS_RESOURCE_IDS: &[&str] = &[
    // 用于验证不可逆命令行清理动作拒绝注入与越界标识的测试样本
    "",
    "   ",
    "--force",
    "-f",
    "-a",
    "--all",
    "; rm -rf /",
    "$(id)",
    "valid\nrm -rf /",
    "../../etc/passwd",
    "target | cat /etc/passwd",
];

const DOCKER_REMOVE_ACTIONS: &[CleanupActionKind] = &[
    // 不可逆的 Docker 资源删除动作集合
    CleanupActionKind::DockerImageRemove,
    CleanupActionKind::DockerVolumeRemove,
    CleanupActionKind::DockerContainerRemove,
];

const PROTECTED_SYSTEM_PATHS: &[&str] = &[
    // 禁止删除的系统核心目录与敏感路径样本
    "/",
    "/System/Applications/Safari.app",
    "/etc/hosts",
    "/private/etc/hosts",
    "/Applications",
    "/Applications/../System/Applications/Safari.app",
    "/Users/demo/project/.git",
    "/Users/demo/project/.git/HEAD",
];

/// 仅拦截指定受保护目录前缀的测试安全守卫。
struct PrefixBlockingGuard {
    blocked_prefix: PathBuf,
}

impl SafetyGuard for PrefixBlockingGuard {
    /// 拒绝落入受保护前缀下的任意删除请求并委托默认系统守卫检查其余路径。
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError> {
        if path.starts_with(&self.blocked_prefix) {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "test protected prefix".to_string(),
            });
        }
        MacOsSafetyGuard.validate_removable(path)
    }
}

/// 构造用于安全测试的单条清理动作请求。
fn build_action_request(
    item_id: &str,
    action: CleanupActionKind,
    resource_id: &str,
    target_path: &str,
) -> CleanupActionRequest {
    CleanupActionRequest {
        item_id: item_id.to_string(),
        action,
        resource_id: resource_id.to_string(),
        target_path: target_path.to_string(),
    }
}

/// 将指定文件的最后修改时间回拨给定天数。
fn backdate_file(path: &Path, age_days: u64) -> TestResult {
    let target = SystemTime::now() - Duration::from_secs(age_days * 86_400);
    let file = fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(target)?;
    Ok(())
}

/// 构建针对指定目录与分类的孤立清理配置。
fn build_isolated_config(
    scan_dirs: Vec<String>,
    categories: Vec<CleanupCategory>,
) -> CleanupConfig {
    let mut cfg = CleanupConfig::default_macos();
    cfg.auto_detect_project_roots = false;
    cfg.project_roots = vec![];
    cfg.scan_directories = scan_dirs;
    cfg.duplicate_min_bytes = 1024;
    cfg.enabled_categories = categories;
    cfg
}

/// 验证 Docker 镜像、数据卷与容器删除动作严格拦截恶意参数与命令注入。
#[tokio::test]
async fn docker_actions_reject_malicious_ids_and_command_injection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let canary = tmp.path().join("docker_injection_canary");
    let canary_semicolon = format!("nonexistent; touch {}", canary.display());
    let canary_subshell = format!("$(touch {})", canary.display());

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    let mut payloads: Vec<&str> = MALICIOUS_RESOURCE_IDS.to_vec();
    payloads.push(&canary_semicolon);
    payloads.push(&canary_subshell);

    for &action in DOCKER_REMOVE_ACTIONS {
        for (idx, payload) in payloads.iter().enumerate() {
            let req = build_action_request(
                &format!("docker-sec-{idx}"),
                action,
                payload,
                &format!("docker://{payload}"),
            );
            let outcome = service.execute_cli_action(&req).await;
            assert!(
                !outcome.succeeded,
                "Docker action {action:?} must reject payload {payload:?}, got: {}",
                outcome.message
            );
            assert_eq!(outcome.reclaimed_bytes, 0);
            assert!(!outcome.message.is_empty());
            assert!(
                !canary.exists(),
                "command injection created canary for payload {payload:?}"
            );
        }
    }
    Ok(())
}

/// 验证 Ollama 模型删除动作严格拦截恶意模型名与命令注入。
#[tokio::test]
async fn ollama_remove_rejects_malicious_names_and_command_injection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let canary = tmp.path().join("ollama_injection_canary");
    let canary_semicolon = format!("llama3; touch {}", canary.display());
    let canary_subshell = format!("$(touch {})", canary.display());

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    let mut payloads: Vec<&str> = MALICIOUS_RESOURCE_IDS.to_vec();
    payloads.push(&canary_semicolon);
    payloads.push(&canary_subshell);

    for (idx, payload) in payloads.iter().enumerate() {
        let req = build_action_request(
            &format!("ollama-sec-{idx}"),
            CleanupActionKind::OllamaModelRemove,
            payload,
            &format!("ollama://{payload}"),
        );
        let outcome = service.execute_cli_action(&req).await;
        assert!(
            !outcome.succeeded,
            "Ollama remove must reject payload {payload:?}, got: {}",
            outcome.message
        );
        assert_eq!(outcome.reclaimed_bytes, 0);
        assert!(!outcome.message.is_empty());
        assert!(
            !canary.exists(),
            "command injection created canary for payload {payload:?}"
        );
    }
    Ok(())
}

/// 验证重复文件扫描遇到指向外部受保护目录及文件的符号链接时绝不跟随。
#[tokio::test]
async fn duplicate_scan_never_follows_symlinks_to_external_or_protected_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let scan_dir = root.join("scan_zone");
    let external_dir = root.join("external_protected");
    fs::create_dir_all(&scan_dir)?;
    fs::create_dir_all(&external_dir)?;

    let payload = vec![0x5Au8; 4096];
    fs::write(scan_dir.join("local.bin"), &payload)?;
    fs::write(external_dir.join("secret.bin"), &payload)?;
    fs::write(external_dir.join("secret_copy.bin"), &payload)?;

    symlink(&external_dir, scan_dir.join("link_to_external"))?;
    symlink(
        external_dir.join("secret.bin"),
        scan_dir.join("link_to_secret.bin"),
    )?;
    symlink(Path::new("/etc"), scan_dir.join("link_to_etc"))?;
    symlink(Path::new("/etc/hosts"), scan_dir.join("link_to_hosts"))?;

    let cfg = build_isolated_config(
        vec![scan_dir.to_string_lossy().to_string()],
        vec![CleanupCategory::DuplicateFiles],
    );
    let direct_items = scan_duplicate_files(std::slice::from_ref(&scan_dir), &cfg);
    assert!(
        direct_items.is_empty(),
        "symlink targets must never produce duplicate items: {direct_items:?}"
    );

    fs::write(scan_dir.join("local (1).bin"), &payload)?;
    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), cfg.clone());
    let report = service.scan(Some(cfg), |_| {}).await?;
    assert_eq!(report.items.len(), 2);
    for item in &report.items {
        let target = Path::new(&item.target_path);
        assert!(
            target.starts_with(&scan_dir),
            "unexpected path outside scan_dir: {}",
            item.target_path
        );
        assert!(!item.target_path.contains("external_protected"));
        assert!(!item.target_path.contains("link_to_"));
        assert!(!item.target_path.starts_with("/etc"));
    }
    Ok(())
}

/// 验证休眠项目扫描遇到指向外部受保护目录的产物或项目符号链接时绝不跟随。
#[test]
fn stale_project_scan_never_follows_symlinks_to_protected_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let projects_root = root.join("projects");
    let external_dir = root.join("external_protected");
    let external_proj = external_dir.join("hidden_stale_app");
    fs::create_dir_all(projects_root.join("symlink_artifact_app"))?;
    fs::create_dir_all(external_proj.join("node_modules/pkg"))?;

    fs::write(external_proj.join("package.json"), "{}")?;
    fs::write(external_proj.join("node_modules/pkg/index.js"), "x")?;
    backdate_file(&external_proj.join("package.json"), 90)?;

    let local_proj = projects_root.join("symlink_artifact_app");
    fs::write(local_proj.join("package.json"), "{}")?;
    fs::write(local_proj.join("Cargo.toml"), "[package]\nname='x'\n")?;
    backdate_file(&local_proj.join("package.json"), 90)?;
    backdate_file(&local_proj.join("Cargo.toml"), 90)?;

    symlink(&external_dir, local_proj.join("node_modules"))?;
    symlink(Path::new("/etc"), local_proj.join("target"))?;
    symlink(&external_proj, projects_root.join("linked_project"))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.stale_project_days = 30;
    let items = scan_stale_projects_with_threshold(
        &[projects_root],
        &cfg,
        &ActiveUsageSnapshot::default(),
        0,
        now_epoch_secs(),
    );
    assert!(
        items.is_empty(),
        "stale project scan must not follow symlinks: {items:?}"
    );
    Ok(())
}

/// 验证旧安装包扫描遇到指向外部受保护目录或文件的符号链接时绝不跟随。
#[test]
fn old_installer_scan_never_follows_symlinks_to_protected_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let scan_dir = root.join("downloads");
    let external_dir = root.join("external_protected");
    fs::create_dir_all(&scan_dir)?;
    fs::create_dir_all(&external_dir)?;

    fs::write(
        external_dir.join("ProtectedSuite-1.0.0.dmg"),
        vec![1u8; 2048],
    )?;
    fs::write(
        external_dir.join("ProtectedSuite-2.0.0.dmg"),
        vec![2u8; 2048],
    )?;

    symlink(&external_dir, scan_dir.join("linked_external_dir"))?;
    symlink(Path::new("/etc"), scan_dir.join("linked_etc_dir"))?;
    symlink(
        external_dir.join("ProtectedSuite-1.0.0.dmg"),
        scan_dir.join("LinkedSuite-1.0.0.dmg"),
    )?;
    symlink(
        external_dir.join("ProtectedSuite-2.0.0.dmg"),
        scan_dir.join("LinkedSuite-2.0.0.dmg"),
    )?;

    let cfg = CleanupConfig::default_macos();
    let items = scan_old_installers(&[scan_dir], &cfg);
    assert!(
        items.is_empty(),
        "old installer scan must not follow symlinks: {items:?}"
    );
    Ok(())
}

/// 验证只读提示动作与受保护系统路径执行请求被严格拦截且扫描层会过滤不安全路径。
#[tokio::test]
async fn advisory_only_and_protected_paths_are_safely_blocked() -> TestResult {
    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());

    let advisory_req = build_action_request(
        "advisory-protected",
        CleanupActionKind::AdvisoryOnly,
        "/System/Applications/Safari.app",
        "/System/Applications/Safari.app",
    );
    let advisory_outcome = service.execute_cli_action(&advisory_req).await;
    assert!(!advisory_outcome.succeeded);
    assert_eq!(advisory_outcome.reclaimed_bytes, 0);
    assert!(advisory_outcome.message.contains("受保护"));

    for path_str in PROTECTED_SYSTEM_PATHS {
        assert!(
            MacOsSafetyGuard
                .validate_removable(Path::new(path_str))
                .is_err(),
            "safety guard must reject {path_str}"
        );
        let trash_req = build_action_request(
            "trash-protected",
            CleanupActionKind::MoveToTrash,
            path_str,
            path_str,
        );
        let trash_outcome = service.execute_cli_action(&trash_req).await;
        assert!(!trash_outcome.succeeded);
        assert_eq!(trash_outcome.reclaimed_bytes, 0);
    }

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let protected_zone = root.join("protected_zone");
    let allowed_zone = root.join("allowed_zone");
    fs::create_dir_all(&protected_zone)?;
    fs::create_dir_all(&allowed_zone)?;

    let payload = vec![0x77u8; 4096];
    fs::write(protected_zone.join("secret.bin"), &payload)?;
    fs::write(protected_zone.join("secret (1).bin"), &payload)?;
    fs::write(allowed_zone.join("safe.bin"), &payload)?;
    fs::write(allowed_zone.join("safe (1).bin"), &payload)?;

    let guard = Arc::new(PrefixBlockingGuard {
        blocked_prefix: protected_zone.clone(),
    });
    let cfg = build_isolated_config(
        vec![
            protected_zone.to_string_lossy().to_string(),
            allowed_zone.to_string_lossy().to_string(),
        ],
        vec![CleanupCategory::DuplicateFiles],
    );
    let guarded_service = DeepCleanupService::new(guard, cfg.clone());
    let report = guarded_service.scan(Some(cfg), |_| {}).await?;

    assert!(!report.items.is_empty());
    assert!(
        report
            .items
            .iter()
            .all(|item| !Path::new(&item.target_path).starts_with(&protected_zone)),
        "protected zone items must be stripped by safety guard"
    );
    Ok(())
}

/// 在合成沙盒中写入苹果核心偏好、系统缓存、照片原片与符号链接逃逸安全测试样本。
fn populate_system_junk_security_fixtures(home: &Path, sys_lib: &Path) -> TestResult {
    let prefs = home.join("Library/Preferences");
    let caches = home.join("Library/Caches");
    let user_agents = home.join("Library/LaunchAgents");
    let sys_daemons = sys_lib.join("LaunchDaemons");
    let photos_lib = home.join("Pictures/Photos Library.photoslibrary");
    for dir in [
        prefs.clone(),
        caches.join("com.apple.Safari"),
        caches.join("CloudKit"),
        caches.join("dev.ohmymac.app"),
        user_agents.clone(),
        sys_daemons.clone(),
        photos_lib.join("originals"),
        photos_lib.join("masters"),
        photos_lib.join("database"),
        photos_lib.join("resources"),
    ] {
        fs::create_dir_all(dir)?;
    }
    for name in [
        "com.apple.finder.plist",
        ".GlobalPreferences.plist",
        "loginwindow.plist",
        "pbs.plist",
        "dev.ohmymac.prefs.plist",
    ] {
        let p = prefs.join(name);
        fs::write(&p, b"corrupted-not-plist")?;
        backdate_file(&p, 2)?;
    }
    symlink(Path::new("/etc/hosts"), prefs.join("com.evil.escape.plist"))?;
    fs::write(caches.join("com.apple.Safari/a.bin"), vec![1u8; 4096])?;
    fs::write(caches.join("CloudKit/b.bin"), vec![1u8; 4096])?;
    fs::write(caches.join("dev.ohmymac.app/c.bin"), vec![1u8; 4096])?;
    symlink(Path::new("/etc"), caches.join("com.evil.etc"))?;
    fs::write(photos_lib.join("originals/photo.heic"), vec![2u8; 8192])?;
    fs::write(photos_lib.join("masters/raw.dng"), vec![2u8; 8192])?;
    fs::write(photos_lib.join("database/Photos.sqlite"), vec![2u8; 8192])?;
    symlink(
        photos_lib.join("originals"),
        photos_lib.join("resources/caches"),
    )?;
    write_launch_fixture(
        &user_agents.join("com.apple.core.helper.plist"),
        "com.apple.core.helper",
        "/Applications/Nonexistent.app/Contents/MacOS/X",
    )?;
    write_launch_fixture(
        &sys_daemons.join("com.vendor.rootdaemon.plist"),
        "com.vendor.rootdaemon",
        "/Applications/RemovedVendor.app/Contents/MacOS/Daemon",
    )
}

/// 写入包含单个标签与程序路径的最小启动项 XML Plist 文件。
fn write_launch_fixture(path: &Path, label: &str, program: &str) -> TestResult {
    let mut dict = plist::Dictionary::new();
    dict.insert("Label".to_string(), plist::Value::String(label.to_string()));
    dict.insert(
        "Program".to_string(),
        plist::Value::String(program.to_string()),
    );
    plist::Value::Dictionary(dict).to_file_xml(path)?;
    Ok(())
}

/// 验证系统垃圾全量扫描绝不误报苹果核心偏好、SIP 目录、照片原片与符号链接逃逸。
#[tokio::test]
async fn system_junk_protects_apple_plists_photos_originals_symlinks_and_simctl_injection()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let sys_lib = root.join("SystemLib");
    populate_system_junk_security_fixtures(&home, &sys_lib)?;

    let cfg = CleanupConfig::default_macos();
    assert!(scan_broken_preferences_in(&home, &cfg, now_epoch_secs()).is_empty());
    assert!(
        scan_system_and_app_caches_with_context(
            &home,
            None,
            &cfg,
            &ActiveUsageSnapshot::default(),
            SystemCacheThresholds::uniform(1),
        )
        .is_empty()
    );
    assert!(
        scan_media_and_versions_in(&home, &[], &cfg, 1, 1)
            .items
            .is_empty()
    );

    let launch_items = scan_broken_launch_items_in(&home, Some(&sys_lib), &cfg);
    assert!(
        launch_items
            .iter()
            .all(|i| i.action == CleanupActionKind::AdvisoryOnly
                && i.risk == CleanupRiskLevel::Protected)
    );

    let canary = root.join("simctl_injection_canary");
    let canary_semicolon = format!("xcode:simctl_unavailable; touch {}", canary.display());
    let canary_subshell = format!("$(touch {})", canary.display());
    let mut payloads: Vec<&str> = MALICIOUS_RESOURCE_IDS.to_vec();
    payloads.push(&canary_semicolon);
    payloads.push(&canary_subshell);
    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), cfg);
    for (idx, payload) in payloads.iter().enumerate() {
        let req = build_action_request(
            &format!("simctl-sec-{idx}"),
            CleanupActionKind::XcodeUnavailableSimulatorsPrune,
            payload,
            "/private/tmp/simctl",
        );
        let outcome = service.execute_cli_action(&req).await;
        assert!(!outcome.succeeded);
        assert!(!canary.exists());
    }
    Ok(())
}

/// 验证无完全磁盘访问权限时扫描 iOS 备份、照片图库与不可读偏好能够安全降级且不误删。
#[test]
fn system_junk_degrades_gracefully_on_permission_denied() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let backup_dir = home.join("Library/Application Support/MobileSync/Backup");
    let photos_lib = home.join("Pictures/Photos Library.photoslibrary");
    let prefs_dir = home.join("Library/Preferences");
    fs::create_dir_all(&backup_dir)?;
    fs::create_dir_all(&photos_lib)?;
    fs::create_dir_all(&prefs_dir)?;

    let locked_valid_plist = prefs_dir.join("com.vendor.locked.plist");
    let mut dict = plist::Dictionary::new();
    dict.insert("Key".to_string(), plist::Value::String("Val".to_string()));
    plist::Value::Dictionary(dict).to_file_xml(&locked_valid_plist)?;
    backdate_file(&locked_valid_plist, 2)?;

    fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o000))?;
    fs::set_permissions(&photos_lib, fs::Permissions::from_mode(0o000))?;
    fs::set_permissions(&locked_valid_plist, fs::Permissions::from_mode(0o000))?;

    let cfg = CleanupConfig::default_macos();
    let ios_out = scan_ios_backups_and_firmware_in(&home, &cfg);
    let media_out = scan_media_and_versions_in(&home, &[], &cfg, 1, 1);
    let pref_items = scan_broken_preferences_in(&home, &cfg, now_epoch_secs());

    fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&photos_lib, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&locked_valid_plist, fs::Permissions::from_mode(0o644))?;

    assert!(pref_items.is_empty());
    assert!(!ios_out.warnings.is_empty());
    assert_eq!(ios_out.items.len(), 1);
    assert_eq!(ios_out.items[0].risk, CleanupRiskLevel::Protected);
    assert_eq!(ios_out.items[0].action, CleanupActionKind::AdvisoryOnly);
    assert!(!ios_out.items[0].recommended_selected);

    assert!(!media_out.warnings.is_empty());
    assert_eq!(media_out.items.len(), 1);
    assert_eq!(media_out.items[0].risk, CleanupRiskLevel::Protected);
    assert_eq!(media_out.items[0].action, CleanupActionKind::AdvisoryOnly);
    assert!(!media_out.items[0].recommended_selected);
    Ok(())
}
