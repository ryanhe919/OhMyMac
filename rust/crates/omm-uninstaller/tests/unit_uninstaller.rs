//! 验证卸载服务的路径安全校验、卸载计划构建、同机应用隔离、全局空间与孤立残留扫描边界。

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use omm_domain::{
    ArtifactCategory, BinaryArchitecture, CodeSignStatus, ConfidenceLevel, DomainError,
    InstallSource, NotarizationStatus, SafetyGuard, SoftwareItem,
};
use omm_uninstaller::UninstallerService;
use tempfile::TempDir;

static HOME_ENV_LOCK: Mutex<()> = Mutex::new(()); // 串行化切换测试临时主目录环境变量的互斥锁
const CACHE_BLOB_BYTES: usize = 600 * 1024; // 超过单应用缓存与快捷清理阈值的合成文件字节数
const ORPHAN_BLOB_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024; // 超过孤立残留扫描阈值的合成文件字节数

/// 管理独立临时用户主目录并在析构时恢复原始环境变量的隔离守卫。
struct IsolatedHome {
    _lock: MutexGuard<'static, ()>,
    _temp_dir: TempDir,
    home_path: PathBuf,
    previous_home: Option<OsString>,
}

impl IsolatedHome {
    /// 创建规范化临时主目录并串行切换当前测试进程的主目录指向。
    fn enter() -> Self {
        let lock = HOME_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(temp_dir) = tempfile::tempdir() else {
            panic!("failed to create isolated home directory");
        };
        let Ok(home_path) = fs::canonicalize(temp_dir.path()) else {
            panic!("failed to canonicalize isolated home directory");
        };
        let previous_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home_path);
        }
        Self {
            _lock: lock,
            _temp_dir: temp_dir,
            home_path,
            previous_home,
        }
    }

    /// 返回当前隔离测试主目录的规范路径。
    fn path(&self) -> &Path {
        &self.home_path
    }
}

impl Drop for IsolatedHome {
    /// 在测试退出或发生异常时自动恢复原始主目录环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.previous_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}

/// 拦截指定路径后缀的自定义安全守护，用于验证卸载服务依赖注入边界。
struct DenySuffixGuard {
    blocked_suffix: String,
}

impl SafetyGuard for DenySuffixGuard {
    /// 当目标路径以受限后缀结尾时返回受保护路径错误。
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError> {
        if path.to_string_lossy().ends_with(&self.blocked_suffix) {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "blocked by custom suffix guard".to_string(),
            });
        }
        Ok(())
    }
}

/// 自动创建父目录并写入指定大小的填充数据文件。
fn write_sized_file(path: &Path, size_bytes: usize) {
    if let Some(parent) = path.parent() {
        assert!(fs::create_dir_all(parent).is_ok());
    }
    let data = vec![b'x'; size_bytes];
    assert!(fs::write(path, data).is_ok());
}

/// 构造用于卸载与空间扫描测试的合成软件条目。
fn make_test_app(
    id: &str,
    name: &str,
    bundle_id: Option<&str>,
    install_path: &Path,
    source: InstallSource,
) -> SoftwareItem {
    SoftwareItem {
        id: id.to_string(),
        name: name.to_string(),
        bundle_id: bundle_id.map(ToOwned::to_owned),
        version: Some("1.0.0".to_string()),
        bundle_version: Some("100".to_string()),
        source,
        install_path: install_path.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(4_096),
        is_protected: source == InstallSource::System,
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
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 验证卸载服务的路径安全校验能够拦截高危路径并放行合法用户目录。
#[test]
fn validate_path_enforces_safety_boundaries() {
    let home = IsolatedHome::enter();
    let service = UninstallerService::default();

    let blocked = [
        PathBuf::from("/"),
        PathBuf::from("/System/Applications/Safari.app"),
        PathBuf::from("/Applications"),
        PathBuf::from("/tmp/../etc/passwd"),
        home.path().join("repo/.git/HEAD"),
        home.path().join(".ssh/id_ed25519"),
        home.path().join("Library/Keychains/login.keychain-db"),
    ];
    for path in blocked {
        assert!(
            matches!(
                service.validate_path(&path),
                Err(DomainError::ProtectedPath { .. })
            ),
            "expected validate_path to reject {}",
            path.display()
        );
    }

    assert!(
        service
            .validate_path(&home.path().join("Applications/Demo.app"))
            .is_ok()
    );
    assert!(
        service
            .validate_path(&home.path().join("Library/Caches/com.demo.app"))
            .is_ok()
    );
}

/// 验证生成卸载计划会拒绝系统路径、路径穿越及自定义守卫拦截的目标。
#[test]
fn build_plan_rejects_protected_and_custom_blocked_targets() {
    let _home = IsolatedHome::enter();
    let service = UninstallerService::default();

    let safari = make_test_app(
        "app:/System/Applications/Safari.app",
        "Safari",
        Some("com.apple.Safari"),
        Path::new("/System/Applications/Safari.app"),
        InstallSource::System,
    );
    assert!(matches!(
        service.build_plan(safari),
        Err(DomainError::ProtectedPath { .. })
    ));

    let root_apps = make_test_app(
        "app:/Applications",
        "Applications",
        None,
        Path::new("/Applications"),
        InstallSource::AppBundle,
    );
    assert!(matches!(
        service.build_plan(root_apps),
        Err(DomainError::ProtectedPath { .. })
    ));

    let traversal = make_test_app(
        "app:traversal",
        "Evil",
        Some("com.evil.app"),
        Path::new("/Applications/../System/Library"),
        InstallSource::AppBundle,
    );
    assert!(matches!(
        service.build_plan(traversal),
        Err(DomainError::ProtectedPath { .. })
    ));

    let custom_service = UninstallerService::new(Arc::new(DenySuffixGuard {
        blocked_suffix: ".locked".to_string(),
    }));
    let locked_app = make_test_app(
        "app:locked",
        "Locked",
        Some("com.example.locked"),
        Path::new("/private/tmp/Custom.locked"),
        InstallSource::AppBundle,
    );
    assert!(matches!(
        custom_service.build_plan(locked_app),
        Err(DomainError::ProtectedPath { .. })
    ));
}

/// 验证生成卸载计划对合法用户应用标注精确置信度并过滤高危清理规则。
#[test]
fn build_plan_allows_user_app_with_exact_confidence_and_filters_unsafe_zap() {
    let home = IsolatedHome::enter();
    let app_path = home.path().join("Applications/StudioDemo.app");
    write_sized_file(&app_path.join("Contents/MacOS/StudioDemo"), 4_096);

    let zap_cache = home.path().join("Library/Caches/com.studio.demo/data.bin");
    write_sized_file(&zap_cache, 8_192);
    let ssh_secret = home.path().join(".ssh/id_ed25519");
    write_sized_file(&ssh_secret, 128);

    let mut target = make_test_app(
        "app:studio-demo",
        "StudioDemo",
        Some("com.studio.demo"),
        &app_path,
        InstallSource::HomebrewCask,
    );
    target.cask_zap_paths = vec![
        "~/Library/Caches/com.studio.demo".to_string(),
        "~/Library/Caches/*".to_string(),
        "~/Library/Caches/../../.ssh/id_ed25519".to_string(),
        "~/.ssh/id_ed25519".to_string(),
        "/System/Library/CoreServices".to_string(),
    ];

    let service = UninstallerService::default();
    let Ok(plan) = service.build_plan(target) else {
        panic!("expected valid user app build_plan to succeed");
    };

    let Some(binary) = plan
        .artifacts
        .iter()
        .find(|a| a.category == ArtifactCategory::AppBinary)
    else {
        panic!("expected AppBinary artifact in plan");
    };
    assert_eq!(binary.confidence, ConfidenceLevel::Exact);
    assert!(!binary.is_protected);

    let Some(cache) = plan
        .artifacts
        .iter()
        .find(|a| a.path.ends_with("Library/Caches/com.studio.demo"))
    else {
        panic!("expected exact zap cache artifact in plan");
    };
    assert_eq!(cache.category, ArtifactCategory::Cache);
    assert_eq!(cache.confidence, ConfidenceLevel::Exact);
    assert!(cache.safe_to_clean);

    assert!(
        plan.artifacts
            .iter()
            .all(|a| !a.path.contains(".ssh") && !a.path.starts_with("/System"))
    );
}

/// 在临时主目录下构造同源主应用与辅助应用的关联目录夹具。
fn populate_peer_storage_fixture(home: &Path) -> (SoftwareItem, SoftwareItem) {
    let suite_path = home.join("Applications/AcmeSuite.app");
    let helper_path = home.join("Applications/AcmeSuiteHelper.app");
    write_sized_file(&suite_path.join("Contents/MacOS/AcmeSuite"), 4_096);
    write_sized_file(&helper_path.join("Contents/MacOS/AcmeSuiteHelper"), 2_048);

    write_sized_file(&home.join("Library/Caches/com.acme.suite/c.bin"), 10_240);
    write_sized_file(
        &home.join("Library/Caches/com.acme.suite.ShipIt/u.bin"),
        12_288,
    );
    write_sized_file(
        &home.join("Library/Caches/com.acme.suite.helper/h.bin"),
        14_336,
    );
    write_sized_file(
        &home.join("Library/Preferences/com.acme.suite.helper.plist"),
        512,
    );
    write_sized_file(
        &home.join("Library/Group Containers/TEAM1.group.com.acme.suite/g.db"),
        6_144,
    );
    write_sized_file(
        &home.join("Library/Application Support/AcmeSuite/state.db"),
        8_192,
    );

    let mut suite = make_test_app(
        "app:acme-suite",
        "AcmeSuite",
        Some("com.acme.suite"),
        &suite_path,
        InstallSource::AppBundle,
    );
    suite.app_group_ids = vec!["group.com.acme.suite".to_string()];

    let helper = make_test_app(
        "app:acme-suite-helper",
        "AcmeSuiteHelper",
        Some("com.acme.suite.helper"),
        &helper_path,
        InstallSource::AppBundle,
    );
    (suite, helper)
}

/// 验证同机多应用存储分析会准确隔离归属更具体同源应用的关联目录。
#[test]
fn inspect_app_storage_with_peers_isolates_more_specific_peer_artifacts() {
    let home = IsolatedHome::enter();
    let (suite, helper) = populate_peer_storage_fixture(home.path());

    let service = UninstallerService::default();
    let breakdown = service.inspect_app_storage_with_peers(&suite, &[suite.clone(), helper]);

    assert_eq!(breakdown.app_id, suite.id);
    assert!(breakdown.binary_bytes > 0);
    assert!(breakdown.cache_bytes > 0);
    assert!(breakdown.user_data_bytes > 0);

    assert!(breakdown.artifacts.iter().any(|a| {
        a.path.ends_with("Library/Caches/com.acme.suite")
            && a.confidence == ConfidenceLevel::Exact
            && a.category == ArtifactCategory::Cache
    }));
    assert!(breakdown.artifacts.iter().any(|a| {
        a.path.ends_with("Library/Caches/com.acme.suite.ShipIt")
            && a.confidence == ConfidenceLevel::Exact
            && a.category == ArtifactCategory::ShipItUpdater
    }));
    assert!(breakdown.artifacts.iter().any(|a| {
        a.path
            .ends_with("Library/Group Containers/TEAM1.group.com.acme.suite")
            && a.confidence == ConfidenceLevel::Exact
            && a.category == ArtifactCategory::GroupContainer
    }));
    assert!(breakdown.artifacts.iter().any(|a| {
        a.path.ends_with("Library/Application Support/AcmeSuite")
            && a.confidence == ConfidenceLevel::Heuristic
            && a.category == ArtifactCategory::UserData
    }));
    assert!(
        breakdown
            .artifacts
            .iter()
            .all(|a| !a.path.contains("com.acme.suite.helper"))
    );
}

/// 验证无包标识的命令行 Formula 不应触发用户资源库启发式关联扫描。
#[test]
fn inspect_app_storage_skips_library_scan_for_formula_without_bundle_id() {
    let home = IsolatedHome::enter();
    let formula_path = home.path().join("Cellar/demo-cli");
    write_sized_file(&formula_path.join("1.0/bin/demo"), 1_024);
    write_sized_file(
        &home.path().join("Library/Application Support/democli/data"),
        4_096,
    );

    let formula = make_test_app(
        "brew:formula:demo-cli",
        "demo-cli",
        None,
        &formula_path,
        InstallSource::HomebrewFormula,
    );
    let service = UninstallerService::default();
    let breakdown = service.inspect_app_storage_with_peers(&formula, &[]);
    assert!(
        breakdown
            .artifacts
            .iter()
            .all(|a| !a.path.contains("Library/Application Support"))
    );
}

/// 在临时主目录下构造在用应用缓存、快捷清理项、合法孤立残留及白名单防护夹具。
fn populate_global_space_fixture(home: &Path) -> SoftwareItem {
    let installed_app_path = home.join("Applications/ActiveReader.app");
    write_sized_file(
        &installed_app_path.join("Contents/MacOS/ActiveReader"),
        4_096,
    );
    let installed_app = make_test_app(
        "app:active-reader",
        "ActiveReader",
        Some("com.example.activereader"),
        &installed_app_path,
        InstallSource::AppBundle,
    );

    write_sized_file(
        &home.join("Library/Caches/com.example.activereader/cache.bin"),
        CACHE_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Caches/Homebrew/bottle.tar.gz"),
        CACHE_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Caches/com.standalone.app-updater/pkg.zip"),
        CACHE_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Application Support/com.ghost.removed/state.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Caches/com.ghost.removed/cache.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Caches/com.apple.safelisted/sys.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Caches/jetbrains/ide.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Application Support/com.example.activereader/db.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Application Support/PlainVendorDir/blob.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_sized_file(
        &home.join("Library/Caches/com.tiny.underthreshold/small.bin"),
        16_384,
    );
    assert!(symlink("/System", home.join("Library/Caches/com.escape.syslink")).is_ok());

    installed_app
}

/// 验证全局空间与孤立残留扫描正确区分在用缓存、快捷清理项、白名单与符号链接逃逸。
#[test]
fn scan_global_space_and_orphan_leftovers_enforce_isolation_and_safety() {
    let home = IsolatedHome::enter();
    let installed_app = populate_global_space_fixture(home.path());

    let service = UninstallerService::default();
    let report = service.scan_global_space(&[installed_app]);

    assert_eq!(report.app_cache_summaries.len(), 1);
    assert_eq!(report.app_cache_summaries[0].app_id, "app:active-reader");
    assert_eq!(
        report.total_cache_bytes,
        report.app_cache_summaries[0].cache_bytes
    );
    assert!(report.total_cache_bytes >= CACHE_BLOB_BYTES as u64);

    assert_eq!(report.quick_clean_items.len(), 2);
    assert!(
        report
            .quick_clean_items
            .iter()
            .any(|i| i.category == ArtifactCategory::HomebrewCache)
    );
    assert!(
        report
            .quick_clean_items
            .iter()
            .any(|i| i.category == ArtifactCategory::ShipItUpdater)
    );
    let quick_sum: u64 = report
        .quick_clean_items
        .iter()
        .map(|i| i.size_bytes.unwrap_or(0))
        .sum();
    assert_eq!(report.total_quick_clean_bytes, quick_sum);

    assert_eq!(report.orphan_groups.len(), 1);
    let orphan = &report.orphan_groups[0];
    assert_eq!(orphan.bundle_id.as_deref(), Some("com.ghost.removed"));
    assert_eq!(orphan.confidence, ConfidenceLevel::Exact);
    assert_eq!(orphan.artifacts.len(), 2);
    assert!(orphan.total_bytes >= (ORPHAN_BLOB_BYTES as u64) * 2);
    assert_eq!(report.total_orphan_bytes, orphan.total_bytes);
}

/// 验证共享 App Group 容器在存在其他已安装共用应用时被自动保护，HTTPStorages 归为用户数据且活跃输入法不误报孤儿。
#[test]
fn shared_group_container_httpstorages_and_auxiliary_bundles_are_protected() {
    let home = IsolatedHome::enter();
    let app_a = home.path().join("Applications/SuiteWord.app");
    let app_b = home.path().join("Applications/SuiteExcel.app");
    for rel in [
        "Applications/SuiteWord.app/Contents/MacOS/SuiteWord",
        "Applications/SuiteExcel.app/Contents/MacOS/SuiteExcel",
        "Library/Group Containers/TEAM9.group.com.office.shared/prefs.db",
        "Library/HTTPStorages/com.office.word/httpstorages.sqlite",
        "Library/Application Support/AddressBook/addr.db",
    ] {
        write_sized_file(&home.path().join(rel), 4_096);
    }
    let ime_plist = home
        .path()
        .join("Library/Input Methods/DemoIME.app/Contents/Info.plist");
    fs::create_dir_all(ime_plist.parent().unwrap()).unwrap();
    fs::write(
        &ime_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.demo.ime</string></dict></plist>"#,
    )
    .unwrap();
    write_sized_file(
        &home.path().join("Library/Containers/com.demo.ime/data.bin"),
        ORPHAN_BLOB_BYTES,
    );

    let mut word = make_test_app(
        "app:word",
        "AddressBook",
        Some("com.office.word"),
        &app_a,
        InstallSource::AppBundle,
    );
    word.app_group_ids = vec!["group.com.office.shared".to_string()];
    let mut excel = make_test_app(
        "app:excel",
        "SuiteExcel",
        Some("com.office.excel"),
        &app_b,
        InstallSource::AppBundle,
    );
    excel.app_group_ids = vec!["group.com.office.shared".to_string()];

    let service = UninstallerService::default();
    let plan = service
        .build_plan_with_peers(word.clone(), &[word.clone(), excel.clone()])
        .expect("plan expected");
    assert!(
        plan.skipped_protected_paths
            .iter()
            .any(|p| p.contains("TEAM9.group.com.office.shared"))
    );
    let http_art = plan
        .artifacts
        .iter()
        .find(|a| a.path.contains("HTTPStorages/com.office.word"))
        .expect("httpstorages");
    assert_eq!(http_art.category, ArtifactCategory::UserData);
    assert!(!http_art.safe_to_clean);
    assert!(
        plan.artifacts
            .iter()
            .all(|a| !a.path.contains("Application Support/AddressBook"))
    );
    let space = service.scan_global_space(&[word, excel]);
    assert!(
        space
            .orphan_groups
            .iter()
            .all(|g| g.bundle_id.as_deref() != Some("com.demo.ime"))
    );
}
