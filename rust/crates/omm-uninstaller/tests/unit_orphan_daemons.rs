//! 验证 macOS 系统内置守护进程缓存不会被孤立残留扫描误报，同时保持真实第三方残留检出能力。

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use omm_domain::{
    BinaryArchitecture, CodeSignStatus, ConfidenceLevel, InstallSource, NotarizationStatus,
    SoftwareItem, is_protected_orphan_identifier,
};
use omm_uninstaller::UninstallerService;
use tempfile::TempDir;

static HOME_LOCK: Mutex<()> = Mutex::new(()); // 串行化隔离测试主目录环境变量切换的互斥锁
const ORPHAN_BLOB_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024; // 超过孤立残留报告阈值的测试文件字节数

/// 管理临时隔离主目录并在测试结束时恢复原主目录变量的守卫。
struct ScopedTestHome {
    _lock: MutexGuard<'static, ()>,
    _temp_dir: TempDir,
    home_path: PathBuf,
    previous_home: Option<OsString>,
}

impl ScopedTestHome {
    /// 创建隔离测试主目录并切换当前进程 HOME 环境变量。
    fn enter() -> Self {
        let lock = HOME_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(temp_dir) = tempfile::tempdir() else {
            panic!("failed to create temp test home");
        };
        let Ok(home_path) = fs::canonicalize(temp_dir.path()) else {
            panic!("failed to canonicalize temp test home");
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

    /// 返回当前隔离主目录路径。
    fn path(&self) -> &Path {
        &self.home_path
    }
}

impl Drop for ScopedTestHome {
    /// 退出作用域时恢复测试前的 HOME 环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.previous_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}

/// 创建父目录并写入指定长度的合成缓存数据文件。
fn write_blob(path: &Path, size_bytes: usize) {
    if let Some(parent) = path.parent() {
        assert!(fs::create_dir_all(parent).is_ok());
    }
    assert!(fs::write(path, vec![b'a'; size_bytes]).is_ok());
}

/// 构造用于孤立残留对比测试的在用软件条目。
fn make_installed_app(home: &Path) -> SoftwareItem {
    let app_path = home.join("Applications/ActiveDemo.app");
    write_blob(&app_path.join("Contents/MacOS/ActiveDemo"), 4_096);
    SoftwareItem {
        id: "app:active-demo".to_string(),
        name: "ActiveDemo".to_string(),
        bundle_id: Some("com.example.activedemo".to_string()),
        version: Some("1.0.0".to_string()),
        bundle_version: Some("1".to_string()),
        source: InstallSource::AppBundle,
        install_path: app_path.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(4_096),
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
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 验证 familycircled 等系统内置守护进程与框架缓存不误报孤立残留，同时准确检出真实第三方残留。
#[test]
fn system_daemon_caches_are_excluded_while_third_party_orphans_are_detected() {
    let home = ScopedTestHome::enter();
    let installed_app = make_installed_app(home.path());

    for sys_cache in [
        "Library/Caches/familycircled/cache.db",
        "Library/Caches/askpermissiond/cache.db",
        "Library/Caches/GameKit/cache.db",
        "Library/Caches/GameStoreKit/cache.db",
        "Library/Caches/softwareupdate/cache.db",
    ] {
        write_blob(&home.path().join(sys_cache), ORPHAN_BLOB_BYTES);
    }

    #[cfg(target_os = "macos")]
    {
        if Path::new("/System/Library/LaunchAgents/com.apple.fileprovider.plist").exists() {
            write_blob(
                &home.path().join("Library/Caches/fileproviderd/cache.db"),
                ORPHAN_BLOB_BYTES,
            );
        }
    }

    write_blob(
        &home
            .path()
            .join("Library/Caches/com.removed.thirdparty/data.bin"),
        ORPHAN_BLOB_BYTES,
    );
    write_blob(
        &home
            .path()
            .join("Library/Application Support/com.removed.thirdparty/state.db"),
        ORPHAN_BLOB_BYTES,
    );
    write_blob(
        &home.path().join("Library/Caches/OldThirdPartyApp/blob.bin"),
        ORPHAN_BLOB_BYTES,
    );

    let service = UninstallerService::default();
    let report = service.scan_global_space(&[installed_app]);

    for blocked in [
        "familycircled",
        "askpermissiond",
        "gamekit",
        "gamestorekit",
        "softwareupdate",
        "fileproviderd",
    ] {
        assert!(
            report.orphan_groups.iter().all(|g| {
                !g.id.to_ascii_lowercase().contains(blocked)
                    && !g.inferred_name.eq_ignore_ascii_case(blocked)
            }),
            "macOS system daemon/framework cache must not be flagged as orphan: {blocked}"
        );
    }

    assert!(report.orphan_groups.iter().any(|g| {
        g.bundle_id.as_deref() == Some("com.removed.thirdparty")
            && g.confidence == ConfidenceLevel::Exact
            && g.artifacts.len() == 2
    }));
    assert!(report.orphan_groups.iter().any(|g| {
        g.inferred_name == "OldThirdPartyApp" && g.confidence == ConfidenceLevel::Heuristic
    }));
    assert!(!is_protected_orphan_identifier("CCTClearcutLogger"));
}
