//! 系统化覆盖废纸篓应用残留分析与去抖监听管线的异常、边界与安全隔离场景。

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use omm_domain::{
    BinaryArchitecture, CodeSignStatus, DomainError, InstallSource, NotarizationStatus,
    SoftwareItem, TrashAppLeftoverOffer,
};
use omm_uninstaller::{
    TrashAppWatcherConfig, TrashAppWatcherHandle, inspect_trashed_app_leftovers,
    inspect_trashed_app_leftovers_in_trash, scan_live_installed_apps_in_dir,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

static WATCHER_HOME_GUARD: Mutex<()> = Mutex::new(()); // 串行化废纸篓测试主目录环境变量切换的全局锁

/// 在废纸篓测试期间切换并自动还原 `HOME` 环境变量的隔离守卫。
struct ScopedWatcherHome {
    _lock: MutexGuard<'static, ()>,
    _temp: TempDir,
    home: PathBuf,
    prev_home: Option<OsString>,
}

impl ScopedWatcherHome {
    /// 创建独立临时主目录并串行切换当前进程的 `HOME` 环境变量。
    fn enter() -> Result<Self, Box<dyn Error>> {
        let lock = WATCHER_HOME_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir()?;
        let home = fs::canonicalize(temp.path())?;
        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", &home);
        }
        Ok(Self {
            _lock: lock,
            _temp: temp,
            home,
            prev_home,
        })
    }

    /// 返回当前隔离测试主目录的规范路径。
    fn path(&self) -> &Path {
        &self.home
    }
}

impl Drop for ScopedWatcherHome {
    /// 退出作用域时自动还原测试前的 `HOME` 环境变量。
    fn drop(&mut self) {
        unsafe {
            match &self.prev_home {
                Some(prev) => std::env::set_var("HOME", prev),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}

/// 自动创建父目录并写入指定大小的填充字节文件。
fn write_bytes(path: &Path, size: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![b'z'; size])?;
    Ok(())
}

/// 构造用于废纸篓同机应用比对的合成软件模型。
fn make_peer_app(id: &str, name: &str, bundle_id: &str, install_path: &Path) -> SoftwareItem {
    SoftwareItem {
        id: id.to_string(),
        name: name.to_string(),
        bundle_id: Some(bundle_id.to_string()),
        version: Some("1.0.0".to_string()),
        bundle_version: Some("1".to_string()),
        source: InstallSource::AppBundle,
        install_path: install_path.to_string_lossy().to_string(),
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

/// 在指定目录下创建携带原始 Info.plist 字节内容的合成 `.app` 应用包。
fn write_app_with_raw_plist(
    parent: &Path,
    app_name: &str,
    plist_bytes: &[u8],
) -> Result<PathBuf, Box<dyn Error>> {
    let app_dir = parent.join(app_name);
    let contents = app_dir.join("Contents");
    fs::create_dir_all(&contents)?;
    fs::write(contents.join("Info.plist"), plist_bytes)?;
    Ok(app_dir)
}

/// 构造包含可选显示名称字段的标准 XML Info.plist 文本。
fn xml_info_plist(
    bundle_id: &str,
    display_name: Option<&str>,
    bundle_name: Option<&str>,
) -> String {
    let mut extra = String::new();
    if let Some(d) = display_name {
        extra.push_str(&format!(
            "<key>CFBundleDisplayName</key><string>{d}</string>"
        ));
    }
    if let Some(n) = bundle_name {
        extra.push_str(&format!("<key>CFBundleName</key><string>{n}</string>"));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{bundle_id}</string>{extra}</dict></plist>"#
    )
}

/// 验证废纸篓应用检测拦截无效废纸篓目录、缺失或畸形/超大/目录型 Info.plist 的异常边界。
#[test]
fn trash_watcher_handles_invalid_trash_dir_and_malformed_or_oversized_plists() -> TestResult {
    let scoped = ScopedWatcherHome::enter()?;
    let home = scoped.path();
    let trash = home.join(".Trash");
    fs::create_dir_all(&trash)?;

    assert!(matches!(
        inspect_trashed_app_leftovers_in_trash(
            &home.join("NoTrash/A.app"),
            &home.join("NoTrash"),
            &[],
            home
        ),
        Err(DomainError::Io { .. })
    ));

    let file_trash = home.join("TrashAsFile");
    fs::write(&file_trash, b"not-a-dir")?;
    assert!(matches!(
        inspect_trashed_app_leftovers_in_trash(&file_trash.join("A.app"), &file_trash, &[], home),
        Err(DomainError::ProtectedPath { .. })
    ));

    assert!(inspect_trashed_app_leftovers(&trash.join("Missing.app"), &[], home)?.is_none());

    let no_contents = trash.join("NoContents.app");
    fs::create_dir_all(&no_contents)?;
    assert!(inspect_trashed_app_leftovers(&no_contents, &[], home)?.is_none());

    let file_contents = trash.join("FileContents.app");
    fs::create_dir_all(&file_contents)?;
    fs::write(file_contents.join("Contents"), b"regular-file")?;
    assert!(inspect_trashed_app_leftovers(&file_contents, &[], home)?.is_none());

    let no_plist = trash.join("NoPlist.app");
    fs::create_dir_all(no_plist.join("Contents"))?;
    assert!(inspect_trashed_app_leftovers(&no_plist, &[], home)?.is_none());

    let dir_plist = trash.join("DirPlist.app");
    fs::create_dir_all(dir_plist.join("Contents/Info.plist"))?;
    assert!(matches!(
        inspect_trashed_app_leftovers(&dir_plist, &[], home),
        Err(DomainError::ProtectedPath { .. })
    ));

    let huge_plist =
        write_app_with_raw_plist(&trash, "Oversized.app", &vec![b' '; 1_048_576 + 16])?;
    assert!(matches!(
        inspect_trashed_app_leftovers(&huge_plist, &[], home),
        Err(DomainError::InvalidArgument(_))
    ));

    let bad_plist = write_app_with_raw_plist(&trash, "BrokenPlist.app", b"<not-xml")?;
    assert!(inspect_trashed_app_leftovers(&bad_plist, &[], home)?.is_none());

    let array_plist = write_app_with_raw_plist(
        &trash,
        "ArrayPlist.app",
        br#"<?xml version="1.0"?><plist version="1.0"><array><string>x</string></array></plist>"#,
    )?;
    assert!(inspect_trashed_app_leftovers(&array_plist, &[], home)?.is_none());
    Ok(())
}

/// 验证废纸篓应用检测过滤不可信 Bundle ID、支持文件名回退与断链同机项，并校验活体扫描边界。
#[test]
fn trash_watcher_filters_untrusted_bundle_ids_and_scans_live_apps_safely() -> TestResult {
    let scoped = ScopedWatcherHome::enter()?;
    let home = scoped.path();
    let trash = home.join(".Trash");
    let apps = home.join("Applications");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&apps)?;

    for (idx, bad_bid) in [
        "",
        "singleword",
        "com.bad$id.app",
        "com..empty",
        "com.google",
        "dev.ohmymac",
        "dev.ohmymac.helper",
        &"a".repeat(260),
    ]
    .iter()
    .enumerate()
    {
        let app = write_app_with_raw_plist(
            &trash,
            &format!("BadBid{idx}.app"),
            xml_info_plist(bad_bid, Some("BadBid"), None).as_bytes(),
        )?;
        assert!(
            inspect_trashed_app_leftovers(&app, &[], home)?.is_none(),
            "expected invalid/untrusted bundle id to be rejected: {bad_bid}"
        );
    }

    let stem_app = write_app_with_raw_plist(
        &trash,
        "StemOnlyApp.app",
        xml_info_plist("com.sandbox.stemonly", None, None).as_bytes(),
    )?;
    write_bytes(
        &home.join("Library/Caches/com.sandbox.stemonly/a.bin"),
        2_048,
    )?;
    let broken_peer_link = apps.join("BrokenLink.app");
    symlink(home.join("NoSuchTarget.app"), &broken_peer_link)?;
    let stale_peers = vec![
        make_peer_app("peer:same", "SamePath", "com.sandbox.stemonly", &stem_app),
        make_peer_app(
            "peer:brokenlink",
            "BrokenLink",
            "com.sandbox.stemonly",
            &broken_peer_link,
        ),
    ];
    let offer = inspect_trashed_app_leftovers(&stem_app, &stale_peers, home)?
        .ok_or("expected offer when peers are self or broken symlink")?;
    assert_eq!(offer.app_name, "StemOnlyApp");

    assert!(scan_live_installed_apps_in_dir(&home.join("MissingApps")).is_empty());
    fs::write(apps.join("readme.txt"), b"x")?;
    fs::write(apps.join("RegularFile.app"), b"x")?;
    let no_bid_app = write_app_with_raw_plist(
        &apps,
        "NoBid.app",
        br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleName</key><string>NoBid</string></dict></plist>"#,
    )?;
    assert!(no_bid_app.is_dir());
    let valid_live = write_app_with_raw_plist(
        &apps,
        "ValidLive.app",
        xml_info_plist("com.sandbox.validlive", Some("Valid Display"), None).as_bytes(),
    )?;
    let live_apps = scan_live_installed_apps_in_dir(&apps);
    assert_eq!(live_apps.len(), 1);
    assert_eq!(live_apps[0].name, "Valid Display");
    assert_eq!(live_apps[0].install_path, valid_live.to_string_lossy());
    Ok(())
}

/// 验证废纸篓去抖监听管线的配置调试输出、静态同机应用抑制、重复事件去重、超时与幂等停止。
#[test]
fn trash_watcher_pipeline_covers_debug_static_peers_dedup_timeout_and_stop() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    fs::create_dir_all(&trash)?;

    let missing_cfg = TrashAppWatcherConfig::new(home.join("NoSuchTrash"), home.clone(), false);
    assert!(format!("{missing_cfg:?}").contains("TrashAppWatcherConfig"));
    assert!(matches!(
        TrashAppWatcherHandle::start(missing_cfg, Arc::new(|_| {})),
        Err(DomainError::Io { .. })
    ));

    let file_trash = home.join("FileTrash");
    fs::write(&file_trash, b"not-dir")?;
    assert!(matches!(
        TrashAppWatcherHandle::start(
            TrashAppWatcherConfig::new(file_trash, home.clone(), false),
            Arc::new(|_| {})
        ),
        Err(DomainError::ProtectedPath { .. })
    ));

    let live_app = write_app_with_raw_plist(
        &home.join("Applications"),
        "DupApp.app",
        xml_info_plist("com.sandbox.dupapp", Some("DupApp"), None).as_bytes(),
    )?;
    let trashed_dup = write_app_with_raw_plist(
        &trash,
        "DupApp.app",
        xml_info_plist("com.sandbox.dupapp", Some("DupApp"), None).as_bytes(),
    )?;
    write_bytes(&home.join("Library/Caches/com.sandbox.dupapp/d.bin"), 2_048)?;
    let static_peer = make_peer_app("app:dup", "DupApp", "com.sandbox.dupapp", &live_app);

    let trashed_unique = write_app_with_raw_plist(
        &trash,
        "UniqueApp.app",
        xml_info_plist("com.sandbox.uniqueapp", Some("UniqueApp"), None).as_bytes(),
    )?;
    write_bytes(
        &home.join("Library/Caches/com.sandbox.uniqueapp/u.bin"),
        2_048,
    )?;

    let offers: Arc<Mutex<Vec<TrashAppLeftoverOffer>>> = Arc::new(Mutex::new(Vec::new()));
    let offers_cb = Arc::clone(&offers);
    let mut cfg = TrashAppWatcherConfig::new(trash.clone(), home.clone(), false)
        .with_static_peers(vec![static_peer]);
    cfg.debounce_ms = 60;
    let mut handle = TrashAppWatcherHandle::start(
        cfg,
        Arc::new(move |offer| {
            if let Ok(mut guard) = offers_cb.lock() {
                guard.push(offer);
            }
        }),
    )?;

    assert_eq!(handle.status().backend_name, "Sandbox Feeder");
    assert!(handle.status().is_running);

    let outside_app = home.join("Outside.app");
    fs::create_dir_all(&outside_app)?;
    let sym_in_trash = trash.join("SymLink.app");
    symlink(&outside_app, &sym_in_trash)?;

    handle.submit_synthetic_events(&[
        outside_app,
        sym_in_trash,
        trashed_dup,
        trashed_unique.clone(),
    ]);
    assert!(!handle.wait_until_idle(Duration::ZERO));
    assert!(handle.wait_until_idle(Duration::from_secs(4)));

    handle.submit_synthetic_events(std::slice::from_ref(&trashed_unique));
    assert!(handle.wait_until_idle(Duration::from_secs(4)));

    let emitted = offers.lock().map_err(|_| "lock poisoned")?.clone();
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].app_name, "UniqueApp");
    assert_eq!(handle.status().offers_detected_count, 1);

    handle.stop();
    handle.stop();
    handle.submit_synthetic_events(&[trashed_unique]);
    assert!(!handle.status().is_running);
    Ok(())
}
