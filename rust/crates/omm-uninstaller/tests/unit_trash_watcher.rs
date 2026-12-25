//! 验证废纸篓 `.app` 移入后的 Info.plist 匹配、关联残留发现、非应用过滤与 macOS FSEvents 实机派发。

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::TrashAppLeftoverOffer;
use omm_uninstaller::{
    TrashAppWatcherConfig, TrashAppWatcherHandle, inspect_trashed_app_leftovers,
    scan_live_installed_apps_in_dir,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 在指定目录内构造包含标准 XML Info.plist 的合成 `.app` 应用包。
fn create_synthetic_app(
    parent: &Path,
    dir_name: &str,
    bundle_id: &str,
    app_name: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let app_dir = parent.join(dir_name);
    let contents = app_dir.join("Contents");
    fs::create_dir_all(&contents)?;
    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>{bundle_id}</string>
  <key>CFBundleName</key>
  <string>{app_name}</string>
</dict>
</plist>"#
    );
    fs::write(contents.join("Info.plist"), plist_xml)?;
    Ok(app_dir)
}

/// 验证拖入沙盒废纸篓的 `.app` 可解析 Bundle ID 并准确发现 Caches 与 Preferences 关联残留。
#[test]
fn unit_trashed_app_discovers_caches_and_preferences_leftovers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches/com.sandbox.photonote");
    let prefs = home.join("Library/Preferences");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&caches)?;
    fs::create_dir_all(&prefs)?;

    fs::write(caches.join("cache.bin"), vec![0x42u8; 4096])?;
    let pref_plist = prefs.join("com.sandbox.photonote.plist");
    fs::write(&pref_plist, b"bplist00demo")?;

    let trashed_app = create_synthetic_app(
        &trash,
        "PhotoNote.app",
        "com.sandbox.photonote",
        "PhotoNote",
    )?;

    let offer = inspect_trashed_app_leftovers(&trashed_app, &[], &home)?;
    let Some(offer) = offer else {
        return Err("expected leftover offer for trashed app".into());
    };
    assert_eq!(offer.app_name, "PhotoNote");
    assert_eq!(offer.bundle_id.as_deref(), Some("com.sandbox.photonote"));
    assert_eq!(offer.leftover_paths.len(), 2);
    assert!(offer.total_leftover_bytes > 0);
    assert!(offer.leftover_paths.iter().all(|a| !a.is_protected));
    assert!(
        offer
            .leftover_paths
            .iter()
            .any(|a| a.path.ends_with("Library/Caches/com.sandbox.photonote"))
    );
    assert!(offer.leftover_paths.iter().any(|a| {
        a.path
            .ends_with("Library/Preferences/com.sandbox.photonote.plist")
    }));
    assert!(
        offer
            .leftover_paths
            .iter()
            .all(|a| a.path != offer.trashed_app_path)
    );
    Ok(())
}

/// 验证非 `.app` 文件、伪造常规文件与无关联残留的废纸篓应用会被静默忽略。
#[test]
fn unit_ignores_non_app_files_and_zero_leftover_apps() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    fs::create_dir_all(&trash)?;

    let plain_note = trash.join("notes.txt");
    fs::write(&plain_note, b"just notes")?;
    assert!(inspect_trashed_app_leftovers(&plain_note, &[], &home)?.is_none());

    let fake_app_file = trash.join("NotADir.app");
    fs::write(&fake_app_file, b"regular file")?;
    assert!(inspect_trashed_app_leftovers(&fake_app_file, &[], &home)?.is_none());

    let clean_app = create_synthetic_app(
        &trash,
        "CleanSolo.app",
        "com.sandbox.cleansolo",
        "CleanSolo",
    )?;
    assert!(inspect_trashed_app_leftovers(&clean_app, &[], &home)?.is_none());
    Ok(())
}

/// 验证合成事件去抖管线仅对存在残留的废纸篓 `.app` 派发单次去重提议且绝不删除文件。
#[test]
fn unit_synthetic_watcher_debounces_and_preserves_all_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let cache_dir = home.join("Library/Caches/com.sandbox.synthapp");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&cache_dir)?;
    let cache_file = cache_dir.join("blob.dat");
    fs::write(&cache_file, b"synth-cache-payload")?;

    let app_path =
        create_synthetic_app(&trash, "SynthApp.app", "com.sandbox.synthapp", "SynthApp")?;
    let offers: Arc<Mutex<Vec<TrashAppLeftoverOffer>>> = Arc::new(Mutex::new(Vec::new()));
    let offers_cb = Arc::clone(&offers);

    let mut cfg = TrashAppWatcherConfig::new(trash.clone(), home.clone(), false);
    cfg.debounce_ms = 40;
    let mut handle = TrashAppWatcherHandle::start(
        cfg,
        Arc::new(move |offer| {
            if let Ok(mut guard) = offers_cb.lock() {
                guard.push(offer);
            }
        }),
    )?;

    handle.submit_synthetic_events(&[
        app_path.join("Contents/Info.plist"),
        app_path.clone(),
        trash.join("ignored.txt"),
    ]);
    assert!(handle.wait_until_idle(Duration::from_secs(4)));
    let collected = offers.lock().map_err(|_| "offers lock poisoned")?.clone();
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].app_name, "SynthApp");
    assert_eq!(fs::read(&cache_file)?, b"synth-cache-payload");
    assert!(app_path.exists());

    handle.stop();
    assert!(!handle.status().is_running);
    Ok(())
}

/// 在 macOS 平台启动真实 CoreServices FSEvents 监听沙盒 `.Trash`，验证外部移入 `.app` 触发残留提议。
#[cfg(target_os = "macos")]
#[test]
fn unit_macos_fsevents_sandbox_trash_delivers_app_leftover_offer() -> TestResult {
    use std::process::Command;
    use std::time::Instant;

    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let staging = home.join("Staging");
    let cache_dir = home.join("Library/Caches/com.sandbox.fseventapp");
    let prefs_dir = home.join("Library/Preferences");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&staging)?;
    fs::create_dir_all(&cache_dir)?;
    fs::create_dir_all(&prefs_dir)?;
    fs::write(cache_dir.join("index.db"), vec![0x55u8; 2048])?;
    fs::write(prefs_dir.join("com.sandbox.fseventapp.plist"), b"plist")?;

    let staged_app = create_synthetic_app(
        &staging,
        "FsEventApp.app",
        "com.sandbox.fseventapp",
        "FsEventApp",
    )?;

    let offers: Arc<Mutex<Vec<TrashAppLeftoverOffer>>> = Arc::new(Mutex::new(Vec::new()));
    let offers_cb = Arc::clone(&offers);
    let mut cfg = TrashAppWatcherConfig::new(trash.clone(), home.clone(), true);
    cfg.debounce_ms = 80;
    let mut handle = TrashAppWatcherHandle::start(
        cfg,
        Arc::new(move |offer| {
            if let Ok(mut guard) = offers_cb.lock() {
                guard.push(offer);
            }
        }),
    )?;

    assert_eq!(handle.status().backend_name, "macOS FSEvents");
    let target_app = trash.join("FsEventApp.app");
    let status = Command::new("/bin/mv")
        .arg(&staged_app)
        .arg(&target_app)
        .status()?;
    assert!(status.success());

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut found = false;
    while Instant::now() < deadline {
        if let Ok(guard) = offers.lock()
            && !guard.is_empty()
        {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(
        found,
        "expected macOS FSEvents sandbox Trash watcher to emit leftover offer"
    );
    let received = offers.lock().map_err(|_| "offers lock poisoned")?.clone();
    assert_eq!(received[0].app_name, "FsEventApp");
    assert_eq!(received[0].leftover_paths.len(), 2);
    assert!(cache_dir.join("index.db").exists());
    handle.stop();
    assert!(!handle.status().is_running);
    Ok(())
}

/// 验证当已缓存的应用实际移入废纸篓（原安装路径消失）时仍产出残留提议，而活体副本仍存在时准确抑制提议。
#[test]
fn unit_live_peer_disk_existence_allows_moved_app_and_suppresses_duplicate_copy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let apps_dir = home.join("Applications");
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches/com.sandbox.livepeer");
    fs::create_dir_all(&apps_dir)?;
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&caches)?;
    fs::write(caches.join("state.bin"), vec![0x77u8; 2048])?;

    let initial_installed_app = create_synthetic_app(
        &apps_dir,
        "LivePeer.app",
        "com.sandbox.livepeer",
        "LivePeer",
    )?;
    let cached_peers = scan_live_installed_apps_in_dir(&apps_dir);
    assert_eq!(cached_peers.len(), 1);
    assert_eq!(
        cached_peers[0].bundle_id.as_deref(),
        Some("com.sandbox.livepeer")
    );
    assert_eq!(
        cached_peers[0].install_path,
        initial_installed_app.to_string_lossy()
    );

    let trashed_app = trash.join("LivePeer.app");
    fs::rename(&initial_installed_app, &trashed_app)?;

    let offer_when_moved = inspect_trashed_app_leftovers(&trashed_app, &cached_peers, &home)?;
    assert!(
        offer_when_moved.is_some(),
        "stale cached peer pointing to missing install path must NOT suppress leftover offer"
    );

    let _live_reinstalled_app = create_synthetic_app(
        &apps_dir,
        "LivePeer.app",
        "com.sandbox.livepeer",
        "LivePeer",
    )?;
    let live_peers = scan_live_installed_apps_in_dir(&apps_dir);
    assert_eq!(live_peers.len(), 1);

    let suppressed_offer = inspect_trashed_app_leftovers(&trashed_app, &live_peers, &home)?;
    assert!(
        suppressed_offer.is_none(),
        "duplicate copy moved to Trash while live app still exists on disk MUST be suppressed"
    );

    let offers: Arc<Mutex<Vec<TrashAppLeftoverOffer>>> = Arc::new(Mutex::new(Vec::new()));
    let offers_cb = Arc::clone(&offers);
    let provider_apps_dir = apps_dir.clone();
    let mut cfg = TrashAppWatcherConfig::new(trash.clone(), home.clone(), false)
        .with_peers_provider(Arc::new(move || {
            scan_live_installed_apps_in_dir(&provider_apps_dir)
        }));
    cfg.debounce_ms = 30;
    let mut handle = TrashAppWatcherHandle::start(
        cfg,
        Arc::new(move |offer| {
            if let Ok(mut guard) = offers_cb.lock() {
                guard.push(offer);
            }
        }),
    )?;
    handle.submit_synthetic_events(&[trashed_app]);
    assert!(handle.wait_until_idle(Duration::from_secs(4)));
    assert!(
        offers.lock().map_err(|_| "lock poisoned")?.is_empty(),
        "live peers provider must suppress duplicate trashed app dynamically"
    );
    handle.stop();
    Ok(())
}
