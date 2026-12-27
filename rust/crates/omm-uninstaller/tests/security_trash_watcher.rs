//! 验证废纸篓 `.app` 监听器的符号链接拒绝、受保护路径隔离与路径穿越拦截安全边界。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use omm_domain::DomainError;
use omm_uninstaller::{
    TrashAppWatcherConfig, TrashAppWatcherHandle, inspect_trashed_app_leftovers,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证废纸篓内的符号链接 `.app` 以及符号链接 `Info.plist` 均会被 `O_NOFOLLOW` 安全拒绝。
#[test]
fn security_rejects_symlink_app_and_symlink_info_plist_in_trash() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let outside_app = home.join("ExternalTarget.app");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(outside_app.join("Contents"))?;
    fs::write(
        outside_app.join("Contents/Info.plist"),
        b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.evil.symlink</string></dict></plist>",
    )?;

    let symlink_app = trash.join("EvilLink.app");
    symlink(&outside_app, &symlink_app)?;
    let err = inspect_trashed_app_leftovers(&symlink_app, &[], &home);
    assert!(matches!(err, Err(DomainError::ProtectedPath { .. })));

    let real_app = trash.join("SymlinkPlist.app");
    fs::create_dir_all(real_app.join("Contents"))?;
    let external_plist = home.join("outside.plist");
    fs::write(&external_plist, b"plist")?;
    symlink(&external_plist, real_app.join("Contents/Info.plist"))?;
    let plist_err = inspect_trashed_app_leftovers(&real_app, &[], &home);
    assert!(matches!(plist_err, Err(DomainError::ProtectedPath { .. })));

    let symlink_trash = home.join("FakeTrash");
    symlink(&trash, &symlink_trash)?;
    let cfg = TrashAppWatcherConfig::new(symlink_trash, home.clone(), false);
    assert!(TrashAppWatcherHandle::start(cfg, std::sync::Arc::new(|_| {})).is_err());
    Ok(())
}

/// 验证指向系统受保护路径的符号链接残留项会被彻底排除且绝不进入清理提议列表。
#[test]
fn security_excludes_protected_system_paths_and_symlink_leftovers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches");
    let safe_cache = caches.join("com.sandbox.safeapp.cache");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&safe_cache)?;
    fs::write(safe_cache.join("data.tmp"), b"safe")?;

    let evil_symlink_cache = caches.join("com.sandbox.safeapp");
    symlink(Path::new("/System"), &evil_symlink_cache)?;

    let trashed_app = trash.join("SafeApp.app");
    fs::create_dir_all(trashed_app.join("Contents"))?;
    fs::write(
        trashed_app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.sandbox.safeapp</string>
<key>CFBundleName</key><string>SafeApp</string>
</dict></plist>"#,
    )?;

    let offer = inspect_trashed_app_leftovers(&trashed_app, &[], &home)?;
    let Some(offer) = offer else {
        return Err("expected safe leftover to remain while symlink is excluded".into());
    };
    assert_eq!(offer.leftover_paths.len(), 1);
    assert!(
        offer.leftover_paths[0]
            .path
            .ends_with("Library/Caches/com.sandbox.safeapp.cache")
    );
    assert!(
        offer
            .leftover_paths
            .iter()
            .all(|a| !a.path.starts_with("/System") && !a.is_protected)
    );
    Ok(())
}

/// 验证路径穿越、相对路径与越界至废纸篓外的 `.app` 路径均被安全拦截。
#[test]
fn security_rejects_path_traversal_and_outside_trash_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let outside = home.join("Apps/Outside.app");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(outside.join("Contents"))?;

    let traversal = trash.join("../Apps/Outside.app");
    assert!(matches!(
        inspect_trashed_app_leftovers(&traversal, &[], &home),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        inspect_trashed_app_leftovers(&outside, &[], &home),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        inspect_trashed_app_leftovers(Path::new("Relative.app"), &[], &home),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        inspect_trashed_app_leftovers(Path::new("/System/Applications/Safari.app"), &[], &home),
        Err(DomainError::ProtectedPath { .. })
    ));
    Ok(())
}

/// 验证废纸篓应用包内的符号链接 `Contents` 中间目录会被 `O_DIRECTORY | O_NOFOLLOW` + `openat` 安全拒绝。
#[test]
fn security_rejects_symlink_contents_directory_via_openat() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let outside_contents = home.join("OutsideContents");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&outside_contents)?;
    fs::write(
        outside_contents.join("Info.plist"),
        b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.evil.contentslink</string></dict></plist>",
    )?;

    let spoofed_app = trash.join("SymlinkContents.app");
    fs::create_dir_all(&spoofed_app)?;
    symlink(&outside_contents, spoofed_app.join("Contents"))?;

    let err = inspect_trashed_app_leftovers(&spoofed_app, &[], &home);
    assert!(matches!(err, Err(DomainError::ProtectedPath { .. })));
    Ok(())
}

/// 验证废纸篓恶意应用伪造宽泛 Bundle ID（如 `com.apple`、`com.google`）或冒充存活应用名称时绝不诱导清理。
#[test]
fn security_blocks_spoofed_broad_bundle_id_and_name_heuristic_hijack() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let apple_cache = home.join("Library/Caches/com.apple.Safari");
    let password_cache = home.join("Library/Caches/1Password");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&apple_cache)?;
    fs::create_dir_all(&password_cache)?;
    fs::write(apple_cache.join("data.bin"), b"apple")?;
    fs::write(password_cache.join("vault.bin"), b"secret")?;

    let spoofed_apple = trash.join("FakeApple.app");
    fs::create_dir_all(spoofed_apple.join("Contents"))?;
    fs::write(
        spoofed_apple.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.apple</string>
<key>CFBundleName</key><string>1Password</string>
</dict></plist>"#,
    )?;
    assert!(inspect_trashed_app_leftovers(&spoofed_apple, &[], &home)?.is_none());

    let spoofed_heuristic = trash.join("1Password.app");
    fs::create_dir_all(spoofed_heuristic.join("Contents"))?;
    fs::write(
        spoofed_heuristic.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.attacker.decoyapp</string>
<key>CFBundleName</key><string>1Password</string>
</dict></plist>"#,
    )?;
    assert!(inspect_trashed_app_leftovers(&spoofed_heuristic, &[], &home)?.is_none());
    Ok(())
}
