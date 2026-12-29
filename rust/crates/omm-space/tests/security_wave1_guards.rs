//! 验证波次 1 安全守卫收敛：粉碎器与相似图片统一委托核心守卫与 AI 目录保护，同时不误伤普通敏感后缀文件。

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use omm_domain::{MacOsSafetyGuard, ShredOverwriteMode, is_protected_ai_user_dir};
use omm_space::{execute_shred, inspect_shred_targets, validate_similar_scan_root};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证粉碎器统一委托核心守卫拦截系统、Homebrew 与全部 AI 代理目录，同时放行普通 `.db`/`.pem`/`chat` 文件。
#[test]
fn security_consolidated_shredder_guard_blocks_ai_dirs_and_allows_ordinary_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let ordinary_chat = root.join("chat_export.txt");
    let ordinary_db = root.join("scratch.db");
    let ordinary_secret = root.join("temp_secret.txt");
    fs::write(&ordinary_chat, b"user chosen file to shred")?;
    fs::write(&ordinary_db, b"sqlite scratch")?;
    fs::write(&ordinary_secret, b"temp secret")?;

    let fake_cursor_user = root.join("Library/Application Support/Cursor/User/settings.json");
    let fake_windsurf = root.join(".windsurf/config.json");
    let fake_antigravity = root.join("Library/Application Support/Antigravity/User/state.vscdb");
    for protected in [&fake_cursor_user, &fake_windsurf, &fake_antigravity] {
        if let Some(parent) = protected.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(protected, b"ai user state")?;
        assert!(is_protected_ai_user_dir(protected));
    }

    let cancel = AtomicBool::new(false);
    let blocked_targets = vec![
        PathBuf::from("/opt/homebrew/bin/brew"),
        PathBuf::from("/Applications/Example.app"),
        PathBuf::from("/tmp"),
        PathBuf::from("/private/tmp"),
        fake_cursor_user.clone(),
        fake_windsurf.clone(),
        fake_antigravity.clone(),
    ];
    let blocked_plan = inspect_shred_targets(&blocked_targets, &cancel)?;
    assert_eq!(blocked_plan.allowed_count, 0);
    assert_eq!(blocked_plan.blocked_count as usize, blocked_targets.len());

    let allowed_targets = vec![
        ordinary_chat.clone(),
        ordinary_db.clone(),
        ordinary_secret.clone(),
    ];
    let allowed_plan = inspect_shred_targets(&allowed_targets, &cancel)?;
    assert_eq!(allowed_plan.allowed_count, 3);
    assert_eq!(allowed_plan.blocked_count, 0);

    let report = execute_shred(
        &allowed_targets,
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(report.shredded_count, 3);
    assert_eq!(report.failed_count, 0);
    assert!(fake_cursor_user.exists());
    assert!(fake_windsurf.exists());
    assert!(fake_antigravity.exists());
    Ok(())
}

/// 验证相似图片扫描根校验统一委托 `MacOsSafetyGuard::validate_scan_root` 并放行普通用户相册目录。
#[test]
fn security_consolidated_similar_images_guard_delegates_to_domain_guard() -> TestResult {
    let guard = MacOsSafetyGuard;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let album_dir = root.join("VacationPhotos");
    let windsurf_dir = root.join(".windsurf");
    let antigravity_user = root.join("Library/Application Support/Antigravity/User");
    let git_dir = root.join("repo/.git");
    for dir in [&album_dir, &windsurf_dir, &antigravity_user, &git_dir] {
        fs::create_dir_all(dir)?;
    }

    assert!(validate_similar_scan_root(&album_dir, &guard).is_ok());
    assert!(validate_similar_scan_root(&windsurf_dir, &guard).is_err());
    assert!(validate_similar_scan_root(&antigravity_user, &guard).is_err());
    assert!(validate_similar_scan_root(&git_dir, &guard).is_err());
    assert!(validate_similar_scan_root(Path::new("/System/Library"), &guard).is_err());
    assert!(validate_similar_scan_root(Path::new("/Library/LaunchDaemons"), &guard).is_err());
    Ok(())
}
