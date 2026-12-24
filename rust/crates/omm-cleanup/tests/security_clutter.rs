//! 杂乱整理模块安全对抗测试：验证 AI 用户数据硬隔离、符号链接逃逸拦截、大小写/双斜杠绕过阻断与重复主副本护栏。

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use omm_cleanup::ai_agent_caches::{
    is_protected_ai_user_data_path, is_protected_ai_user_data_path_in,
};
use omm_cleanup::ai_caches::scan_ai_models_and_caches_in;
use omm_cleanup::downloads_clutter::scan_downloads_clutter_in;
use omm_cleanup::duplicates::scan_duplicate_files_with_policy;
use omm_cleanup::external_volumes::{
    discover_external_volumes_under, validate_clutter_scan_root,
    validate_clutter_scan_root_with_volumes_root, validate_external_volume_path_under,
};
use omm_domain::{
    CleanupActionKind, CleanupConfig, CleanupRiskLevel, DuplicateRetentionPolicy, MacOsSafetyGuard,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 AI 杂乱扫描绝不暴露用户配置/对话/密钥，阻断 HF/Torch 符号链接投毒，且不误伤特殊用户名。
#[test]
fn security_ai_clutter_isolates_user_data_blocks_symlinks_and_allows_normal_usernames() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("Users/chatterjee");

    let sensitive_files = [
        home.join(".claude/settings.json"),
        home.join(".claude/projects/chat_history.jsonl"),
        home.join(".codex/config.toml"),
        home.join(".codex/sessions/session.sqlite"),
        home.join(".gemini/antigravity/conversations/chat.pb"),
        home.join(".env"),
        home.join("Library/Application Support/Cursor/User/settings.json"),
        home.join("Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
        home.join("Library/Application Support/Claude/Local Storage/leveldb/000003.log"),
        home.join("Library/Application Support/Claude/Cookies"),
        home.join("Library/Application Support/Windsurf/User/workspaceStorage/state.db"),
    ];
    for file in &sensitive_files {
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(file, vec![0x55u8; 8192])?;
    }

    let safe_cache = home.join("Library/Application Support/Cursor/GPUCache");
    fs::create_dir_all(&safe_cache)?;
    fs::write(safe_cache.join("shader.bin"), vec![0x11u8; 8192])?;

    assert!(!is_protected_ai_user_data_path(Path::new(
        "/Users/chatterjee/Library/Application Support/Cursor/GPUCache"
    )));
    assert!(!is_protected_ai_user_data_path(Path::new(
        "/Users/tokenadmin/Library/Application Support/Claude/Cache"
    )));
    assert!(!is_protected_ai_user_data_path_in(&safe_cache, Some(&home)));

    #[cfg(unix)]
    {
        let poisoned_claude = home.join("Library/Application Support/Claude/Cache");
        if let Some(parent) = poisoned_claude.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(home.join(".claude"), &poisoned_claude)?;

        let hf_parent = home.join(".cache/huggingface");
        fs::create_dir_all(&hf_parent)?;
        std::os::unix::fs::symlink(home.join(".claude"), hf_parent.join("hub"))?;

        let torch_link = home.join(".cache/torch");
        std::os::unix::fs::symlink(home.join(".codex"), &torch_link)?;
    }

    for protected in [
        home.join(".claude/settings.json"),
        home.join(".codex/history.jsonl"),
        home.join(".gemini/antigravity/conversations"),
        home.join(".env"),
        home.join("Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
        home.join("Library/Application Support/Claude/Local Storage/leveldb"),
    ] {
        assert!(
            is_protected_ai_user_data_path_in(&protected, Some(&home)),
            "expected AI guard to block {}",
            protected.display()
        );
    }

    let cfg = CleanupConfig::default_macos();
    let items = scan_ai_models_and_caches_in(&home, &cfg, 1);

    assert!(
        items.iter().any(|i| i.id == "ai:ext:cursor_gpu_cache"),
        "user named 'chatterjee' must not have legitimate Cursor GPUCache blocked"
    );
    assert!(!items.iter().any(|i| i.id.starts_with("ai:hf:")));
    assert!(!items.iter().any(|i| i.id == "ai:torch"));
    assert!(!items.iter().any(|i| i.id == "ai:ext:claude_desktop_cache"));
    for item in &items {
        let lower = item.target_path.to_ascii_lowercase();
        assert!(!lower.contains("/.claude"), "leaked .claude: {lower}");
        assert!(!lower.contains("/.codex"), "leaked .codex: {lower}");
        assert!(!lower.contains("/.gemini"), "leaked .gemini: {lower}");
        assert!(!lower.contains("settings.json"), "leaked settings: {lower}");
        assert!(!lower.contains("state.vscdb"), "leaked vscdb: {lower}");
        assert!(
            !lower.contains("local storage"),
            "leaked local storage: {lower}"
        );
        assert!(!lower.contains(".env"), "leaked .env: {lower}");
        assert!(!lower.ends_with(".sqlite"), "leaked sqlite: {lower}");
    }
    Ok(())
}

/// 验证外置卷校验器严格阻断大小写/双斜杠绕过、跨卷符号链接逃逸、受保护顶层目录与 AI 配置目录。
#[test]
fn security_external_volume_validator_blocks_case_bypasses_symlink_pivots_and_protected_dirs()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let volumes = root.join("Volumes");
    let valid_vol = volumes.join("SafeExternal");
    let hidden_vol = volumes.join(".timemachine");
    let sip_like_vol = volumes.join("Preboot");
    let outside_secret = root.join("outside_secret/subdir");
    fs::create_dir_all(&valid_vol)?;
    fs::create_dir_all(&hidden_vol)?;
    fs::create_dir_all(&sip_like_vol)?;
    fs::create_dir_all(&outside_secret)?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(Path::new("/System"), volumes.join("LinkToSystem"))?;
        std::os::unix::fs::symlink(Path::new("/etc"), volumes.join("LinkToEtc"))?;
        std::os::unix::fs::symlink(&outside_secret, valid_vol.join("pivot_out"))?;
    }

    let discovered = discover_external_volumes_under(&volumes, false);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "SafeExternal");

    let blocked_under_vol = [
        "/",
        "///",
        "/Volumes",
        "/volumes",
        "//Volumes/",
        "/volumes/.timemachine",
        "//Volumes/Preboot",
        "/System",
        "/System/Volumes/Data",
        "/System/Volumes/Preboot",
        "/System/Volumes/VM/",
        "/etc",
        "/private/etc",
        "relative/path",
        &format!("{}/LinkToSystem", volumes.display()),
        &format!("{}/LinkToEtc/", volumes.display()),
        &format!("{}/.timemachine", volumes.display()),
        &format!("{}/Preboot", volumes.display()),
        &format!("{}/SafeExternal/../.timemachine", volumes.display()),
        &format!("{}/SafeExternal\0evil", volumes.display()),
    ];
    for candidate in blocked_under_vol {
        assert!(
            validate_external_volume_path_under(candidate, &volumes).is_err(),
            "volume validator failed to block {candidate}"
        );
    }

    let guard = MacOsSafetyGuard;
    #[cfg(unix)]
    assert!(
        validate_clutter_scan_root_with_volumes_root(
            &valid_vol.join("pivot_out").to_string_lossy(),
            &volumes,
            false,
            &guard,
        )
        .is_err(),
        "symlink pivoting outside external volume must be blocked"
    );

    let fake_claude = root.join(".claude");
    let fake_cursor_user = root.join("Library/Application Support/Cursor/User");
    fs::create_dir_all(&fake_claude)?;
    fs::create_dir_all(&fake_cursor_user)?;
    assert_blocked_scan_roots(&guard, &[fake_claude, fake_cursor_user]);

    assert!(
        validate_clutter_scan_root_with_volumes_root(
            &valid_vol.to_string_lossy(),
            &volumes,
            false,
            &guard,
        )
        .is_ok()
    );
    Ok(())
}

/// 断言系统核心目录、大小写双斜杠 /Volumes 变体、主目录自身及受保护 AI 目录均被扫描根护栏拒绝。
fn assert_blocked_scan_roots(guard: &MacOsSafetyGuard, extra_dirs: &[PathBuf]) {
    let mut blocked_roots: Vec<String> = vec![
        "/volumes/.timemachine".to_string(),
        "//Volumes/Preboot".to_string(),
        "/volumes/Macintosh HD/Applications".to_string(),
        "/System/Volumes/Data".to_string(),
        "/System/Volumes/Recovery".to_string(),
        "/Volumes".to_string(),
        "/Applications".to_string(),
        "/Library".to_string(),
        "/Users".to_string(),
        "/etc".to_string(),
        "/private/var/db".to_string(),
    ];
    for dir in extra_dirs {
        blocked_roots.push(dir.to_string_lossy().to_string());
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        blocked_roots.push(home.to_string_lossy().to_string());
        blocked_roots.push(home.join("Library").to_string_lossy().to_string());
    }
    for blocked in &blocked_roots {
        assert!(
            validate_clutter_scan_root(blocked, guard).is_err(),
            "scan root validator failed to block {blocked}"
        );
    }
}

/// 验证四种重复保留策略下的每组唯一主副本永不可被自动勾选，且下载扫描永不跟随指向系统路径的符号链接。
#[test]
fn security_duplicate_primary_never_auto_selected_and_downloads_skip_symlinks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let payload = vec![0x77u8; 16_384];
    fs::write(root.join("alpha.bin"), &payload)?;
    fs::write(root.join("beta.bin"), &payload)?;
    fs::write(root.join("gamma.bin"), &payload)?;

    #[cfg(unix)]
    std::os::unix::fs::symlink(Path::new("/etc/hosts"), root.join("evil_hosts.pdf"))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.duplicate_min_bytes = 1024;

    for policy in DuplicateRetentionPolicy::all() {
        let items = scan_duplicate_files_with_policy(std::slice::from_ref(&root), &cfg, policy);
        assert_eq!(items.len(), 3);
        let primaries: Vec<_> = items.iter().filter(|i| i.is_group_primary).collect();
        assert_eq!(primaries.len(), 1);
        assert!(!primaries[0].recommended_selected);
        assert_eq!(primaries[0].risk, CleanupRiskLevel::Protected);
        assert_eq!(primaries[0].action, CleanupActionKind::AdvisoryOnly);
    }

    let dl_items = scan_downloads_clutter_in(&root, &cfg, &MacOsSafetyGuard);
    assert!(!dl_items.iter().any(|d| d.title == "evil_hosts.pdf"));
    Ok(())
}
