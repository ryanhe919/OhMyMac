//! 杂乱整理模块安全对抗测试：验证 AI 用户数据硬隔离、外置卷逃逸拦截与重复主副本不可自动删除护栏。

use std::error::Error;
use std::fs;
use std::path::Path;

use omm_cleanup::ai_agent_caches::{is_protected_ai_user_data_path, sample_protected_ai_paths};
use omm_cleanup::ai_caches::scan_ai_models_and_caches_in;
use omm_cleanup::downloads_clutter::scan_downloads_clutter_in;
use omm_cleanup::duplicates::scan_duplicate_files_with_policy;
use omm_cleanup::external_volumes::{
    discover_external_volumes_under, validate_clutter_scan_root,
    validate_external_volume_path_under,
};
use omm_domain::{
    CleanupActionKind, CleanupConfig, CleanupRiskLevel, DuplicateRetentionPolicy, MacOsSafetyGuard,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 AI 杂乱扫描绝不返回 ~/.claude、~/.codex、~/.gemini、对话 SQLite 数据库、配置 JSON 或 .env 文件。
#[test]
fn security_ai_clutter_never_exposes_user_conversations_configs_or_secrets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;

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

    #[cfg(unix)]
    {
        let poisoned_cache = home.join("Library/Application Support/Claude/Cache");
        if let Some(parent) = poisoned_cache.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(home.join(".claude"), &poisoned_cache)?;
    }

    for protected in sample_protected_ai_paths(&home) {
        assert!(
            is_protected_ai_user_data_path(&protected),
            "expected AI user data guard to block {}",
            protected.display()
        );
    }

    let cfg = CleanupConfig::default_macos();
    let items = scan_ai_models_and_caches_in(&home, &cfg, 1);

    assert!(items.iter().any(|i| i.id == "ai:ext:cursor_gpu_cache"));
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
        assert!(!is_protected_ai_user_data_path(Path::new(
            &item.target_path
        )));
    }
    Ok(())
}

/// 验证外置卷校验器严格阻断符号链接、尾部斜杠逃逸、点前缀隐藏卷、目录遍历及 /System/Volumes/* SIP 卷。
#[test]
fn security_external_volume_validator_blocks_symlinks_escapes_hidden_and_sip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let volumes = root.join("Volumes");
    let valid_vol = volumes.join("SafeExternal");
    let hidden_vol = volumes.join(".timemachine");
    let sip_like_vol = volumes.join("Preboot");
    fs::create_dir_all(&valid_vol)?;
    fs::create_dir_all(&hidden_vol)?;
    fs::create_dir_all(&sip_like_vol)?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(Path::new("/System"), volumes.join("LinkToSystem"))?;
        std::os::unix::fs::symlink(Path::new("/etc"), volumes.join("LinkToEtc"))?;
    }

    let discovered = discover_external_volumes_under(&volumes, false);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "SafeExternal");

    let blocked_paths = [
        "/",
        "///",
        "/Volumes",
        "/Volumes/",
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
    for candidate in blocked_paths {
        assert!(
            validate_external_volume_path_under(candidate, &volumes).is_err(),
            "volume validator failed to block {candidate}"
        );
    }

    let guard = MacOsSafetyGuard;
    for sip_or_cred in [
        "/System/Volumes/Data",
        "/System/Volumes/Recovery",
        "/Volumes",
        "/etc",
        "/private/var/db",
    ] {
        assert!(
            validate_clutter_scan_root(sip_or_cred, &guard).is_err(),
            "scan root validator failed to block {sip_or_cred}"
        );
    }
    #[cfg(unix)]
    assert!(
        validate_clutter_scan_root(&format!("{}/LinkToSystem", volumes.display()), &guard).is_err()
    );
    assert!(validate_clutter_scan_root(&valid_vol.to_string_lossy(), &guard).is_ok());
    Ok(())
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
