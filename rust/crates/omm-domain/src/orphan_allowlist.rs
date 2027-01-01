//! 提供全仓唯一的已卸载应用孤立残留白名单保护规则，避免卸载器与深度清理各自漂移。

use std::collections::HashSet;
#[cfg(any(target_os = "macos", test))]
use std::fs;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::sync::OnceLock;

#[cfg(target_os = "macos")]
const SYSTEM_LAUNCH_PLIST_DIRS: &[&str] = &[
    // 动态只读索引 macOS 系统内置守护进程与代理标签的权威目录列表
    "/System/Library/LaunchAgents",
    "/System/Library/LaunchDaemons",
];

#[cfg(any(target_os = "macos", test))]
const APPLE_LAUNCH_LABEL_PREFIX: &str = "com.apple."; // macOS 系统内置 LaunchAgent 与 LaunchDaemon 的标准标签前缀

#[cfg(any(target_os = "macos", test))]
const GENERIC_SYSTEM_DAEMON_TOKENS: &[&str] = &[
    // 禁止作为独立系统守护进程名纳入动态豁免的通用词汇集合
    "agent", "auth", "backup", "browser", "camera", "check", "client", "commerce", "config", "cron",
    "daemon", "daily", "debug", "demo", "desktop", "editor", "ensemble", "export", "false",
    "firewall", "helper", "image", "index", "install", "launcher", "local", "locate", "login",
    "manager", "master", "media", "monitor", "monthly", "network", "photo", "player", "privacy",
    "profile", "proxy", "reader", "remote", "script", "search", "security", "server", "share",
    "status", "store", "sync", "test", "true", "update", "viewer", "wallet", "weekly",
];

const PROTECTED_ORPHAN_EXACT_OR_PREFIX: &[&str] = &[
    // 孤立残留扫描中受保护的系统服务、自身应用与常用开发/AI 工具白名单
    "1password",
    "accounts",
    "addressbook",
    "adobe",
    "animoji",
    "anthropic",
    "apple",
    "appstore",
    "askpermissiond",
    "assistant",
    "audiomidisetup",
    "avfoundation",
    "bazel",
    "biome",
    "bird",
    "black",
    "bun",
    "caches",
    "calendars",
    "callhistorydb",
    "callhistorytransactions",
    "cargo",
    "ccache",
    "cef",
    "chatgpt",
    "claude",
    "clouddocs",
    "cloudkit",
    "cocoapods",
    "code",
    "codesigning",
    "codex",
    "colima",
    "coredata",
    "coreduet",
    "crashreporter",
    "cursor",
    "deno",
    "developer",
    "differentialprivacy",
    "dock",
    "docker",
    "dtrace",
    "electron-builder",
    "faces",
    "familycircle",
    "familycircled",
    "fileprovider",
    "firefox",
    "fontconfig",
    "gamekit",
    "gamestorekit",
    "gcloud",
    "geoservices",
    "go-build",
    "google",
    "googleupdater",
    "gradle",
    "group containers",
    "homebrew",
    "homed",
    "huggingface",
    "icloud",
    "identityservices",
    "imessage",
    "itunes",
    "jetbrains",
    "knowledge",
    "larkshell",
    "lima",
    "mail",
    "mediaremote",
    "messages",
    "metadata",
    "metal",
    "microsoft",
    "mise",
    "mobilesync",
    "mozilla",
    "ms-playwright",
    "mypy",
    "network",
    "node-gyp",
    "npm",
    "ohmymac",
    "ollama",
    "openai",
    "orbstack",
    "orca",
    "passkit",
    "photolibrary",
    "pip",
    "playwright",
    "pnpm",
    "podman",
    "pre-commit",
    "preferences",
    "proactive",
    "pylint",
    "pypoetry",
    "python",
    "quick look",
    "rancher-desktop",
    "raycast",
    "reminders",
    "ruff",
    "rustup",
    "safari",
    "sccache",
    "sentrycrash",
    "sharedfilelist",
    "sharing",
    "siri",
    "sirientitycache",
    "softwareupdate",
    "spotlight",
    "steam",
    "suggestions",
    "surge",
    "swiftpm",
    "syncservices",
    "systempreferences",
    "tailscale",
    "terraform",
    "torch",
    "transformers",
    "translation",
    "trial",
    "trivy",
    "typescript",
    "unity",
    "uv",
    "voice",
    "volta",
    "webkit",
    "windsurf",
    "xcode",
    "xctest",
    "yarn",
    "yt-dlp",
];

const PROTECTED_ORPHAN_PREFIXES: &[&str] = &[
    // 孤立残留扫描中受保护的系统与主流基础生态命名空间前缀白名单
    "com.apple.",
    "group.com.apple.",
    "org.swift.",
    "dev.ohmymac",
    "com.google.googleupdater",
    "com.google.",
    "com.microsoft.",
    "com.jetbrains.",
    "com.adobe.",
    "com.docker.",
    "dev.kdrag0n.macvirt",
    "com.nssurge.",
    "io.tailscale.",
    "com.anthropic.",
    "com.openai.",
];

/// 判断资源库目录名称或标识是否命中系统组件、Apple 服务、OhMyMac 或基础生态白名单。
pub fn is_protected_orphan_identifier(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if lower == "apple"
        || lower.starts_with("apple.")
        || lower.contains(".apple.")
        || PROTECTED_ORPHAN_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    let norm = normalize_alnum_lower(&lower);
    if PROTECTED_ORPHAN_EXACT_OR_PREFIX.iter().any(|entry| {
        lower == *entry
            || lower
                .strip_prefix(entry)
                .is_some_and(|rest| rest.starts_with('.'))
            || norm == *entry
    }) {
        return true;
    }
    matches_system_launch_index(&lower, &norm, cached_system_launch_identifiers())
}

/// 返回从系统只读启动目录缓存的内置守护进程标签与服务名集合。
fn cached_system_launch_identifiers() -> &'static HashSet<String> {
    static SYSTEM_LAUNCH_INDEX: OnceLock<HashSet<String>> = OnceLock::new();
    SYSTEM_LAUNCH_INDEX.get_or_init(|| {
        #[cfg(target_os = "macos")]
        {
            let dirs: Vec<&Path> = SYSTEM_LAUNCH_PLIST_DIRS.iter().map(Path::new).collect();
            collect_system_launch_identifiers_from_dirs(&dirs)
        }
        #[cfg(not(target_os = "macos"))]
        {
            HashSet::new()
        }
    })
}

/// 从指定系统 LaunchAgents 与 LaunchDaemons 目录收集受保护的内置守护进程标签与单段服务名。
#[cfg(any(target_os = "macos", test))]
fn collect_system_launch_identifiers_from_dirs(dirs: &[&Path]) -> HashSet<String> {
    let mut identifiers = HashSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            insert_system_launch_plist_stem(file_name, &mut identifiers);
        }
    }
    identifiers
}

/// 提取单个系统启动项 plist 文件名主干及其直接单段 Apple 守护进程名称并写入集合。
#[cfg(any(target_os = "macos", test))]
fn insert_system_launch_plist_stem(file_name: &str, identifiers: &mut HashSet<String>) {
    let lower = file_name.trim().to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".plist") else {
        return;
    };
    if stem.is_empty() {
        return;
    }
    identifiers.insert(stem.to_string());
    let Some(rest) = stem.strip_prefix(APPLE_LAUNCH_LABEL_PREFIX) else {
        return;
    };
    if is_valid_system_daemon_token(rest) {
        identifiers.insert(rest.to_string());
        let norm = normalize_alnum_lower(rest);
        if norm.len() >= 4 && !GENERIC_SYSTEM_DAEMON_TOKENS.contains(&norm.as_str()) {
            identifiers.insert(norm);
        }
    }
}

/// 判断单段服务名是否满足安全纳入系统守护进程动态豁免的命名约束。
#[cfg(any(target_os = "macos", test))]
fn is_valid_system_daemon_token(token: &str) -> bool {
    token.len() >= 4
        && !token.contains('.')
        && token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        && !GENERIC_SYSTEM_DAEMON_TOKENS.contains(&token)
}

/// 判断候选目录名是否精确命中动态索引的系统内置启动项集合。
fn matches_system_launch_index(lower: &str, norm: &str, index: &HashSet<String>) -> bool {
    if index.contains(lower) {
        return true;
    }
    !lower.contains('.') && index.contains(norm)
}

/// 将标识文本归一化为仅保留 ASCII 小写字母和数字的比对串。
fn normalize_alnum_lower(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证统一孤立残留白名单保护苹果组件、OhMyMac 与常用工具且放行普通已卸载应用。
    #[test]
    fn protected_orphan_identifier_covers_apple_system_and_toolchains() {
        assert!(is_protected_orphan_identifier("com.apple.safari"));
        assert!(is_protected_orphan_identifier("group.com.apple.notes"));
        assert!(is_protected_orphan_identifier("dev.ohmymac.app"));
        assert!(is_protected_orphan_identifier("OhMyMac"));
        assert!(is_protected_orphan_identifier("homebrew"));
        assert!(is_protected_orphan_identifier("jetbrains"));
        assert!(is_protected_orphan_identifier("com.nssurge.surge-mac"));
        assert!(is_protected_orphan_identifier("familycircled"));
        assert!(is_protected_orphan_identifier("askpermissiond"));
        assert!(is_protected_orphan_identifier("GameKit"));
        assert!(is_protected_orphan_identifier("GameStoreKit"));
        assert!(is_protected_orphan_identifier("softwareupdate"));
        assert!(!is_protected_orphan_identifier("CCTClearcutLogger"));
        assert!(!is_protected_orphan_identifier("com.figma.desktop"));
        assert!(!is_protected_orphan_identifier("com.ghost.removed"));
        assert!(!is_protected_orphan_identifier("GhostOldApp"));
    }

    /// 验证系统内置启动目录动态索引可自动保护任意新守护进程且屏蔽通用词与第三方标识。
    #[test]
    fn system_launch_directory_index_protects_daemons_and_rejects_generics()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("com.apple.familycircled.plist"), b"")?;
        fs::write(dir.path().join("com.apple.futurewidgetd.plist"), b"")?;
        fs::write(dir.path().join("com.apple.helper.plist"), b"")?;
        fs::write(dir.path().join("com.apple.nested.agent.plist"), b"")?;
        fs::write(dir.path().join("org.cups.cupsd.plist"), b"")?;

        let index = collect_system_launch_identifiers_from_dirs(&[dir.path()]);
        assert!(matches_system_launch_index(
            "familycircled",
            "familycircled",
            &index
        ));
        assert!(matches_system_launch_index(
            "futurewidgetd",
            "futurewidgetd",
            &index
        ));
        assert!(matches_system_launch_index(
            "org.cups.cupsd",
            "orgcupscupsd",
            &index
        ));
        assert!(!matches_system_launch_index("helper", "helper", &index));
        assert!(!matches_system_launch_index("agent", "agent", &index));
        assert!(!matches_system_launch_index(
            "com.figma.desktop",
            "comfigmadesktop",
            &index
        ));
        assert!(!matches_system_launch_index(
            "cctclearcutlogger",
            "cctclearcutlogger",
            &index
        ));
        Ok(())
    }
}
