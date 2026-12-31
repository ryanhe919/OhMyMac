//! 提供全仓唯一的已卸载应用孤立残留白名单保护规则，避免卸载器与深度清理各自漂移。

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
    "fileprovider",
    "firefox",
    "fontconfig",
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
    PROTECTED_ORPHAN_EXACT_OR_PREFIX.iter().any(|entry| {
        lower == *entry
            || lower
                .strip_prefix(entry)
                .is_some_and(|rest| rest.starts_with('.'))
            || norm == *entry
    })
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
        assert!(!is_protected_orphan_identifier("com.figma.desktop"));
        assert!(!is_protected_orphan_identifier("com.ghost.removed"));
        assert!(!is_protected_orphan_identifier("GhostOldApp"));
    }
}
