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
    "biome",
    "bird",
    "black",
    "caches",
    "calendars",
    "callhistorydb",
    "callhistorytransactions",
    "cargo",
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
    "geoservices",
    "go-build",
    "google",
    "googleupdater",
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
    "mail",
    "mediaremote",
    "messages",
    "metadata",
    "metal",
    "microsoft",
    "mobilesync",
    "mozilla",
    "ms-playwright",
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
    "preferences",
    "proactive",
    "pylint",
    "pypoetry",
    "python",
    "quick look",
    "rancher-desktop",
    "raycast",
    "reminders",
    "rustup",
    "safari",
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
    "translation",
    "trial",
    "trivy",
    "typescript",
    "unity",
    "uv",
    "voice",
    "webkit",
    "windsurf",
    "xcode",
    "xctest",
    "yarn",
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
    if lower.starts_with("apple")
        || lower.contains("apple.")
        || PROTECTED_ORPHAN_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    let norm = normalize_alnum_lower(&lower);
    PROTECTED_ORPHAN_EXACT_OR_PREFIX
        .iter()
        .any(|entry| lower == *entry || lower.starts_with(&format!("{entry}.")) || norm == *entry)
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
