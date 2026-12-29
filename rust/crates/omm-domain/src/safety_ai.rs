//! 提供全仓唯一的 AI 编程工具用户数据与会话配置目录保护判定规则。

use std::fs;
use std::path::{Component, Path, PathBuf};

const PROTECTED_AI_DOTDIRS: &[&str] = &[
    // 严禁触碰的 AI Agent 用户配置、会话历史与凭据隐藏目录列表
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".windsurf",
    ".config/github-copilot",
    ".openai",
    ".anthropic",
];

const PROTECTED_AI_APP_USER_PREFIXES: &[&str] = &[
    // 严禁纳入清理或自定义扫描的 AI 桌面应用用户数据目录前缀
    "library/application support/cursor/user",
    "library/application support/windsurf/user",
    "library/application support/claude/local storage",
    "library/application support/claude/indexeddb",
    "library/application support/claude/session storage",
    "library/application support/antigravity/user",
];

const PROTECTED_AI_EXACT_SEGMENTS: &[&str] = &[
    // 严禁纳入 AI 缓存清理候选的用户会话、状态数据库、配置与存储目录精确名称
    "settings.json",
    "config.json",
    "auth.json",
    "credentials",
    ".env",
    "local storage",
    "indexeddb",
    "cookies",
    "globalstorage",
    "workspacestorage",
    "state.vscdb",
];

const PROTECTED_AI_SEGMENT_TOKENS: &[&str] = &[
    // 按词边界切分后在 AI 缓存清理中严禁命中的用户会话、历史与密钥词元
    "token",
    "secret",
    "credentials",
    "history",
    "conversation",
    "conversations",
    "session",
    "sessions",
    "chat",
    "chats",
    "transcript",
    "transcripts",
];

const PROTECTED_AI_EXTENSIONS: &[&str] = &[
    // 严禁纳入 AI 缓存清理候选的数据库与密钥文件后缀
    "sqlite", "sqlite3", "db", "vscdb", "keychain", "pem", "key", "env",
];

/// 判断目标路径是否命中受保护的 AI 工具配置、对话或状态目录（使用当前环境 HOME）。
pub fn is_protected_ai_user_dir(path: &Path) -> bool {
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    is_protected_ai_user_dir_in(path, env_home.as_deref())
}

/// 在指定主目录基准下判断目标路径是否包含受保护的 AI 工具配置、对话或状态目录序列。
pub fn is_protected_ai_user_dir_in(path: &Path, home: Option<&Path>) -> bool {
    let relative_segments = extract_user_relative_segments(path, home);
    if relative_segments.is_empty() {
        return false;
    }
    matches_protected_sequence(&relative_segments, PROTECTED_AI_DOTDIRS)
        || matches_protected_sequence(&relative_segments, PROTECTED_AI_APP_USER_PREFIXES)
}

/// 判断目标路径是否触碰受保护的 AI 用户对话记录、配置文件、数据库或 API 密钥。
pub fn is_protected_ai_user_data_path(path: &Path) -> bool {
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    is_protected_ai_user_data_path_in(path, env_home.as_deref())
}

/// 在指定主目录基准下判断目标路径是否触碰受保护的 AI 用户数据目录、会话库或密钥文件。
pub fn is_protected_ai_user_data_path_in(path: &Path, home: Option<&Path>) -> bool {
    let relative_segments = extract_user_relative_segments(path, home);
    if relative_segments.is_empty() {
        return false;
    }

    if matches_protected_sequence(&relative_segments, PROTECTED_AI_DOTDIRS)
        || matches_protected_sequence(&relative_segments, PROTECTED_AI_APP_USER_PREFIXES)
    {
        return true;
    }

    for seg in &relative_segments {
        if is_protected_segment_name(seg) {
            return true;
        }
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && PROTECTED_AI_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return true;
    }

    false
}

/// 判断相对路径分段列表中是否包含任意受保护的连续路径前缀序列。
fn matches_protected_sequence(segments: &[String], sequences: &[&str]) -> bool {
    for pattern in sequences {
        let parts: Vec<&str> = pattern.split('/').collect();
        if parts.is_empty() || parts.len() > segments.len() {
            continue;
        }
        if segments
            .windows(parts.len())
            .any(|window| window.iter().zip(parts.iter()).all(|(a, b)| a == b))
        {
            return true;
        }
    }
    false
}

/// 判断单个路径分段是否命中受保护的配置文件名、.env 变体或敏感词元。
fn is_protected_segment_name(seg: &str) -> bool {
    if seg.starts_with(".env.") || PROTECTED_AI_EXACT_SEGMENTS.contains(&seg) {
        return true;
    }
    seg.split(['_', '-', '.', ' '])
        .any(|token| !token.is_empty() && PROTECTED_AI_SEGMENT_TOKENS.contains(&token))
}

/// 提取剔除主目录或 `/Users/<用户名>` 前缀后的小写相对路径分段列表。
fn extract_user_relative_segments(path: &Path, home: Option<&Path>) -> Vec<String> {
    if let Some(home_dir) = home {
        if let Ok(rel) = path.strip_prefix(home_dir) {
            return normal_segments_lower(rel);
        }
        if let Ok(canon_home) = fs::canonicalize(home_dir)
            && let Ok(rel) = path.strip_prefix(&canon_home)
        {
            return normal_segments_lower(rel);
        }
    }

    let all = normal_segments_lower(path);
    if all.len() >= 2 && (all[0] == "users" || all[0] == "home") {
        return all[2..].to_vec();
    }
    all
}

/// 提取路径中全部普通目录与文件分段并规整为小写字符串。
fn normal_segments_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => Some(seg.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 AI 目录保护与 AI 用户数据全量保护对敏感目录和普通文件各司其职。
    #[test]
    fn ai_dir_and_user_data_guards_distinguish_directories_from_ordinary_files() {
        let home = Path::new("/Users/chatterjee");
        assert!(is_protected_ai_user_dir_in(
            Path::new("/Users/chatterjee/.claude/projects"),
            Some(home)
        ));
        assert!(is_protected_ai_user_dir_in(
            Path::new("/Users/chatterjee/Library/Application Support/Cursor/User/settings.json"),
            Some(home)
        ));
        assert!(!is_protected_ai_user_dir_in(
            Path::new("/Users/chatterjee/Documents/private_key.pem"),
            Some(home)
        ));
        assert!(!is_protected_ai_user_dir_in(
            Path::new("/Users/chatterjee/Library/Application Support/Cursor/GPUCache"),
            Some(home)
        ));
        assert!(is_protected_ai_user_data_path_in(
            Path::new("/Users/chatterjee/Documents/chat_history.jsonl"),
            Some(home)
        ));
        assert!(!is_protected_ai_user_data_path_in(
            Path::new("/Users/chatterjee/Library/Application Support/Cursor/GPUCache"),
            Some(home)
        ));
    }
}
