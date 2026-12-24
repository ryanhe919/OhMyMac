//! 系统首选语言检测、语言标签规范化、.lproj 保留判定与包内相对路径校验。

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

const MAX_LPROJ_STEM_LEN: usize = 64; // 合法语言包目录名称主干最大字符数
const ALWAYS_PRESERVED_LANGUAGES: &[&str] = &["base", "en", "en-us", "zh-hans"]; // 始终强制保留的基础语言标识列表

/// 检测当前 macOS 用户全局偏好与环境变量中配置的系统首选语言列表。
pub fn detect_system_preferred_languages() -> Vec<String> {
    let mut langs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let global_prefs = PathBuf::from(home).join("Library/Preferences/.GlobalPreferences.plist");
        langs.extend(detect_system_preferred_languages_from(&global_prefs));
    }
    for key in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(raw) = std::env::var(key) {
            for part in raw.split(':') {
                let cleaned = part
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !cleaned.is_empty() && !cleaned.eq_ignore_ascii_case("C") && cleaned != "POSIX" {
                    langs.push(cleaned.to_string());
                }
            }
        }
    }
    langs
}

/// 从指定的 macOS 全局偏好属性列表文件提取 AppleLanguages 首选语言数组。
pub fn detect_system_preferred_languages_from(plist_path: &Path) -> Vec<String> {
    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(plist_path) else {
        return Vec::new();
    };
    let Some(plist::Value::Array(arr)) = dict.get("AppleLanguages") else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// 合并强制基础语言、系统首选语言与用户配置保留语言并规整为匹配集合。
pub fn build_preserved_language_set(
    system_preferred: &[String],
    user_preserved: &[String],
) -> HashSet<String> {
    let mut set = HashSet::new();
    for base in ALWAYS_PRESERVED_LANGUAGES {
        insert_preserved_language_variants(base, &mut set);
    }
    for lang in system_preferred.iter().chain(user_preserved.iter()) {
        insert_preserved_language_variants(lang, &mut set);
    }
    set
}

/// 校验目录名是否为合法且不含路径穿越或特殊符号的单级 .lproj 名称。
pub fn is_valid_lproj_dirname(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".lproj") else {
        return false;
    };
    if stem.is_empty() || stem.len() > MAX_LPROJ_STEM_LEN {
        return false;
    }
    stem.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// 判断给定 .lproj 目录名是否命中基础、系统或用户配置的保留语言集合。
pub fn is_language_preserved(lproj_dirname: &str, preserved_set: &HashSet<String>) -> bool {
    let stem = lproj_dirname
        .strip_suffix(".lproj")
        .or_else(|| lproj_dirname.strip_suffix(".LPROJ"))
        .unwrap_or(lproj_dirname);
    let canonical = canonicalize_language_tag(stem);
    if canonical.is_empty() {
        return true;
    }
    if preserved_set.contains(&canonical) {
        return true;
    }
    if canonical == "zh" {
        return preserved_set.contains("zh")
            || preserved_set.contains("zh-hans")
            || preserved_set.contains("zh-hant");
    }
    if canonical == "zh-hans" || canonical == "zh-hant" {
        return preserved_set.contains("zh");
    }
    if let Some((primary, _)) = canonical.split_once('-') {
        return preserved_set.contains(primary);
    }
    false
}

/// 校验应用包内部二进制相对路径不含越界遍历、控制字符或 Shell 元字符。
pub(crate) fn is_safe_bundle_relative_path(rel_path: &str) -> bool {
    if !rel_path.starts_with("Contents/") || rel_path.contains('\0') {
        return false;
    }
    if rel_path
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\'))
    {
        return false;
    }
    let mut component_count = 0usize;
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
        component_count += 1;
    }
    component_count >= 2
}

/// 将单个语言标识及其主语言变体展开并写入保留语言集合。
fn insert_preserved_language_variants(raw: &str, set: &mut HashSet<String>) {
    let canonical = canonicalize_language_tag(raw);
    if canonical.is_empty() {
        return;
    }
    if canonical == "zh" {
        set.insert("zh".to_string());
        set.insert("zh-hans".to_string());
        set.insert("zh-hant".to_string());
        return;
    }
    set.insert(canonical.clone());
    if canonical != "zh-hans"
        && canonical != "zh-hant"
        && let Some((primary, _)) = canonical.split_once('-')
        && !primary.is_empty()
    {
        set.insert(primary.to_string());
    }
}

/// 将 BCP-47、POSIX 或传统 macOS 语言名称规整为统一小写标准标签。
fn canonicalize_language_tag(raw: &str) -> String {
    let normalized = raw.trim().replace('_', "-").to_ascii_lowercase();
    match normalized.as_str() {
        "" => String::new(),
        "base" => "base".to_string(),
        "english" => "en".to_string(),
        "french" => "fr".to_string(),
        "german" => "de".to_string(),
        "japanese" => "ja".to_string(),
        "spanish" => "es".to_string(),
        "italian" => "it".to_string(),
        "dutch" => "nl".to_string(),
        "korean" => "ko".to_string(),
        "portuguese" => "pt".to_string(),
        "russian" => "ru".to_string(),
        "chinese" | "zh-cn" | "zh-sg" | "zh-hans" | "zh-hans-cn" | "zh-hans-sg" => {
            "zh-hans".to_string()
        }
        "zh-tw" | "zh-hk" | "zh-mo" | "zh-hant" | "zh-hant-tw" | "zh-hant-hk" | "zh-hant-mo" => {
            "zh-hant".to_string()
        }
        other if other.starts_with("zh-hans-") => "zh-hans".to_string(),
        other if other.starts_with("zh-hant-") => "zh-hant".to_string(),
        other => other.to_string(),
    }
}
