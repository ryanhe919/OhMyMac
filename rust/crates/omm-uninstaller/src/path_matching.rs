//! 路径规范化、通配符安全展开、文件分类及应用关联目录扫描工具。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use omm_domain::{ArtifactCategory, ConfidenceLevel, SoftwareItem};

const MAX_GLOB_MATCHES: usize = 64; // 单条通配符模式最多展开的匹配路径上限
const GENERIC_TOKENS: &[&str] = &[
    // 过于宽泛且不得单独用于名称匹配的通用词表
    "apple",
    "app",
    "apps",
    "mac",
    "macos",
    "desktop",
    "client",
    "helper",
    "agent",
    "daemon",
    "service",
    "updater",
    "installer",
    "cache",
    "caches",
    "data",
    "core",
    "cloud",
    "system",
    "tools",
    "tool",
    "utils",
    "utility",
    "notes",
    "music",
    "maps",
    "mail",
    "home",
    "news",
    "books",
    "photos",
    "preview",
    "files",
    "finder",
    "terminal",
    "settings",
    "google",
    "microsoft",
    "com",
    "org",
    "net",
    "dev",
];

/// 待评估的关联文件候选元数据。
#[derive(Debug, Clone)]
pub(crate) struct CandidateSpec {
    pub category: ArtifactCategory,
    pub confidence: ConfidenceLevel,
    pub reason: String,
    pub known_size: Option<u64>,
}

/// 扫描单个应用关联目录时使用的标识与排除条件上下文。
pub(crate) struct AppMatchContext<'a> {
    pub bundle_lower: Option<&'a str>,
    pub group_lowers: &'a [String],
    pub heuristic_keys: &'a [String],
    pub peer_bundles: &'a HashSet<String>,
}

/// 向候选集合写入条目并确保高置信度精确匹配不被启发式结果覆盖。
pub(crate) fn insert_candidate(
    map: &mut HashMap<PathBuf, CandidateSpec>,
    path: PathBuf,
    spec: CandidateSpec,
) {
    match map.get(&path) {
        Some(existing)
            if existing.confidence == ConfidenceLevel::Exact
                && spec.confidence == ConfidenceLevel::Heuristic => {}
        _ => {
            map.insert(path, spec);
        }
    }
}

/// 扫描指定目录中与目标应用关联的子项并统计无权访问目录数量。
pub(crate) fn scan_directory_for_app(
    dir: &Path,
    default_cat: ArtifactCategory,
    ctx: &AppMatchContext<'_>,
    out: &mut HashMap<PathBuf, CandidateSpec>,
) -> u32 {
    if !dir.exists() {
        return 0;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => return u32::from(err.kind() == ErrorKind::PermissionDenied),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if let Some(spec) = match_directory_entry(name, default_cat, ctx) {
            insert_candidate(out, path, spec);
        }
    }
    0
}

/// 判断单个目录项名称是否与目标应用匹配并返回候选说明。
fn match_directory_entry(
    name: &str,
    default_cat: ArtifactCategory,
    ctx: &AppMatchContext<'_>,
) -> Option<CandidateSpec> {
    let lower = name.to_ascii_lowercase();

    if default_cat == ArtifactCategory::GroupContainer
        && ctx
            .group_lowers
            .iter()
            .any(|g| lower == *g || lower.ends_with(&format!(".{g}")))
    {
        return Some(CandidateSpec {
            category: ArtifactCategory::GroupContainer,
            confidence: ConfidenceLevel::Exact,
            reason: "精确匹配应用 App Group 共享容器".to_string(),
            known_size: None,
        });
    }

    if let Some(bid) = ctx.bundle_lower
        && let Some(spec) = match_by_bundle_id(&lower, default_cat, bid, ctx.peer_bundles)
    {
        return Some(spec);
    }

    if !matches!(
        default_cat,
        ArtifactCategory::Cache
            | ArtifactCategory::Logs
            | ArtifactCategory::UserData
            | ArtifactCategory::Preferences
    ) {
        return None;
    }

    let norm = normalize_name(name.trim_end_matches(".plist"));
    if norm.len() >= 4 && !is_generic_token(&norm) && ctx.heuristic_keys.contains(&norm) {
        return Some(CandidateSpec {
            category: default_cat,
            confidence: ConfidenceLevel::Heuristic,
            reason: "按应用名称启发式匹配（请人工确认）".to_string(),
            known_size: None,
        });
    }

    None
}

/// 按应用 Bundle ID 精确匹配目录项并避开归属更具体同源应用的路径。
fn match_by_bundle_id(
    lower: &str,
    default_cat: ArtifactCategory,
    bid: &str,
    peer_bundles: &HashSet<String>,
) -> Option<CandidateSpec> {
    let is_shipit = default_cat == ArtifactCategory::Cache
        && (lower == format!("{bid}.shipit") || lower.starts_with(&format!("{bid}.shipit.")));
    if is_shipit {
        return Some(CandidateSpec {
            category: ArtifactCategory::ShipItUpdater,
            confidence: ConfidenceLevel::Exact,
            reason: "精确匹配应用 ShipIt 更新暂存缓存".to_string(),
            known_size: None,
        });
    }

    let exact_match = lower == bid
        || lower.starts_with(&format!("{bid}."))
        || (default_cat == ArtifactCategory::GroupContainer
            && (lower.ends_with(&format!(".{bid}")) || lower.contains(&format!(".{bid}."))));
    let owned_by_more_specific_peer = lower != bid
        && peer_bundles.iter().any(|peer| {
            peer.len() > bid.len()
                && (lower == *peer
                    || lower.starts_with(&format!("{peer}."))
                    || lower.trim_end_matches(".plist") == *peer)
        });

    if exact_match && !owned_by_more_specific_peer {
        return Some(CandidateSpec {
            category: default_cat,
            confidence: ConfidenceLevel::Exact,
            reason: format!("精确匹配 Bundle ID ({bid})"),
            known_size: None,
        });
    }

    None
}

/// 根据软件名称、安装路径名与包令牌构造有效的启发式匹配键列表。
pub(crate) fn build_heuristic_keys(item: &SoftwareItem) -> Vec<String> {
    let mut keys = Vec::new();
    let push_if_valid = |raw: &str, out: &mut Vec<String>| {
        let norm = normalize_name(raw);
        if norm.len() >= 4 && !is_generic_token(&norm) && !out.contains(&norm) {
            out.push(norm);
        }
    };
    push_if_valid(&item.name, &mut keys);
    if let Some(stem) = Path::new(&item.install_path)
        .file_stem()
        .and_then(|s| s.to_str())
    {
        push_if_valid(stem, &mut keys);
    }
    if let Some(ref token) = item.brew_token {
        push_if_valid(token, &mut keys);
    }
    keys
}

/// 规范化名称字符串以便进行大小写和分隔符无关的匹配比较。
pub(crate) fn normalize_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// 判断给定词元是否属于易导致误匹配的通用词汇。
pub(crate) fn is_generic_token(tok: &str) -> bool {
    GENERIC_TOKENS.contains(&tok)
}

/// 将以用户主目录波浪号开头的路径展开为绝对路径字符串。
pub(crate) fn expand_tilde(raw: &str, home: Option<&Path>) -> String {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(h) = home
    {
        return h.join(rest).to_string_lossy().to_string();
    }
    raw.to_string()
}

/// 判断通配符模式是否过于宽泛而可能命中整个用户或系统根目录。
pub(crate) fn is_overly_broad_library_glob(pattern: &str, home: Option<&Path>) -> bool {
    if !pattern.contains('*') && !pattern.contains('?') && !pattern.contains('[') {
        return false;
    }
    let Some(wildcard_pos) = pattern.find(['*', '?', '[']) else {
        return false;
    };
    let static_prefix = pattern[..wildcard_pos]
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let Some(h) = home else {
        return false;
    };
    let home_lower = h
        .to_string_lossy()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let dangerous_roots = [
        home_lower.clone(),
        format!("{home_lower}/library"),
        format!("{home_lower}/library/caches"),
        format!("{home_lower}/library/logs"),
        format!("{home_lower}/library/preferences"),
        format!("{home_lower}/library/application support"),
        format!("{home_lower}/library/containers"),
        format!("{home_lower}/library/group containers"),
        format!("{home_lower}/library/launchagents"),
        "/library".to_string(),
        "/library/caches".to_string(),
        "/library/application support".to_string(),
        "/applications".to_string(),
    ];
    dangerous_roots.contains(&static_prefix)
}

/// 安全展开不包含上级目录跳转的路径通配符并限制返回数量上限。
pub(crate) fn expand_safe_glob(pattern: &str) -> Vec<PathBuf> {
    if pattern.contains("..") {
        return Vec::new();
    }
    if !pattern.contains('*') && !pattern.contains('?') && !pattern.contains('[') {
        return vec![PathBuf::from(pattern)];
    }
    let Ok(entries) = glob::glob(pattern) else {
        return Vec::new();
    };
    entries.flatten().take(MAX_GLOB_MATCHES).collect()
}

/// 根据文件路径所在系统或用户资源库位置推断其归属文件类别。
pub(crate) fn classify_path_category(path: &Path, home: Option<&Path>) -> ArtifactCategory {
    let raw = path.to_string_lossy();
    let lower = raw.to_ascii_lowercase();

    if lower.contains("/library/caches/") {
        if lower.ends_with(".shipit") || lower.ends_with("-updater") {
            return ArtifactCategory::ShipItUpdater;
        }
        return ArtifactCategory::Cache;
    }
    if lower.contains("/library/httpstorages/") || lower.contains("/library/webkit/") {
        return ArtifactCategory::Cache;
    }
    if lower.contains("/library/logs/") {
        return ArtifactCategory::Logs;
    }
    if lower.contains("/library/preferences/") {
        return ArtifactCategory::Preferences;
    }
    if lower.contains("/library/group containers/") {
        return ArtifactCategory::GroupContainer;
    }
    if lower.contains("/library/containers/") {
        return ArtifactCategory::Container;
    }
    if lower.contains("/library/launchdaemons/")
        || lower.contains("/library/privilegedhelpertools/")
    {
        return ArtifactCategory::PrivilegedHelper;
    }
    if lower.contains("/library/launchagents/") {
        return ArtifactCategory::LaunchAgent;
    }
    if let Some(h) = home
        && path.starts_with(h)
    {
        return ArtifactCategory::UserData;
    }
    ArtifactCategory::UserData
}

/// 返回文件类别在展示列表中的固定排序权重。
pub(crate) fn category_sort_rank(cat: ArtifactCategory) -> u8 {
    match cat {
        ArtifactCategory::Cache => 0,
        ArtifactCategory::ShipItUpdater => 1,
        ArtifactCategory::Logs => 2,
        ArtifactCategory::HomebrewCache => 3,
        ArtifactCategory::UserData => 4,
        ArtifactCategory::Container => 5,
        ArtifactCategory::GroupContainer => 6,
        ArtifactCategory::Preferences => 7,
        ArtifactCategory::LaunchAgent => 8,
        ArtifactCategory::PrivilegedHelper => 9,
        ArtifactCategory::AppBinary => 10,
    }
}

/// 获取当前用户主目录路径。
pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}
