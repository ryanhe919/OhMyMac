//! 深度清理配置的持久化读写与扫描目录路径解析。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{CleanupCategory, CleanupConfig, DomainError};
use omm_scanner::is_macos_package_bundle;

const SKIPPED_SCAN_BUILD_DIRS: &[&str] = &[
    // 重复文件、大旧文件与安装包扫描应跳过的版本控制、虚拟环境及构建产物目录名集合
    ".git",
    ".Trash",
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".build",
    "DerivedData",
    "Pods",
    ".gradle",
    ".next",
    ".nuxt",
    ".dart_tool",
    ".terraform",
    "__pycache__",
];

/// 判断目录是否属于应跳过的版本控制、构建产物目录或 macOS 复合包。
pub(crate) fn is_skipped_scan_dir(name: &str, path: &Path) -> bool {
    SKIPPED_SCAN_BUILD_DIRS.contains(&name) || is_macos_package_bundle(path)
}

const COMMON_PROJECT_DIRS: &[&str] = &[
    // 自动探测的常见项目根目录列表
    "Projects",
    "Project",
    "Workspace",
    "Workspaces",
    "Developer",
    "Code",
    "Dev",
    "GitHub",
    "Repos",
    "repos",
    "src",
    "work",
    "Documents/Projects",
    "Documents/Code",
];

/// 返回默认的深度清理配置文件路径。
pub fn default_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Application Support/OhMyMac/cleanup_config.json"))
}

/// 从指定路径加载清理配置，缺失或不可解析时回退为默认配置。
pub fn load_config_from(path: &Path) -> CleanupConfig {
    let Ok(raw) = fs::read_to_string(path) else {
        return CleanupConfig::default_macos();
    };
    match serde_json::from_str::<CleanupConfig>(&raw) {
        Ok(mut cfg) => {
            if cfg.enabled_categories.is_empty() {
                cfg.enabled_categories = CleanupCategory::all();
            }
            cfg
        }
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed to parse cleanup config; using defaults"
            );
            CleanupConfig::default_macos()
        }
    }
}

/// 从默认配置位置加载清理配置。
pub fn load_default_config() -> CleanupConfig {
    match default_config_path() {
        Some(path) => load_config_from(&path),
        None => CleanupConfig::default_macos(),
    }
}

/// 将清理配置持久化保存至指定文件路径。
pub fn save_config_to(path: &Path, config: &CleanupConfig) -> Result<(), DomainError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| DomainError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let serialized = serde_json::to_string_pretty(config)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;

    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, serialized).map_err(|source| DomainError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    fs::rename(&tmp_path, path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// 将清理配置保存至默认配置文件路径。
pub fn save_default_config(config: &CleanupConfig) -> Result<(), DomainError> {
    let path = default_config_path().ok_or_else(|| {
        DomainError::InvalidArgument("HOME environment variable is not set".into())
    })?;
    save_config_to(&path, config)
}

/// 解析并去重所有存在且待扫描的项目根目录列表。
pub fn resolve_project_roots(config: &CleanupConfig) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut roots = Vec::new();

    for raw in &config.project_roots {
        if let Some(expanded) = expand_tilde(raw)
            && expanded.is_dir()
        {
            let key = canonical_or_original(&expanded);
            if seen.insert(key) {
                roots.push(expanded);
            }
        }
    }

    if config.auto_detect_project_roots
        && let Some(home) = std::env::var_os("HOME")
    {
        let home_path = PathBuf::from(home);
        for rel in COMMON_PROJECT_DIRS {
            let candidate = home_path.join(rel);
            if candidate.is_dir() {
                let key = canonical_or_original(&candidate);
                if seen.insert(key) {
                    roots.push(candidate);
                }
            }
        }
    }

    roots
}

/// 解析并去重所有存在且用于常规文件扫描的用户目录列表。
pub fn resolve_scan_directories(config: &CleanupConfig) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut dirs = Vec::new();

    for raw in &config.scan_directories {
        if let Some(expanded) = expand_tilde(raw)
            && expanded.is_dir()
        {
            let key = canonical_or_original(&expanded);
            if seen.insert(key) {
                dirs.push(expanded);
            }
        }
    }

    dirs
}

/// 展开路径开头的用户主目录波浪号缩写。
pub fn expand_tilde(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "~" {
        return std::env::var_os("HOME").map(PathBuf::from);
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var_os("HOME")?;
        return Some(PathBuf::from(home).join(rest));
    }
    Some(PathBuf::from(trimmed))
}

/// 返回规范化后的路径，失败时保留原始路径。
fn canonical_or_original(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证清理配置保存与读取的往返一致性。
    #[test]
    fn config_round_trip_persistence() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("nested/cleanup_config.json");

        let mut cfg = CleanupConfig::default_macos();
        cfg.stale_project_days = 45;
        cfg.ignored_paths.push("/Users/demo/keep".into());

        save_config_to(&cfg_path, &cfg).unwrap();
        let loaded = load_config_from(&cfg_path);
        assert_eq!(loaded.stale_project_days, 45);
        assert_eq!(loaded.ignored_paths, vec!["/Users/demo/keep".to_string()]);
    }

    /// 验证旧版清理配置 JSON 缺失瘦身字段时默认关闭瘦身且保留语言列表为空。
    #[test]
    fn config_legacy_json_defaults_binary_slimming_off() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let cfg_path = root.join("legacy_cleanup_config.json");
        let legacy_json = r#"{
            "stale_project_days": 30,
            "project_roots": [],
            "auto_detect_project_roots": true,
            "scan_directories": [],
            "duplicate_min_bytes": 1048576,
            "large_file_min_bytes": 524288000,
            "large_file_inactive_days": 90,
            "docker_unused_days": 30,
            "xcode_derived_data_days": 14,
            "enabled_categories": ["system_and_app_caches"],
            "ignored_paths": []
        }"#;
        fs::write(&cfg_path, legacy_json)?;
        let loaded = load_config_from(&cfg_path);
        assert!(!loaded.enable_binary_slimming);
        assert!(loaded.preserved_languages.is_empty());
        Ok(())
    }
}
