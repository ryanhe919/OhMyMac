use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{CleanupCategory, CleanupConfig, DomainError};

/// Common top-level project folders auto-discovered under `$HOME` when `auto_detect_project_roots` is enabled.
const COMMON_PROJECT_DIRS: &[&str] = &[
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

/// Returns the default config file path under `~/Library/Application Support/OhMyMac/cleanup_config.json`.
pub fn default_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library/Application Support/OhMyMac/cleanup_config.json"),
    )
}

/// Loads persisted `CleanupConfig`, falling back to `CleanupConfig::default_macos()` if missing or unreadable.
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
            tracing::warn!(path = %path.display(), error = %err, "failed to parse cleanup config; using defaults");
            CleanupConfig::default_macos()
        }
    }
}

/// Loads persisted `CleanupConfig` from the default macOS Application Support path.
pub fn load_default_config() -> CleanupConfig {
    match default_config_path() {
        Some(path) => load_config_from(&path),
        None => CleanupConfig::default_macos(),
    }
}

/// Atomically persists `CleanupConfig` to disk.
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

/// Saves `CleanupConfig` to the default macOS Application Support location.
pub fn save_default_config(config: &CleanupConfig) -> Result<(), DomainError> {
    let path = default_config_path()
        .ok_or_else(|| DomainError::InvalidArgument("HOME environment variable is not set".into()))?;
    save_config_to(&path, config)
}

/// Resolves the deduplicated list of existing project roots to scan.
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

/// Resolves the deduplicated list of existing user directories for duplicates / installers / large-files scans.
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

/// Expands leading `~` or `~/` using `$HOME`.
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

fn canonical_or_original(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
