use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Source from which a software item was installed or discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource {
    AppBundle,
    AppStore,
    HomebrewCask,
    HomebrewFormula,
    System,
    Unknown,
}

/// CPU / binary architecture detected for a software item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryArchitecture {
    AppleSilicon,
    Intel,
    Universal,
    ArchIndependent,
    Unknown,
}

/// Confidence tier for associated leftover files found by the uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    /// Directly matched via bundle identifier, App Group, or Container ID.
    Exact,
    /// Inferred via normalized application or vendor naming heuristics.
    Heuristic,
}

/// Canonical model of any managed software entry on macOS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareItem {
    pub id: String,
    pub name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub source: InstallSource,
    pub install_path: String,
    pub architecture: BinaryArchitecture,
    /// Actual on-disk APFS bytes when computed (None until enriched in M1+).
    pub disk_bytes: Option<u64>,
    pub is_protected: bool,
}

/// Associated leftover file or directory belonging to an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociatedArtifact {
    pub path: String,
    pub size_bytes: Option<u64>,
    pub confidence: ConfidenceLevel,
    pub category: String,
    pub reason: String,
}

/// Runtime health snapshot returned by the Rust core engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreHealthInfo {
    pub engine_version: String,
    pub rust_target: String,
    pub host_arch: String,
    pub registered_providers: Vec<String>,
    pub uptime_ms: u64,
}

/// Streaming progress update emitted during long-running operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgressEvent {
    pub stage: String,
    pub message: String,
    pub completed_steps: u32,
    pub total_steps: u32,
    pub discovered_count: u32,
}

/// Domain-level error shared across all core crates.
#[derive(Debug, Error)]
pub enum DomainError {
    #[error("I/O failure at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("protected path cannot be modified: {path} ({reason})")]
    ProtectedPath { path: PathBuf, reason: String },

    #[error("provider '{provider}' failed: {message}")]
    ProviderFailure { provider: String, message: String },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Pluggable provider interface for discovering software from a specific source.
#[async_trait]
pub trait SoftwareProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError>;
}

/// Safety guardrail validating whether a path is eligible for user-approved deletion/trash.
pub trait SafetyGuard: Send + Sync {
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError>;
}

/// Default macOS safety policy protecting SIP roots, system folders, and critical paths.
#[derive(Debug, Default, Clone)]
pub struct MacOsSafetyGuard;

impl MacOsSafetyGuard {
    const PROTECTED_EXACT: &'static [&'static str] = &[
        "/",
        "/Applications",
        "/Library",
        "/System",
        "/Users",
        "/Volumes",
        "/bin",
        "/sbin",
        "/usr",
        "/etc",
        "/var",
        "/private",
        "/opt",
        "/opt/homebrew",
    ];

    const PROTECTED_PREFIXES: &'static [&'static str] = &[
        "/System/",
        "/bin/",
        "/sbin/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/Library/Apple/",
    ];
}

impl SafetyGuard for MacOsSafetyGuard {
    fn validate_removable(&self, path: &Path) -> Result<(), DomainError> {
        let raw = path.to_string_lossy();
        if raw.trim().is_empty() {
            return Err(DomainError::InvalidArgument(
                "path must not be empty".to_string(),
            ));
        }
        if !path.is_absolute() {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "only absolute paths may be evaluated for removal".to_string(),
            });
        }

        let normalized = raw.trim_end_matches('/');
        let normalized = if normalized.is_empty() { "/" } else { normalized };

        if Self::PROTECTED_EXACT.contains(&normalized) {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "critical macOS root directory".to_string(),
            });
        }

        for prefix in Self::PROTECTED_PREFIXES {
            if raw.starts_with(prefix) {
                return Err(DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: format!("protected macOS system prefix ({prefix})"),
                });
            }
        }

        if let Some(home) = std::env::var_os("HOME") {
            let home_str = PathBuf::from(home).to_string_lossy().trim_end_matches('/').to_string();
            if normalized == home_str || normalized == format!("{home_str}/Library") {
                return Err(DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: "user home or top-level Library directory cannot be removed".to_string(),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_guard_blocks_system_and_root_paths() {
        let guard = MacOsSafetyGuard;
        assert!(guard.validate_removable(Path::new("/")).is_err());
        assert!(guard.validate_removable(Path::new("/System/Applications/Safari.app")).is_err());
        assert!(guard.validate_removable(Path::new("/Applications")).is_err());
        assert!(guard.validate_removable(Path::new("relative/path")).is_err());
    }

    #[test]
    fn safety_guard_allows_specific_user_app_and_cache_paths() {
        let guard = MacOsSafetyGuard;
        assert!(guard.validate_removable(Path::new("/Applications/Example.app")).is_ok());
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/Library/Caches/com.example.app"))
                .is_ok()
        );
    }
}
