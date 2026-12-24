use std::path::{Component, Path, PathBuf};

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

// MARK: - Deep Cleanup Domain Models

/// Deep cleanup strategy category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupCategory {
    /// Inactive project dependencies & build outputs (.venv, node_modules, target, .build, etc.)
    StaleProjectArtifacts,
    /// Byte-identical duplicate files across Documents, Downloads, and custom folders
    DuplicateFiles,
    /// Multi-version or already-installed legacy installers (.dmg, .pkg, .mpkg, release archives)
    OldInstallers,
    /// Docker dangling/stale images, unreferenced volumes, BuildKit cache, stopped containers
    DockerSlimming,
    /// Global package manager & language toolchain caches (Homebrew, pip, uv, npm, Cargo, Gradle...)
    DevToolCaches,
    /// Xcode & Apple dev artifacts (DerivedData, DeviceSupport, CoreSimulator caches, Archives...)
    XcodeAppleDev,
    /// Local AI/ML model weights & inference caches (Hugging Face, Ollama, PyTorch, Playwright)
    AiModelsAndCaches,
    /// Orphaned ~/Library leftovers for uninstalled applications
    OrphanedAppLeftovers,
    /// Large & long-untouched files radar in user directories
    LargeOldFiles,
    /// Rebuildable browser/Electron caches, diagnostic logs, Trash & Time Machine advisories
    SystemAndAppCaches,
}

impl CleanupCategory {
    pub fn all() -> Vec<Self> {
        vec![
            Self::StaleProjectArtifacts,
            Self::DuplicateFiles,
            Self::OldInstallers,
            Self::DockerSlimming,
            Self::DevToolCaches,
            Self::XcodeAppleDev,
            Self::AiModelsAndCaches,
            Self::OrphanedAppLeftovers,
            Self::LargeOldFiles,
            Self::SystemAndAppCaches,
        ]
    }

    pub fn id(&self) -> &'static str {
        match self {
            Self::StaleProjectArtifacts => "stale_project_artifacts",
            Self::DuplicateFiles => "duplicate_files",
            Self::OldInstallers => "old_installers",
            Self::DockerSlimming => "docker_slimming",
            Self::DevToolCaches => "dev_tool_caches",
            Self::XcodeAppleDev => "xcode_apple_dev",
            Self::AiModelsAndCaches => "ai_models_and_caches",
            Self::OrphanedAppLeftovers => "orphaned_app_leftovers",
            Self::LargeOldFiles => "large_old_files",
            Self::SystemAndAppCaches => "system_and_app_caches",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::StaleProjectArtifacts => "休眠项目依赖与构建",
            Self::DuplicateFiles => "完全重复文件",
            Self::OldInstallers => "多版本与旧安装包",
            Self::DockerSlimming => "Docker 瘦身",
            Self::DevToolCaches => "包管理器与语言缓存",
            Self::XcodeAppleDev => "Xcode 与 Apple 开发",
            Self::AiModelsAndCaches => "本地 AI 模型与缓存",
            Self::OrphanedAppLeftovers => "已卸载应用残留",
            Self::LargeOldFiles => "大文件与陈旧文件",
            Self::SystemAndAppCaches => "应用缓存与系统提示",
        }
    }
}

/// How an approved cleanup candidate is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupActionKind {
    /// Reversible: Swift host moves the validated path to macOS Trash (`FileManager.trashItem`).
    MoveToTrash,
    /// Irreversible CLI: `docker image rm <resource_id>`.
    DockerImageRemove,
    /// Irreversible CLI: `docker volume rm <resource_id>`.
    DockerVolumeRemove,
    /// Irreversible CLI: `docker rm <resource_id>`.
    DockerContainerRemove,
    /// Irreversible CLI: `docker builder prune --force`.
    DockerBuildCachePrune,
    /// Irreversible CLI: `ollama rm <resource_id>`.
    OllamaModelRemove,
    /// Informational / protected entry — cannot be automatically deleted.
    AdvisoryOnly,
}

impl CleanupActionKind {
    pub fn is_irreversible_cli(&self) -> bool {
        matches!(
            self,
            Self::DockerImageRemove
                | Self::DockerVolumeRemove
                | Self::DockerContainerRemove
                | Self::DockerBuildCachePrune
                | Self::OllamaModelRemove
        )
    }
}

/// Risk / confidence classification guiding selection defaults and UI emphasis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupRiskLevel {
    /// Reproducible cache / build output / verified duplicate copy / dangling image.
    Safe,
    /// Requires explicit user confirmation (Docker volumes, AI weights, leftovers, large files).
    ReviewRequired,
    /// Protected by active process, Launchd service, container mount, or advisory-only info.
    Protected,
}

/// One discovered deep cleanup candidate or protected/advisory notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupItem {
    pub id: String,
    pub category: CleanupCategory,
    pub subcategory: String,
    pub title: String,
    pub target_path: String,
    pub resource_id: String,
    pub size_bytes: u64,
    pub last_modified_epoch_secs: Option<i64>,
    pub inactive_days: Option<u32>,
    pub risk: CleanupRiskLevel,
    pub action: CleanupActionKind,
    pub recommended_selected: bool,
    pub reason: String,
    pub rebuild_hint: Option<String>,
    pub group_id: Option<String>,
    pub group_title: Option<String>,
    pub is_group_primary: bool,
    pub project_root: Option<String>,
    pub protection_reason: Option<String>,
    pub metadata_notes: Vec<String>,
}

/// Persisted and customizable Deep Cleanup configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupConfig {
    pub stale_project_days: u32,
    pub project_roots: Vec<String>,
    pub auto_detect_project_roots: bool,
    pub scan_directories: Vec<String>,
    pub duplicate_min_bytes: u64,
    pub large_file_min_bytes: u64,
    pub large_file_inactive_days: u32,
    pub docker_unused_days: u32,
    pub xcode_derived_data_days: u32,
    pub enabled_categories: Vec<CleanupCategory>,
    pub ignored_paths: Vec<String>,
}

impl CleanupConfig {
    pub fn default_macos() -> Self {
        let mut scan_directories = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            let home_path = PathBuf::from(home);
            scan_directories.push(home_path.join("Documents").to_string_lossy().to_string());
            scan_directories.push(home_path.join("Downloads").to_string_lossy().to_string());
        }

        Self {
            stale_project_days: 30,
            project_roots: Vec::new(),
            auto_detect_project_roots: true,
            scan_directories,
            duplicate_min_bytes: 1_048_576,      // 1 MB
            large_file_min_bytes: 524_288_000,   // 500 MB
            large_file_inactive_days: 90,
            docker_unused_days: 30,
            xcode_derived_data_days: 14,
            enabled_categories: CleanupCategory::all(),
            ignored_paths: Vec::new(),
        }
    }

    pub fn is_category_enabled(&self, category: CleanupCategory) -> bool {
        self.enabled_categories.contains(&category)
    }

    pub fn is_ignored(&self, path_or_id: &str) -> bool {
        let normalized = path_or_id.trim_end_matches('/');
        self.ignored_paths.iter().any(|ignored| {
            let ig = ignored.trim_end_matches('/');
            !ig.is_empty()
                && (normalized == ig
                    || (ig.starts_with('/') && normalized.starts_with(&format!("{ig}/"))))
        })
    }
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self::default_macos()
    }
}

/// Per-category rollup inside a `CleanupScanReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategorySummary {
    pub category: CleanupCategory,
    pub item_count: u32,
    pub reclaimable_bytes: u64,
    pub protected_count: u32,
    pub status_note: Option<String>,
}

/// Complete deep cleanup scan report returned to GUI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupScanReport {
    pub items: Vec<CleanupItem>,
    pub category_summaries: Vec<CategorySummary>,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub scanned_project_roots: Vec<String>,
    pub scanned_directories: Vec<String>,
    pub docker_runtime: Option<String>,
    pub docker_available: bool,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

/// Request passed back to Rust for executing CLI-backed cleanup actions (Docker / Ollama).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupActionRequest {
    pub item_id: String,
    pub action: CleanupActionKind,
    pub resource_id: String,
    pub target_path: String,
}

/// Execution outcome for one cleanup action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupActionOutcome {
    pub item_id: String,
    pub succeeded: bool,
    pub reclaimed_bytes: u64,
    pub message: String,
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

/// Pluggable analyzer interface for deep cleanup strategies.
#[async_trait]
pub trait CleanupAnalyzer: Send + Sync {
    fn category(&self) -> CleanupCategory;
    fn display_name(&self) -> &'static str;
    async fn analyze(&self, config: &CleanupConfig) -> Result<Vec<CleanupItem>, DomainError>;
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

    const PROTECTED_HOME_EXACT: &'static [&'static str] = &[
        "Library",
        "Documents",
        "Downloads",
        "Desktop",
        "Pictures",
        "Movies",
        "Music",
        "Public",
        "Applications",
    ];

    const PROTECTED_HOME_SUBTREES: &'static [&'static str] = &[
        ".ssh",
        ".gnupg",
        "Library/Keychains",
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

        for component in path.components() {
            match component {
                Component::ParentDir => {
                    return Err(DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: "parent directory traversal ('..') is not allowed".to_string(),
                    });
                }
                Component::Normal(name) if name == ".git" => {
                    return Err(DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: "git repository metadata (.git) is protected".to_string(),
                    });
                }
                _ => {}
            }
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
            let home_str = PathBuf::from(home)
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string();
            if normalized == home_str {
                return Err(DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: "user home directory cannot be removed".to_string(),
                });
            }

            for dir in Self::PROTECTED_HOME_EXACT {
                if normalized == format!("{home_str}/{dir}") {
                    return Err(DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: format!("top-level user directory (~/{dir}) cannot be removed"),
                    });
                }
            }

            for subtree in Self::PROTECTED_HOME_SUBTREES {
                let exact = format!("{home_str}/{subtree}");
                let prefix = format!("{exact}/");
                if normalized == exact || normalized.starts_with(&prefix) {
                    return Err(DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: format!("sensitive credential directory (~/{subtree}) is protected"),
                    });
                }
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
        assert!(guard.validate_removable(Path::new("/tmp/foo/../bar")).is_err());
        assert!(guard.validate_removable(Path::new("/Users/example/project/.git")).is_err());
        assert!(guard.validate_removable(Path::new("/Users/example/project/.git/objects")).is_err());
    }

    #[test]
    fn safety_guard_blocks_top_level_user_dirs_and_credentials() {
        let guard = MacOsSafetyGuard;
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            assert!(guard.validate_removable(&home).is_err());
            assert!(guard.validate_removable(&home.join("Documents")).is_err());
            assert!(guard.validate_removable(&home.join("Downloads")).is_err());
            assert!(guard.validate_removable(&home.join(".ssh")).is_err());
            assert!(guard.validate_removable(&home.join(".ssh/id_ed25519")).is_err());
            assert!(guard.validate_removable(&home.join("Library/Keychains/login.keychain-db")).is_err());
            // Specific files inside Downloads/Documents ARE allowed
            assert!(guard.validate_removable(&home.join("Downloads/old-installer.dmg")).is_ok());
            assert!(guard.validate_removable(&home.join("Documents/copy.pdf")).is_ok());
        }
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

    #[test]
    fn cleanup_config_ignore_matching_handles_subpaths() {
        let mut cfg = CleanupConfig::default_macos();
        cfg.ignored_paths.push("/Users/demo/Projects/keep-me/".to_string());
        assert!(cfg.is_ignored("/Users/demo/Projects/keep-me"));
        assert!(cfg.is_ignored("/Users/demo/Projects/keep-me/.venv"));
        assert!(!cfg.is_ignored("/Users/demo/Projects/keep-me-not/.venv"));
    }
}
