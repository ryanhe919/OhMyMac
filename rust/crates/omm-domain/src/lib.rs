use std::cmp::Ordering;
use std::os::unix::fs::MetadataExt;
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryArchitecture {
    AppleSilicon,
    Intel,
    Universal,
    ArchIndependent,
    #[default]
    Unknown,
}

/// Confidence tier for associated leftover files found by the uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    /// Directly matched via bundle identifier, App Group, Container ID, or Homebrew Cask zap list.
    Exact,
    /// Inferred via normalized application or vendor naming heuristics.
    Heuristic,
}

/// Functional category of an associated file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCategory {
    AppBinary,
    Cache,
    Logs,
    UserData,
    Preferences,
    Container,
    GroupContainer,
    LaunchAgent,
    PrivilegedHelper,
    ShipItUpdater,
    HomebrewCache,
}

impl ArtifactCategory {
    /// Whether removing items in this category is safe without losing user configuration/data.
    pub fn is_safe_cache(self) -> bool {
        matches!(
            self,
            Self::Cache | Self::Logs | Self::ShipItUpdater | Self::HomebrewCache
        )
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::AppBinary => "应用程序本体",
            Self::Cache => "应用缓存",
            Self::Logs => "运行日志",
            Self::UserData => "用户数据",
            Self::Preferences => "偏好设置",
            Self::Container => "沙盒容器",
            Self::GroupContainer => "共享容器",
            Self::LaunchAgent => "后台启动项",
            Self::PrivilegedHelper => "特权辅助工具",
            Self::ShipItUpdater => "更新暂存包 (ShipIt)",
            Self::HomebrewCache => "Homebrew 下载缓存",
        }
    }
}

/// Canonical model of any managed software entry on macOS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareItem {
    pub id: String,
    pub name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    /// Raw `CFBundleVersion` build identifier from `Info.plist` when present.
    pub bundle_version: Option<String>,
    pub source: InstallSource,
    pub install_path: String,
    pub resolved_path: Option<String>,
    pub architecture: BinaryArchitecture,
    /// Actual on-disk APFS bytes when computed.
    pub disk_bytes: Option<u64>,
    pub is_protected: bool,
    /// Homebrew Formula or Cask token when managed by Homebrew.
    pub brew_token: Option<String>,
    /// Homebrew tap name (e.g. `homebrew/core`, `homebrew/cask`, `oven-sh/bun`) when known.
    pub brew_tap: Option<String>,
    /// For Homebrew packages: true if installed explicitly by user, false if transitive dependency.
    pub installed_on_request: Option<bool>,
    /// True if this Homebrew package is pinned (`brew pin`).
    pub is_pinned: bool,
    /// Mac App Store numeric track / app ID when discovered via `mas list`.
    pub mas_app_id: Option<u64>,
    /// Sparkle Appcast feed URL discovered from `Info.plist` (`SUFeedURL`).
    pub sparkle_feed_url: Option<String>,
    /// Sparkle Ed25519 public key discovered from `Info.plist` (`SUPublicEDKey`).
    pub sparkle_public_ed_key: Option<String>,
    /// Official Homebrew Cask `zap` trash/delete paths parsed from `INSTALL_RECEIPT.json`.
    pub cask_zap_paths: Vec<String>,
    /// Unix timestamp (seconds) of last usage / modification.
    pub last_used_epoch: Option<u64>,
    /// App Group identifiers discovered from entitlements or metadata.
    pub app_group_ids: Vec<String>,
    /// True when a Homebrew Cask contains `.pkg`, `installer`, or `uninstall` artifacts that typically invoke `sudo`.
    pub requires_admin_upgrade: bool,
}

/// Associated leftover file or directory belonging to an application or global cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociatedArtifact {
    pub id: String,
    pub path: String,
    pub display_name: String,
    pub size_bytes: Option<u64>,
    pub confidence: ConfidenceLevel,
    pub category: ArtifactCategory,
    pub reason: String,
    pub is_protected: bool,
    pub requires_admin: bool,
    pub safe_to_clean: bool,
}

/// Categorized storage breakdown for a single application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStorageBreakdown {
    pub app_id: String,
    pub binary_bytes: u64,
    pub cache_bytes: u64,
    pub user_data_bytes: u64,
    pub other_bytes: u64,
    pub artifacts: Vec<AssociatedArtifact>,
    pub restricted_dir_count: u32,
}

/// Per-application summary of safely cleanable caches for the global Space Reclaim view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCacheSummary {
    pub app_id: String,
    pub app_name: String,
    pub source: InstallSource,
    pub install_path: String,
    pub is_protected: bool,
    pub cache_bytes: u64,
    pub artifact_count: u32,
    pub categories_summary: String,
    pub artifacts: Vec<AssociatedArtifact>,
}

/// Grouped orphan files left behind by an uninstalled application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanLeftoverGroup {
    pub id: String,
    pub inferred_name: String,
    pub bundle_id: Option<String>,
    pub confidence: ConfidenceLevel,
    pub total_bytes: u64,
    pub artifacts: Vec<AssociatedArtifact>,
}

/// Global space-reclaim snapshot combining app caches, ShipIt/Brew quick-clean caches, and orphans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSpaceReport {
    pub total_cache_bytes: u64,
    pub total_orphan_bytes: u64,
    pub total_quick_clean_bytes: u64,
    pub app_cache_summaries: Vec<AppCacheSummary>,
    pub orphan_groups: Vec<OrphanLeftoverGroup>,
    pub quick_clean_items: Vec<AssociatedArtifact>,
    pub restricted_dir_count: u32,
}

/// Outdated Homebrew Formula or Cask reported by `brew outdated --json=v2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrewOutdatedEntry {
    pub token: String,
    pub is_cask: bool,
    pub installed_versions: Vec<String>,
    pub current_version: String,
    pub pinned: bool,
    pub installed_on_request: bool,
}

/// Outdated Mac App Store entry reported by `mas outdated`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasOutdatedEntry {
    pub app_id: u64,
    pub name: String,
    pub installed_version: String,
    pub latest_version: String,
}

/// Scope of a macOS background launch item or login item associated with an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchItemScope {
    UserAgent,
    GlobalAgent,
    GlobalDaemon,
    LoginItem,
}

/// Parsed macOS LaunchAgent / LaunchDaemon / LoginItem associated with an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchItemRecord {
    pub id: String,
    pub label: String,
    pub plist_path: String,
    pub scope: LaunchItemScope,
    pub program: Option<String>,
    pub run_at_load: bool,
    pub keep_alive: bool,
    pub is_disabled: bool,
    pub is_loaded: bool,
    pub requires_admin: bool,
}

/// Streaming log event emitted while executing Homebrew upgrade/uninstall commands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationLogEvent {
    pub operation_id: String,
    pub stream: String,
    pub line: String,
    pub progress: Option<f64>,
    pub is_finished: bool,
    pub succeeded: Option<bool>,
}

/// Request sent over the private `SUDO_ASKPASS` bridge when `brew` invokes `sudo -A`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoPromptRequest {
    pub operation_id: String,
    pub prompt: String,
    pub attempt: u32,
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
            duplicate_min_bytes: 1_048_576,    // 1 MB
            large_file_min_bytes: 524_288_000, // 500 MB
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

/// Default macOS safety policy protecting SIP roots, Cryptex symlinks, system folders, and top-level user directories.
#[derive(Debug, Default, Clone)]
pub struct MacOsSafetyGuard;

impl MacOsSafetyGuard {
    const PROTECTED_EXACT: &'static [&'static str] = &[
        "/",
        "/applications",
        "/applications/utilities",
        "/library",
        "/library/application support",
        "/library/caches",
        "/library/launchagents",
        "/library/launchdaemons",
        "/library/preferences",
        "/library/privilegedhelpertools",
        "/system",
        "/system/applications",
        "/system/library",
        "/users",
        "/volumes",
        "/bin",
        "/sbin",
        "/usr",
        "/usr/local",
        "/etc",
        "/var",
        "/dev",
        "/private",
        "/private/etc",
        "/private/var",
        "/opt",
        "/opt/homebrew",
        "/opt/homebrew/bin",
        "/opt/homebrew/cellar",
        "/opt/homebrew/caskroom",
    ];

    const PROTECTED_PREFIXES: &'static [&'static str] = &[
        "/system/",
        "/bin/",
        "/sbin/",
        "/dev/",
        "/etc/",
        "/var/",
        "/private/etc/",
        "/private/var/db/",
        "/private/var/root/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/library/apple/",
        "/library/extensions/",
        "/library/application support/com.apple.tcc/",
        "/opt/homebrew/bin/",
    ];

    const PROTECTED_HOME_SUBDIRS: &'static [&'static str] = &[
        "",
        "applications",
        "desktop",
        "documents",
        "downloads",
        "pictures",
        "movies",
        "music",
        "public",
        "library",
        "library/application scripts",
        "library/application support",
        "library/caches",
        "library/containers",
        "library/cookies",
        "library/group containers",
        "library/httpstorages",
        "library/keychains",
        "library/launchagents",
        "library/logs",
        "library/preferences",
        "library/saved application state",
        "library/webkit",
        ".ssh",
        ".gnupg",
    ];

    const PROTECTED_HOME_PREFIXES: &'static [&'static str] =
        &["library/keychains/", ".ssh/", ".gnupg/"];

    fn lexical_normalize_lower(candidate: &Path) -> String {
        let raw = candidate.to_string_lossy();
        let mut collapsed = String::with_capacity(raw.len());
        let mut prev_slash = false;
        for ch in raw.chars() {
            if ch == '/' {
                if !prev_slash {
                    collapsed.push('/');
                }
                prev_slash = true;
            } else {
                collapsed.push(ch.to_ascii_lowercase());
                prev_slash = false;
            }
        }
        let trimmed = collapsed.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn check_normalized(&self, candidate: &Path) -> Result<(), DomainError> {
        let normalized = Self::lexical_normalize_lower(candidate);
        let with_slash = if normalized == "/" {
            "/".to_string()
        } else {
            format!("{normalized}/")
        };

        if Self::PROTECTED_EXACT.contains(&normalized.as_str()) {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "critical macOS root directory".to_string(),
            });
        }

        for prefix in Self::PROTECTED_PREFIXES {
            if normalized.starts_with(prefix) || with_slash.starts_with(prefix) {
                return Err(DomainError::ProtectedPath {
                    path: candidate.to_path_buf(),
                    reason: format!("protected macOS system prefix ({prefix})"),
                });
            }
        }

        if let Some(home) = std::env::var_os("HOME") {
            let home_norm = Self::lexical_normalize_lower(&PathBuf::from(home));
            for sub in Self::PROTECTED_HOME_SUBDIRS {
                let protected = if sub.is_empty() {
                    home_norm.clone()
                } else {
                    format!("{home_norm}/{sub}")
                };
                if normalized == protected {
                    return Err(DomainError::ProtectedPath {
                        path: candidate.to_path_buf(),
                        reason: "protected user root or top-level Library directory".to_string(),
                    });
                }
            }
            for sub_prefix in Self::PROTECTED_HOME_PREFIXES {
                let protected_prefix = format!("{home_norm}/{sub_prefix}");
                if normalized.starts_with(&protected_prefix)
                    || with_slash.starts_with(&protected_prefix)
                {
                    return Err(DomainError::ProtectedPath {
                        path: candidate.to_path_buf(),
                        reason: format!("protected sensitive user directory ({sub_prefix})"),
                    });
                }
            }
        }

        Ok(())
    }

    /// Detects whether removing `path` likely requires administrator (root) privileges.
    pub fn requires_admin(path: &Path) -> bool {
        let raw = path.to_string_lossy();
        if raw.starts_with("/Library/PrivilegedHelperTools/")
            || raw.starts_with("/Library/LaunchDaemons/")
            || raw.starts_with("/Library/Extensions/")
        {
            return true;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.uid() == 0
        {
            // Check if parent directory is writable by current user (e.g., `/Applications` often
            // allows admin group writes even when a bundle is root-owned, whereas `/Library/...` does not).
            if raw.starts_with("/Library/") {
                return true;
            }
        }
        false
    }

    /// Detects whether a path belongs to the currently executing OhMyMac `.app` bundle.
    fn is_self_bundle(candidate: &Path) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        for ancestor in exe.ancestors() {
            if ancestor
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
            {
                if candidate == ancestor || candidate.starts_with(ancestor) {
                    return true;
                }
                break;
            }
        }
        false
    }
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

        // Prevent `..` and `.` path traversal tricks (including trailing `/.` which Rust Path::components strips).
        if raw.split('/').any(|seg| seg == "." || seg == "..")
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "path traversal (. or ..) is not allowed".to_string(),
            });
        }

        // Protect Git repository metadata (`.git` directories and internals).
        if path
            .components()
            .any(|c| matches!(c, Component::Normal(name) if name == ".git"))
        {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "git repository metadata (.git) is protected".to_string(),
            });
        }

        self.check_normalized(path)?;

        if Self::is_self_bundle(path) {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "cannot remove running OhMyMac application bundle".to_string(),
            });
        }

        // Resolve symlinks (including broken symlinks via read_link & parent canonicalization)
        // so Cryptex/SIP system targets cannot bypass prefix checks.
        if let Ok(canonical) = std::fs::canonicalize(path) {
            if canonical != path {
                self.check_normalized(&canonical)
                    .map_err(|_| DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: format!(
                            "symlink resolves to protected macOS system path ({})",
                            canonical.display()
                        ),
                    })?;
                if Self::is_self_bundle(&canonical) {
                    return Err(DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: "symlink resolves to running OhMyMac application bundle"
                            .to_string(),
                    });
                }
            }
        } else if let Ok(link_target) = std::fs::read_link(path) {
            let resolved = if link_target.is_absolute() {
                link_target
            } else {
                path.parent().unwrap_or(Path::new("/")).join(link_target)
            };
            self.check_normalized(&resolved)
                .map_err(|_| DomainError::ProtectedPath {
                    path: path.to_path_buf(),
                    reason: format!(
                        "symlink points to protected macOS system path ({})",
                        resolved.display()
                    ),
                })?;
        } else if let (Some(parent), Some(leaf)) = (path.parent(), path.file_name())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
            let candidate = canon_parent.join(leaf);
            if candidate != path {
                self.check_normalized(&candidate)
                    .map_err(|_| DomainError::ProtectedPath {
                        path: path.to_path_buf(),
                        reason: format!(
                            "parent symlink resolves to protected path ({})",
                            candidate.display()
                        ),
                    })?;
            }
        }

        Ok(())
    }
}

/// Natural / semantic version comparison handling macOS & Homebrew formats:
/// - Structured comma-build separation (`2.0,47` < `2.0.1`, `2026.2.4,47` > `2026.2.2,46`)
/// - Homebrew revision suffix (`9.1_1` > `9.0.2_1`, `9.1_1` > `9.1`)
/// - Letter patch suffixes (`3.8a` > `3.8`, `1.1.1w` > `1.1.1`)
/// - Prerelease precedence (`1.0.0-dev` < `1.0.0-alpha` < `1.0.0-beta` < `1.0.0-rc` < `1.0.0`)
pub fn compare_versions(lhs: &str, rhs: &str) -> Ordering {
    let split_structured = |raw: &str| -> (String, Option<String>, Option<String>) {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        let (before_comma, build) = match trimmed.split_once(',') {
            Some((a, b)) => (a, Some(b.trim().to_string())),
            None => (trimmed, None),
        };
        let (main, rev) = match before_comma.split_once('_') {
            Some((a, r)) => (a.to_string(), Some(r.trim().to_string())),
            None => (before_comma.to_string(), None),
        };
        (main, rev, build)
    };

    let (a_main, a_rev, a_build) = split_structured(lhs);
    let (b_main, b_rev, b_build) = split_structured(rhs);

    let main_ord = compare_version_segment(&a_main, &b_main);
    if main_ord != Ordering::Equal {
        return main_ord;
    }

    let rev_ord = match (a_rev.as_deref(), b_rev.as_deref()) {
        (Some(x), Some(y)) => compare_version_segment(x, y),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    };
    if rev_ord != Ordering::Equal {
        return rev_ord;
    }

    match (a_build.as_deref(), b_build.as_deref()) {
        (Some(x), Some(y)) => compare_version_segment(x, y),
        (Some(_), None) | (None, Some(_)) | (None, None) => Ordering::Equal,
    }
}

fn prerelease_rank(label: &str) -> Option<u8> {
    match label {
        "dev" | "snapshot" | "nightly" | "canary" => Some(1),
        "alpha" | "a" if label.len() > 1 => Some(2),
        "beta" => Some(3),
        "pre" | "preview" | "eap" => Some(4),
        "rc" => Some(5),
        _ => None,
    }
}

fn compare_version_segment(lhs: &str, rhs: &str) -> Ordering {
    let parse_tokens = |s: &str| -> Vec<VersionToken> {
        let mut tokens = Vec::new();
        let mut buf = String::new();
        let mut is_num: Option<bool> = None;

        let flush = |buf: &mut String, is_num: Option<bool>, out: &mut Vec<VersionToken>| {
            if buf.is_empty() {
                return;
            }
            if is_num == Some(true) {
                if let Ok(n) = buf.parse::<u64>() {
                    out.push(VersionToken::Num(n));
                } else {
                    out.push(VersionToken::Text(buf.to_ascii_lowercase()));
                }
            } else {
                out.push(VersionToken::Text(buf.to_ascii_lowercase()));
            }
            buf.clear();
        };

        for ch in s.chars() {
            if ch.is_ascii_alphanumeric() {
                let digit = ch.is_ascii_digit();
                if is_num.is_some() && is_num != Some(digit) {
                    flush(&mut buf, is_num, &mut tokens);
                }
                is_num = Some(digit);
                buf.push(ch);
            } else {
                flush(&mut buf, is_num, &mut tokens);
                is_num = None;
            }
        }
        flush(&mut buf, is_num, &mut tokens);
        tokens
    };

    let a = parse_tokens(lhs);
    let b = parse_tokens(rhs);
    let max_len = a.len().max(b.len());

    for i in 0..max_len {
        let ta = a.get(i);
        let tb = b.get(i);
        let ord = match (ta, tb) {
            (Some(VersionToken::Num(x)), Some(VersionToken::Num(y))) => x.cmp(y),
            (Some(VersionToken::Num(x)), None) => {
                if *x == 0 {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            (None, Some(VersionToken::Num(y))) => {
                if *y == 0 {
                    Ordering::Equal
                } else {
                    Ordering::Less
                }
            }
            (Some(VersionToken::Text(x)), Some(VersionToken::Text(y))) => {
                match (prerelease_rank(x), prerelease_rank(y)) {
                    (Some(rx), Some(ry)) => rx.cmp(&ry),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => x.cmp(y),
                }
            }
            (Some(VersionToken::Num(_)), Some(VersionToken::Text(y))) => {
                if prerelease_rank(y).is_some() {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (Some(VersionToken::Text(x)), Some(VersionToken::Num(_))) => {
                if prerelease_rank(x).is_some() {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (Some(VersionToken::Text(x)), None) => {
                if prerelease_rank(x).is_some() {
                    Ordering::Less // prerelease < final
                } else {
                    Ordering::Greater // post-release patch letter e.g. 3.8a > 3.8
                }
            }
            (None, Some(VersionToken::Text(y))) => {
                if prerelease_rank(y).is_some() {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

#[derive(Debug, PartialEq, Eq)]
enum VersionToken {
    Num(u64),
    Text(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_guard_blocks_system_and_root_paths() {
        let guard = MacOsSafetyGuard;
        assert!(guard.validate_removable(Path::new("/")).is_err());
        assert!(
            guard
                .validate_removable(Path::new("/System/Applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new(
                    "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"
                ))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Applications"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Applications/../System/Applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("relative/path"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/tmp/foo/../bar"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/project/.git"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/project/.git/objects"))
                .is_err()
        );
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
            assert!(
                guard
                    .validate_removable(&home.join(".ssh/id_ed25519"))
                    .is_err()
            );
            assert!(
                guard
                    .validate_removable(&home.join("Library/Keychains/login.keychain-db"))
                    .is_err()
            );
            // Specific files inside Downloads/Documents ARE allowed
            assert!(
                guard
                    .validate_removable(&home.join("Downloads/old-installer.dmg"))
                    .is_ok()
            );
            assert!(
                guard
                    .validate_removable(&home.join("Documents/copy.pdf"))
                    .is_ok()
            );
        }
    }

    #[test]
    fn safety_guard_blocks_top_level_library_subdirs() {
        let guard = MacOsSafetyGuard;
        if let Some(home) = std::env::var_os("HOME") {
            let caches = PathBuf::from(&home).join("Library/Caches");
            assert!(guard.validate_removable(&caches).is_err());
            let app_support = PathBuf::from(&home).join("Library/Application Support");
            assert!(guard.validate_removable(&app_support).is_err());
        }
    }

    #[test]
    fn safety_guard_blocks_cryptex_safari_symlink_if_present() {
        let safari = Path::new("/Applications/Safari.app");
        if safari.exists() {
            let guard = MacOsSafetyGuard;
            assert!(
                guard.validate_removable(safari).is_err(),
                "/Applications/Safari.app resolves to Cryptex system volume and must be protected"
            );
        }
    }

    #[test]
    fn safety_guard_allows_specific_user_app_and_cache_paths() {
        let guard = MacOsSafetyGuard;
        assert!(
            guard
                .validate_removable(Path::new("/Applications/Example.app"))
                .is_ok()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Users/example/Library/Caches/com.example.app"))
                .is_ok()
        );
    }

    #[test]
    fn safety_guard_blocks_case_variants_and_double_slashes() {
        let guard = MacOsSafetyGuard;
        assert!(
            guard
                .validate_removable(Path::new("/system/applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("//System/Applications/Safari.app"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/APPLICATIONS"))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/Applications/."))
                .is_err()
        );
        assert!(
            guard
                .validate_removable(Path::new("/private/etc/hosts"))
                .is_err()
        );
        if let Some(home) = std::env::var_os("HOME") {
            let ssh = PathBuf::from(&home).join(".ssh/id_ed25519");
            assert!(guard.validate_removable(&ssh).is_err());
            let keychains = PathBuf::from(&home).join("Library/Keychains/login.keychain-db");
            assert!(guard.validate_removable(&keychains).is_err());
        }
    }

    #[test]
    fn version_comparison_handles_macos_and_brew_formats() {
        assert_eq!(compare_versions("3.7.10", "3.6.11"), Ordering::Greater);
        assert_eq!(
            compare_versions("2026.2.4,47", "2026.2.2,46"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("2.0,47", "2.0.1"), Ordering::Less);
        assert_eq!(compare_versions("3.8a", "3.8"), Ordering::Greater);
        assert_eq!(compare_versions("1.1.1w", "1.1.1"), Ordering::Greater);
        assert_eq!(compare_versions("9.1_1", "9.0.2_1"), Ordering::Greater);
        assert_eq!(compare_versions("9.1_1", "9.1"), Ordering::Greater);
        assert_eq!(compare_versions("1.99.0", "1.99"), Ordering::Equal);
        assert_eq!(compare_versions("16.2", "16.3"), Ordering::Less);
        assert_eq!(
            compare_versions("1.0.0-alpha.1", "1.0.0-beta.1"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.0-beta.1", "1.0.0-rc.1"),
            Ordering::Less
        );
        assert_eq!(compare_versions("1.0.0-rc.1", "1.0.0"), Ordering::Less);
    }

    #[test]
    fn cleanup_config_ignore_matching_handles_subpaths() {
        let mut cfg = CleanupConfig::default_macos();
        cfg.ignored_paths
            .push("/Users/demo/Projects/keep-me/".to_string());
        assert!(cfg.is_ignored("/Users/demo/Projects/keep-me"));
        assert!(cfg.is_ignored("/Users/demo/Projects/keep-me/.venv"));
        assert!(!cfg.is_ignored("/Users/demo/Projects/keep-me-not/.venv"));
    }
}
