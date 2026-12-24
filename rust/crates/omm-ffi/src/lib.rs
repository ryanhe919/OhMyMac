use std::path::Path;
use std::sync::Arc;

use omm_domain::{
    AppCacheSummary, AppStorageBreakdown, ArtifactCategory, AssociatedArtifact, BinaryArchitecture,
    BrewOutdatedEntry, CategorySummary, CleanupActionKind, CleanupActionOutcome,
    CleanupActionRequest, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    CleanupScanReport, ConfidenceLevel, CoreHealthInfo, DomainError, GlobalSpaceReport,
    InstallSource, LaunchItemRecord, LaunchItemScope, MasOutdatedEntry, OperationLogEvent,
    OrphanLeftoverGroup, ScanProgressEvent, SoftwareItem, SudoPromptRequest,
};
use omm_engine::{OhMyMacEngine, SudoAskpassCallback};
use thiserror::Error;

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiInstallSource {
    AppBundle,
    AppStore,
    HomebrewCask,
    HomebrewFormula,
    System,
    Unknown,
}

impl From<InstallSource> for FfiInstallSource {
    fn from(value: InstallSource) -> Self {
        match value {
            InstallSource::AppBundle => Self::AppBundle,
            InstallSource::AppStore => Self::AppStore,
            InstallSource::HomebrewCask => Self::HomebrewCask,
            InstallSource::HomebrewFormula => Self::HomebrewFormula,
            InstallSource::System => Self::System,
            InstallSource::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBinaryArchitecture {
    AppleSilicon,
    Intel,
    Universal,
    ArchIndependent,
    Unknown,
}

impl From<BinaryArchitecture> for FfiBinaryArchitecture {
    fn from(value: BinaryArchitecture) -> Self {
        match value {
            BinaryArchitecture::AppleSilicon => Self::AppleSilicon,
            BinaryArchitecture::Intel => Self::Intel,
            BinaryArchitecture::Universal => Self::Universal,
            BinaryArchitecture::ArchIndependent => Self::ArchIndependent,
            BinaryArchitecture::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConfidenceLevel {
    Exact,
    Heuristic,
}

impl From<ConfidenceLevel> for FfiConfidenceLevel {
    fn from(value: ConfidenceLevel) -> Self {
        match value {
            ConfidenceLevel::Exact => Self::Exact,
            ConfidenceLevel::Heuristic => Self::Heuristic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiArtifactCategory {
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

impl From<ArtifactCategory> for FfiArtifactCategory {
    fn from(value: ArtifactCategory) -> Self {
        match value {
            ArtifactCategory::AppBinary => Self::AppBinary,
            ArtifactCategory::Cache => Self::Cache,
            ArtifactCategory::Logs => Self::Logs,
            ArtifactCategory::UserData => Self::UserData,
            ArtifactCategory::Preferences => Self::Preferences,
            ArtifactCategory::Container => Self::Container,
            ArtifactCategory::GroupContainer => Self::GroupContainer,
            ArtifactCategory::LaunchAgent => Self::LaunchAgent,
            ArtifactCategory::PrivilegedHelper => Self::PrivilegedHelper,
            ArtifactCategory::ShipItUpdater => Self::ShipItUpdater,
            ArtifactCategory::HomebrewCache => Self::HomebrewCache,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleanupCategory {
    StaleProjectArtifacts,
    DuplicateFiles,
    OldInstallers,
    DockerSlimming,
    DevToolCaches,
    XcodeAppleDev,
    AiModelsAndCaches,
    OrphanedAppLeftovers,
    LargeOldFiles,
    SystemAndAppCaches,
}

impl From<CleanupCategory> for FfiCleanupCategory {
    fn from(value: CleanupCategory) -> Self {
        match value {
            CleanupCategory::StaleProjectArtifacts => Self::StaleProjectArtifacts,
            CleanupCategory::DuplicateFiles => Self::DuplicateFiles,
            CleanupCategory::OldInstallers => Self::OldInstallers,
            CleanupCategory::DockerSlimming => Self::DockerSlimming,
            CleanupCategory::DevToolCaches => Self::DevToolCaches,
            CleanupCategory::XcodeAppleDev => Self::XcodeAppleDev,
            CleanupCategory::AiModelsAndCaches => Self::AiModelsAndCaches,
            CleanupCategory::OrphanedAppLeftovers => Self::OrphanedAppLeftovers,
            CleanupCategory::LargeOldFiles => Self::LargeOldFiles,
            CleanupCategory::SystemAndAppCaches => Self::SystemAndAppCaches,
        }
    }
}

impl From<FfiCleanupCategory> for CleanupCategory {
    fn from(value: FfiCleanupCategory) -> Self {
        match value {
            FfiCleanupCategory::StaleProjectArtifacts => Self::StaleProjectArtifacts,
            FfiCleanupCategory::DuplicateFiles => Self::DuplicateFiles,
            FfiCleanupCategory::OldInstallers => Self::OldInstallers,
            FfiCleanupCategory::DockerSlimming => Self::DockerSlimming,
            FfiCleanupCategory::DevToolCaches => Self::DevToolCaches,
            FfiCleanupCategory::XcodeAppleDev => Self::XcodeAppleDev,
            FfiCleanupCategory::AiModelsAndCaches => Self::AiModelsAndCaches,
            FfiCleanupCategory::OrphanedAppLeftovers => Self::OrphanedAppLeftovers,
            FfiCleanupCategory::LargeOldFiles => Self::LargeOldFiles,
            FfiCleanupCategory::SystemAndAppCaches => Self::SystemAndAppCaches,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleanupActionKind {
    MoveToTrash,
    DockerImageRemove,
    DockerVolumeRemove,
    DockerContainerRemove,
    DockerBuildCachePrune,
    OllamaModelRemove,
    AdvisoryOnly,
}

impl From<CleanupActionKind> for FfiCleanupActionKind {
    fn from(value: CleanupActionKind) -> Self {
        match value {
            CleanupActionKind::MoveToTrash => Self::MoveToTrash,
            CleanupActionKind::DockerImageRemove => Self::DockerImageRemove,
            CleanupActionKind::DockerVolumeRemove => Self::DockerVolumeRemove,
            CleanupActionKind::DockerContainerRemove => Self::DockerContainerRemove,
            CleanupActionKind::DockerBuildCachePrune => Self::DockerBuildCachePrune,
            CleanupActionKind::OllamaModelRemove => Self::OllamaModelRemove,
            CleanupActionKind::AdvisoryOnly => Self::AdvisoryOnly,
        }
    }
}

impl From<FfiCleanupActionKind> for CleanupActionKind {
    fn from(value: FfiCleanupActionKind) -> Self {
        match value {
            FfiCleanupActionKind::MoveToTrash => Self::MoveToTrash,
            FfiCleanupActionKind::DockerImageRemove => Self::DockerImageRemove,
            FfiCleanupActionKind::DockerVolumeRemove => Self::DockerVolumeRemove,
            FfiCleanupActionKind::DockerContainerRemove => Self::DockerContainerRemove,
            FfiCleanupActionKind::DockerBuildCachePrune => Self::DockerBuildCachePrune,
            FfiCleanupActionKind::OllamaModelRemove => Self::OllamaModelRemove,
            FfiCleanupActionKind::AdvisoryOnly => Self::AdvisoryOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleanupRiskLevel {
    Safe,
    ReviewRequired,
    Protected,
}

impl From<CleanupRiskLevel> for FfiCleanupRiskLevel {
    fn from(value: CleanupRiskLevel) -> Self {
        match value {
            CleanupRiskLevel::Safe => Self::Safe,
            CleanupRiskLevel::ReviewRequired => Self::ReviewRequired,
            CleanupRiskLevel::Protected => Self::Protected,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCoreHealthInfo {
    pub engine_version: String,
    pub rust_target: String,
    pub host_arch: String,
    pub registered_providers: Vec<String>,
    pub uptime_ms: u64,
}

impl From<CoreHealthInfo> for FfiCoreHealthInfo {
    fn from(value: CoreHealthInfo) -> Self {
        Self {
            engine_version: value.engine_version,
            rust_target: value.rust_target,
            host_arch: value.host_arch,
            registered_providers: value.registered_providers,
            uptime_ms: value.uptime_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSoftwareItem {
    pub id: String,
    pub name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub bundle_version: Option<String>,
    pub source: FfiInstallSource,
    pub install_path: String,
    pub resolved_path: Option<String>,
    pub architecture: FfiBinaryArchitecture,
    pub disk_bytes: Option<u64>,
    pub is_protected: bool,
    pub brew_token: Option<String>,
    pub brew_tap: Option<String>,
    pub installed_on_request: Option<bool>,
    pub is_pinned: bool,
    pub mas_app_id: Option<u64>,
    pub sparkle_feed_url: Option<String>,
    pub sparkle_public_ed_key: Option<String>,
    pub cask_zap_paths: Vec<String>,
    pub last_used_epoch: Option<u64>,
    pub app_group_ids: Vec<String>,
    pub requires_admin_upgrade: bool,
}

impl From<SoftwareItem> for FfiSoftwareItem {
    fn from(value: SoftwareItem) -> Self {
        Self {
            id: value.id,
            name: value.name,
            bundle_id: value.bundle_id,
            version: value.version,
            bundle_version: value.bundle_version,
            source: value.source.into(),
            install_path: value.install_path,
            resolved_path: value.resolved_path,
            architecture: value.architecture.into(),
            disk_bytes: value.disk_bytes,
            is_protected: value.is_protected,
            brew_token: value.brew_token,
            brew_tap: value.brew_tap,
            installed_on_request: value.installed_on_request,
            is_pinned: value.is_pinned,
            mas_app_id: value.mas_app_id,
            sparkle_feed_url: value.sparkle_feed_url,
            sparkle_public_ed_key: value.sparkle_public_ed_key,
            cask_zap_paths: value.cask_zap_paths,
            last_used_epoch: value.last_used_epoch,
            app_group_ids: value.app_group_ids,
            requires_admin_upgrade: value.requires_admin_upgrade,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAssociatedArtifact {
    pub id: String,
    pub path: String,
    pub display_name: String,
    pub size_bytes: Option<u64>,
    pub confidence: FfiConfidenceLevel,
    pub category: FfiArtifactCategory,
    pub reason: String,
    pub is_protected: bool,
    pub requires_admin: bool,
    pub safe_to_clean: bool,
}

impl From<AssociatedArtifact> for FfiAssociatedArtifact {
    fn from(value: AssociatedArtifact) -> Self {
        Self {
            id: value.id,
            path: value.path,
            display_name: value.display_name,
            size_bytes: value.size_bytes,
            confidence: value.confidence.into(),
            category: value.category.into(),
            reason: value.reason,
            is_protected: value.is_protected,
            requires_admin: value.requires_admin,
            safe_to_clean: value.safe_to_clean,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAppStorageBreakdown {
    pub app_id: String,
    pub binary_bytes: u64,
    pub cache_bytes: u64,
    pub user_data_bytes: u64,
    pub other_bytes: u64,
    pub artifacts: Vec<FfiAssociatedArtifact>,
    pub restricted_dir_count: u32,
}

impl From<AppStorageBreakdown> for FfiAppStorageBreakdown {
    fn from(value: AppStorageBreakdown) -> Self {
        Self {
            app_id: value.app_id,
            binary_bytes: value.binary_bytes,
            cache_bytes: value.cache_bytes,
            user_data_bytes: value.user_data_bytes,
            other_bytes: value.other_bytes,
            artifacts: value.artifacts.into_iter().map(Into::into).collect(),
            restricted_dir_count: value.restricted_dir_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAppCacheSummary {
    pub app_id: String,
    pub app_name: String,
    pub source: FfiInstallSource,
    pub install_path: String,
    pub is_protected: bool,
    pub cache_bytes: u64,
    pub artifact_count: u32,
    pub categories_summary: String,
    pub artifacts: Vec<FfiAssociatedArtifact>,
}

impl From<AppCacheSummary> for FfiAppCacheSummary {
    fn from(value: AppCacheSummary) -> Self {
        Self {
            app_id: value.app_id,
            app_name: value.app_name,
            source: value.source.into(),
            install_path: value.install_path,
            is_protected: value.is_protected,
            cache_bytes: value.cache_bytes,
            artifact_count: value.artifact_count,
            categories_summary: value.categories_summary,
            artifacts: value.artifacts.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOrphanLeftoverGroup {
    pub id: String,
    pub inferred_name: String,
    pub bundle_id: Option<String>,
    pub confidence: FfiConfidenceLevel,
    pub total_bytes: u64,
    pub artifacts: Vec<FfiAssociatedArtifact>,
}

impl From<OrphanLeftoverGroup> for FfiOrphanLeftoverGroup {
    fn from(value: OrphanLeftoverGroup) -> Self {
        Self {
            id: value.id,
            inferred_name: value.inferred_name,
            bundle_id: value.bundle_id,
            confidence: value.confidence.into(),
            total_bytes: value.total_bytes,
            artifacts: value.artifacts.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGlobalSpaceReport {
    pub total_cache_bytes: u64,
    pub total_orphan_bytes: u64,
    pub total_quick_clean_bytes: u64,
    pub app_cache_summaries: Vec<FfiAppCacheSummary>,
    pub orphan_groups: Vec<FfiOrphanLeftoverGroup>,
    pub quick_clean_items: Vec<FfiAssociatedArtifact>,
    pub restricted_dir_count: u32,
}

impl From<GlobalSpaceReport> for FfiGlobalSpaceReport {
    fn from(value: GlobalSpaceReport) -> Self {
        Self {
            total_cache_bytes: value.total_cache_bytes,
            total_orphan_bytes: value.total_orphan_bytes,
            total_quick_clean_bytes: value.total_quick_clean_bytes,
            app_cache_summaries: value
                .app_cache_summaries
                .into_iter()
                .map(Into::into)
                .collect(),
            orphan_groups: value.orphan_groups.into_iter().map(Into::into).collect(),
            quick_clean_items: value
                .quick_clean_items
                .into_iter()
                .map(Into::into)
                .collect(),
            restricted_dir_count: value.restricted_dir_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrewOutdatedEntry {
    pub token: String,
    pub is_cask: bool,
    pub installed_versions: Vec<String>,
    pub current_version: String,
    pub pinned: bool,
    pub installed_on_request: bool,
}

impl From<BrewOutdatedEntry> for FfiBrewOutdatedEntry {
    fn from(value: BrewOutdatedEntry) -> Self {
        Self {
            token: value.token,
            is_cask: value.is_cask,
            installed_versions: value.installed_versions,
            current_version: value.current_version,
            pinned: value.pinned,
            installed_on_request: value.installed_on_request,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMasOutdatedEntry {
    pub app_id: u64,
    pub name: String,
    pub installed_version: String,
    pub latest_version: String,
}

impl From<MasOutdatedEntry> for FfiMasOutdatedEntry {
    fn from(value: MasOutdatedEntry) -> Self {
        Self {
            app_id: value.app_id,
            name: value.name,
            installed_version: value.installed_version,
            latest_version: value.latest_version,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLaunchItemScope {
    UserAgent,
    GlobalAgent,
    GlobalDaemon,
    LoginItem,
}

impl From<LaunchItemScope> for FfiLaunchItemScope {
    fn from(value: LaunchItemScope) -> Self {
        match value {
            LaunchItemScope::UserAgent => Self::UserAgent,
            LaunchItemScope::GlobalAgent => Self::GlobalAgent,
            LaunchItemScope::GlobalDaemon => Self::GlobalDaemon,
            LaunchItemScope::LoginItem => Self::LoginItem,
        }
    }
}

impl From<FfiLaunchItemScope> for LaunchItemScope {
    fn from(value: FfiLaunchItemScope) -> Self {
        match value {
            FfiLaunchItemScope::UserAgent => Self::UserAgent,
            FfiLaunchItemScope::GlobalAgent => Self::GlobalAgent,
            FfiLaunchItemScope::GlobalDaemon => Self::GlobalDaemon,
            FfiLaunchItemScope::LoginItem => Self::LoginItem,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLaunchItemRecord {
    pub id: String,
    pub label: String,
    pub plist_path: String,
    pub scope: FfiLaunchItemScope,
    pub program: Option<String>,
    pub run_at_load: bool,
    pub keep_alive: bool,
    pub is_disabled: bool,
    pub is_loaded: bool,
    pub requires_admin: bool,
}

impl From<LaunchItemRecord> for FfiLaunchItemRecord {
    fn from(value: LaunchItemRecord) -> Self {
        Self {
            id: value.id,
            label: value.label,
            plist_path: value.plist_path,
            scope: value.scope.into(),
            program: value.program,
            run_at_load: value.run_at_load,
            keep_alive: value.keep_alive,
            is_disabled: value.is_disabled,
            is_loaded: value.is_loaded,
            requires_admin: value.requires_admin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiOperationLogEvent {
    pub operation_id: String,
    pub stream: String,
    pub line: String,
    pub progress: Option<f64>,
    pub is_finished: bool,
    pub succeeded: Option<bool>,
}

impl From<OperationLogEvent> for FfiOperationLogEvent {
    fn from(value: OperationLogEvent) -> Self {
        Self {
            operation_id: value.operation_id,
            stream: value.stream,
            line: value.line,
            progress: value.progress,
            is_finished: value.is_finished,
            succeeded: value.succeeded,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiScanProgressEvent {
    pub stage: String,
    pub message: String,
    pub completed_steps: u32,
    pub total_steps: u32,
    pub discovered_count: u32,
}

impl From<ScanProgressEvent> for FfiScanProgressEvent {
    fn from(value: ScanProgressEvent) -> Self {
        Self {
            stage: value.stage,
            message: value.message,
            completed_steps: value.completed_steps,
            total_steps: value.total_steps,
            discovered_count: value.discovered_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupItem {
    pub id: String,
    pub category: FfiCleanupCategory,
    pub subcategory: String,
    pub title: String,
    pub target_path: String,
    pub resource_id: String,
    pub size_bytes: u64,
    pub last_modified_epoch_secs: Option<i64>,
    pub inactive_days: Option<u32>,
    pub risk: FfiCleanupRiskLevel,
    pub action: FfiCleanupActionKind,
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

impl From<CleanupItem> for FfiCleanupItem {
    fn from(v: CleanupItem) -> Self {
        Self {
            id: v.id,
            category: v.category.into(),
            subcategory: v.subcategory,
            title: v.title,
            target_path: v.target_path,
            resource_id: v.resource_id,
            size_bytes: v.size_bytes,
            last_modified_epoch_secs: v.last_modified_epoch_secs,
            inactive_days: v.inactive_days,
            risk: v.risk.into(),
            action: v.action.into(),
            recommended_selected: v.recommended_selected,
            reason: v.reason,
            rebuild_hint: v.rebuild_hint,
            group_id: v.group_id,
            group_title: v.group_title,
            is_group_primary: v.is_group_primary,
            project_root: v.project_root,
            protection_reason: v.protection_reason,
            metadata_notes: v.metadata_notes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupConfig {
    pub stale_project_days: u32,
    pub project_roots: Vec<String>,
    pub auto_detect_project_roots: bool,
    pub scan_directories: Vec<String>,
    pub duplicate_min_bytes: u64,
    pub large_file_min_bytes: u64,
    pub large_file_inactive_days: u32,
    pub docker_unused_days: u32,
    pub xcode_derived_data_days: u32,
    pub enabled_categories: Vec<FfiCleanupCategory>,
    pub ignored_paths: Vec<String>,
}

impl From<CleanupConfig> for FfiCleanupConfig {
    fn from(v: CleanupConfig) -> Self {
        Self {
            stale_project_days: v.stale_project_days,
            project_roots: v.project_roots,
            auto_detect_project_roots: v.auto_detect_project_roots,
            scan_directories: v.scan_directories,
            duplicate_min_bytes: v.duplicate_min_bytes,
            large_file_min_bytes: v.large_file_min_bytes,
            large_file_inactive_days: v.large_file_inactive_days,
            docker_unused_days: v.docker_unused_days,
            xcode_derived_data_days: v.xcode_derived_data_days,
            enabled_categories: v.enabled_categories.into_iter().map(Into::into).collect(),
            ignored_paths: v.ignored_paths,
        }
    }
}

impl From<FfiCleanupConfig> for CleanupConfig {
    fn from(v: FfiCleanupConfig) -> Self {
        Self {
            stale_project_days: v.stale_project_days,
            project_roots: v.project_roots,
            auto_detect_project_roots: v.auto_detect_project_roots,
            scan_directories: v.scan_directories,
            duplicate_min_bytes: v.duplicate_min_bytes,
            large_file_min_bytes: v.large_file_min_bytes,
            large_file_inactive_days: v.large_file_inactive_days,
            docker_unused_days: v.docker_unused_days,
            xcode_derived_data_days: v.xcode_derived_data_days,
            enabled_categories: v.enabled_categories.into_iter().map(Into::into).collect(),
            ignored_paths: v.ignored_paths,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCategorySummary {
    pub category: FfiCleanupCategory,
    pub item_count: u32,
    pub reclaimable_bytes: u64,
    pub protected_count: u32,
    pub status_note: Option<String>,
}

impl From<CategorySummary> for FfiCategorySummary {
    fn from(v: CategorySummary) -> Self {
        Self {
            category: v.category.into(),
            item_count: v.item_count,
            reclaimable_bytes: v.reclaimable_bytes,
            protected_count: v.protected_count,
            status_note: v.status_note,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupScanReport {
    pub items: Vec<FfiCleanupItem>,
    pub category_summaries: Vec<FfiCategorySummary>,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub scanned_project_roots: Vec<String>,
    pub scanned_directories: Vec<String>,
    pub docker_runtime: Option<String>,
    pub docker_available: bool,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

impl From<CleanupScanReport> for FfiCleanupScanReport {
    fn from(v: CleanupScanReport) -> Self {
        Self {
            items: v.items.into_iter().map(Into::into).collect(),
            category_summaries: v.category_summaries.into_iter().map(Into::into).collect(),
            total_reclaimable_bytes: v.total_reclaimable_bytes,
            safe_reclaimable_bytes: v.safe_reclaimable_bytes,
            scanned_project_roots: v.scanned_project_roots,
            scanned_directories: v.scanned_directories,
            docker_runtime: v.docker_runtime,
            docker_available: v.docker_available,
            warnings: v.warnings,
            duration_ms: v.duration_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupActionRequest {
    pub item_id: String,
    pub action: FfiCleanupActionKind,
    pub resource_id: String,
    pub target_path: String,
}

impl From<FfiCleanupActionRequest> for CleanupActionRequest {
    fn from(v: FfiCleanupActionRequest) -> Self {
        Self {
            item_id: v.item_id,
            action: v.action.into(),
            resource_id: v.resource_id,
            target_path: v.target_path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupActionOutcome {
    pub item_id: String,
    pub succeeded: bool,
    pub reclaimed_bytes: u64,
    pub message: String,
}

impl From<CleanupActionOutcome> for FfiCleanupActionOutcome {
    fn from(v: CleanupActionOutcome) -> Self {
        Self {
            item_id: v.item_id,
            succeeded: v.succeeded,
            reclaimed_bytes: v.reclaimed_bytes,
            message: v.message,
        }
    }
}

#[derive(Debug, Error, uniffi::Error)]
pub enum FfiError {
    #[error("{message}")]
    ProtectedPath { message: String },
    #[error("{message}")]
    InvalidArgument { message: String },
    #[error("{message}")]
    OperationFailed { message: String },
}

impl From<DomainError> for FfiError {
    fn from(value: DomainError) -> Self {
        match value {
            DomainError::ProtectedPath { .. } => Self::ProtectedPath {
                message: value.to_string(),
            },
            DomainError::InvalidArgument(_) => Self::InvalidArgument {
                message: value.to_string(),
            },
            DomainError::Io { .. } | DomainError::ProviderFailure { .. } => Self::OperationFailed {
                message: value.to_string(),
            },
        }
    }
}

/// Callback interface implemented on the Swift side to stream real-time scan progress events.
#[uniffi::export(callback_interface)]
pub trait ScanProgressListener: Send + Sync {
    fn on_progress(&self, event: FfiScanProgressEvent);
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSudoPromptRequest {
    pub operation_id: String,
    pub prompt: String,
    pub attempt: u32,
}

impl From<SudoPromptRequest> for FfiSudoPromptRequest {
    fn from(value: SudoPromptRequest) -> Self {
        Self {
            operation_id: value.operation_id,
            prompt: value.prompt,
            attempt: value.attempt,
        }
    }
}

/// Callback interface implemented on the Swift side to stream real-time Homebrew task logs.
#[uniffi::export(callback_interface)]
pub trait OperationLogListener: Send + Sync {
    fn on_log(&self, event: FfiOperationLogEvent);
}

/// Callback interface implemented on the Swift side to supply administrator credentials on demand
/// via Homebrew's official `SUDO_ASKPASS` (`sudo -A`) bridge.
#[uniffi::export(callback_interface)]
pub trait SudoAskpassProvider: Send + Sync {
    fn request_password(&self, request: FfiSudoPromptRequest) -> Option<String>;
}

/// Stateful handle owned by the Swift host (`OhMyMacCore`).
#[derive(uniffi::Object)]
pub struct OhMyMacCoreHandle {
    engine: Arc<OhMyMacEngine>,
}

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            engine: Arc::new(OhMyMacEngine::new_default()),
        })
    }

    pub fn health(&self) -> FfiCoreHealthInfo {
        self.engine.health().into()
    }

    pub fn is_homebrew_installed(&self) -> bool {
        self.engine.is_homebrew_installed()
    }

    pub fn is_mas_installed(&self) -> bool {
        self.engine.is_mas_installed()
    }

    pub fn cached_software(&self) -> Vec<FfiSoftwareItem> {
        self.engine
            .cached_software()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub async fn scan_software(
        &self,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<Vec<FfiSoftwareItem>, FfiError> {
        let items = self
            .engine
            .scan_all(|event| {
                if let Some(ref cb) = listener {
                    cb.on_progress(event.into());
                }
            })
            .await?;

        Ok(items.into_iter().map(Into::into).collect())
    }

    pub fn validate_removable_path(&self, path: String) -> Result<bool, FfiError> {
        self.engine.validate_removable_path(Path::new(&path))?;
        Ok(true)
    }

    // MARK: - Deep Cleanup FFI

    pub fn cleanup_config(&self) -> FfiCleanupConfig {
        self.engine.cleanup_config().into()
    }

    pub fn save_cleanup_config(
        &self,
        config: FfiCleanupConfig,
    ) -> Result<FfiCleanupConfig, FfiError> {
        let saved = self.engine.save_cleanup_config(config.into())?;
        Ok(saved.into())
    }

    pub fn add_cleanup_ignored_path(
        &self,
        path_or_id: String,
    ) -> Result<FfiCleanupConfig, FfiError> {
        let saved = self.engine.add_cleanup_ignored_path(path_or_id)?;
        Ok(saved.into())
    }

    pub fn cached_cleanup_report(&self) -> Option<FfiCleanupScanReport> {
        self.engine.cached_cleanup_report().map(Into::into)
    }

    pub async fn scan_deep_cleanup(
        &self,
        config: Option<FfiCleanupConfig>,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiCleanupScanReport, FfiError> {
        let report = self
            .engine
            .scan_deep_cleanup(config.map(Into::into), |event| {
                if let Some(ref cb) = listener {
                    cb.on_progress(event.into());
                }
            })
            .await?;

        Ok(report.into())
    }

    pub async fn execute_cleanup_action(
        &self,
        request: FfiCleanupActionRequest,
    ) -> FfiCleanupActionOutcome {
        let domain_req: CleanupActionRequest = request.into();
        self.engine.execute_cleanup_action(&domain_req).await.into()
    }

    pub async fn inspect_app_storage(
        &self,
        app_id: String,
    ) -> Result<FfiAppStorageBreakdown, FfiError> {
        let breakdown = self.engine.inspect_app_storage(&app_id).await?;
        Ok(breakdown.into())
    }

    pub async fn inspect_app_launch_items(
        &self,
        app_id: String,
    ) -> Result<Vec<FfiLaunchItemRecord>, FfiError> {
        let items = self.engine.inspect_app_launch_items(&app_id).await?;
        Ok(items.into_iter().map(Into::into).collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn set_launch_item_enabled(
        &self,
        operation_id: String,
        label: String,
        plist_path: String,
        scope: FfiLaunchItemScope,
        enabled: bool,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let askpass_cb: Option<SudoAskpassCallback> = askpass.map(|provider| {
            let shared: Arc<dyn SudoAskpassProvider> = Arc::from(provider);
            let cb: SudoAskpassCallback = Arc::new(move |req| shared.request_password(req.into()));
            cb
        });
        let ok = self
            .engine
            .set_launch_item_enabled_with_askpass(
                operation_id,
                label,
                std::path::PathBuf::from(plist_path),
                scope.into(),
                enabled,
                move |event| {
                    if let Some(ref cb) = listener {
                        cb.on_log(event.into());
                    }
                },
                askpass_cb,
            )
            .await?;
        Ok(ok)
    }

    pub async fn reset_app_tcc_permission(
        &self,
        service: String,
        bundle_id: String,
    ) -> Result<bool, FfiError> {
        self.engine
            .reset_app_tcc_permission(&service, &bundle_id)
            .await?;
        Ok(true)
    }

    pub async fn clear_app_defaults_cache(&self, bundle_id: String) -> Result<bool, FfiError> {
        self.engine.clear_app_defaults_cache(&bundle_id).await?;
        Ok(true)
    }

    pub async fn scan_global_space(&self) -> Result<FfiGlobalSpaceReport, FfiError> {
        let report = self.engine.scan_global_space().await?;
        Ok(report.into())
    }

    pub async fn check_brew_outdated(
        &self,
        greedy: bool,
    ) -> Result<Vec<FfiBrewOutdatedEntry>, FfiError> {
        let entries = self.engine.check_brew_outdated(greedy).await?;
        Ok(entries.into_iter().map(Into::into).collect())
    }

    pub async fn check_mas_outdated(&self) -> Result<Vec<FfiMasOutdatedEntry>, FfiError> {
        let entries = self.engine.check_mas_outdated().await?;
        Ok(entries.into_iter().map(Into::into).collect())
    }

    pub async fn run_brew_pin(
        &self,
        token: String,
        is_cask: bool,
        pin: bool,
    ) -> Result<bool, FfiError> {
        self.engine.run_brew_pin(&token, is_cask, pin).await?;
        Ok(true)
    }

    pub async fn run_brew_cleanup_tokens(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        listener: Option<Box<dyn OperationLogListener>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let ok = self
            .engine
            .run_brew_cleanup_tokens(operation_id, tokens, move |event| {
                if let Some(ref cb) = listener {
                    cb.on_log(event.into());
                }
            })
            .await?;
        Ok(ok)
    }

    pub async fn run_mas_upgrade(
        &self,
        operation_id: String,
        app_ids: Vec<u64>,
        listener: Option<Box<dyn OperationLogListener>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let ok = self
            .engine
            .run_mas_command(operation_id, "upgrade", app_ids, move |event| {
                if let Some(ref cb) = listener {
                    cb.on_log(event.into());
                }
            })
            .await?;
        Ok(ok)
    }

    pub async fn run_mas_install(
        &self,
        operation_id: String,
        app_id: u64,
        listener: Option<Box<dyn OperationLogListener>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let ok = self
            .engine
            .run_mas_command(operation_id, "install", vec![app_id], move |event| {
                if let Some(ref cb) = listener {
                    cb.on_log(event.into());
                }
            })
            .await?;
        Ok(ok)
    }

    pub async fn run_brew_upgrade(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let askpass_cb: Option<SudoAskpassCallback> = askpass.map(|provider| {
            let shared: Arc<dyn SudoAskpassProvider> = Arc::from(provider);
            let cb: SudoAskpassCallback = Arc::new(move |req| shared.request_password(req.into()));
            cb
        });
        let ok = self
            .engine
            .run_brew_upgrade_with_askpass(
                operation_id,
                tokens,
                is_cask,
                move |event| {
                    if let Some(ref cb) = listener {
                        cb.on_log(event.into());
                    }
                },
                askpass_cb,
            )
            .await?;
        Ok(ok)
    }

    pub async fn run_brew_adopt_cask(
        &self,
        operation_id: String,
        token: String,
        appdir: Option<String>,
        force_overwrite: bool,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let askpass_cb: Option<SudoAskpassCallback> = askpass.map(|provider| {
            let shared: Arc<dyn SudoAskpassProvider> = Arc::from(provider);
            let cb: SudoAskpassCallback = Arc::new(move |req| shared.request_password(req.into()));
            cb
        });
        let ok = self
            .engine
            .run_brew_adopt_cask_with_askpass(
                operation_id,
                token,
                appdir.map(std::path::PathBuf::from),
                force_overwrite,
                move |event| {
                    if let Some(ref cb) = listener {
                        cb.on_log(event.into());
                    }
                },
                askpass_cb,
            )
            .await?;
        Ok(ok)
    }

    pub async fn run_brew_install(
        &self,
        operation_id: String,
        token: String,
        is_cask: bool,
        appdir: Option<String>,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let askpass_cb: Option<SudoAskpassCallback> = askpass.map(|provider| {
            let shared: Arc<dyn SudoAskpassProvider> = Arc::from(provider);
            let cb: SudoAskpassCallback = Arc::new(move |req| shared.request_password(req.into()));
            cb
        });
        let ok = self
            .engine
            .run_brew_install_with_askpass(
                operation_id,
                token,
                is_cask,
                appdir.map(std::path::PathBuf::from),
                move |event| {
                    if let Some(ref cb) = listener {
                        cb.on_log(event.into());
                    }
                },
                askpass_cb,
            )
            .await?;
        Ok(ok)
    }

    pub async fn run_pkg_installer(
        &self,
        operation_id: String,
        pkg_path: String,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
        let askpass_cb: Option<SudoAskpassCallback> = askpass.map(|provider| {
            let shared: Arc<dyn SudoAskpassProvider> = Arc::from(provider);
            let cb: SudoAskpassCallback = Arc::new(move |req| shared.request_password(req.into()));
            cb
        });
        let ok = self
            .engine
            .run_pkg_installer_with_askpass(
                operation_id,
                std::path::PathBuf::from(pkg_path),
                move |event| {
                    if let Some(ref cb) = listener {
                        cb.on_log(event.into());
                    }
                },
                askpass_cb,
            )
            .await?;
        Ok(ok)
    }

    pub fn cancel_operation(&self, operation_id: String) -> bool {
        self.engine.cancel_operation(&operation_id)
    }
}
