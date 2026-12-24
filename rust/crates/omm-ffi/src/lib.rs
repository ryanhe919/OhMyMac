use std::path::Path;
use std::sync::Arc;

use omm_domain::{
    BinaryArchitecture, CategorySummary, CleanupActionKind, CleanupActionOutcome,
    CleanupActionRequest, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    CleanupScanReport, CoreHealthInfo, DomainError, InstallSource, ScanProgressEvent, SoftwareItem,
};
use omm_engine::OhMyMacEngine;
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
    pub source: FfiInstallSource,
    pub install_path: String,
    pub architecture: FfiBinaryArchitecture,
    pub disk_bytes: Option<u64>,
    pub is_protected: bool,
}

impl From<SoftwareItem> for FfiSoftwareItem {
    fn from(value: SoftwareItem) -> Self {
        Self {
            id: value.id,
            name: value.name,
            bundle_id: value.bundle_id,
            version: value.version,
            source: value.source.into(),
            install_path: value.install_path,
            architecture: value.architecture.into(),
            disk_bytes: value.disk_bytes,
            is_protected: value.is_protected,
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

/// Callback interface implemented on the Swift side to stream real-time progress events.
#[uniffi::export(callback_interface)]
pub trait ScanProgressListener: Send + Sync {
    fn on_progress(&self, event: FfiScanProgressEvent);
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

    pub fn add_cleanup_ignored_path(&self, path_or_id: String) -> Result<FfiCleanupConfig, FfiError> {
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
}
