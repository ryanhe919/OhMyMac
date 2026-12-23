use std::path::Path;
use std::sync::Arc;

use omm_domain::{
    BinaryArchitecture, CoreHealthInfo, DomainError, InstallSource, ScanProgressEvent,
    SoftwareItem,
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
}
