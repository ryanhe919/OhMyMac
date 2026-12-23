use std::path::Path;
use std::sync::Arc;

use omm_domain::{AssociatedArtifact, DomainError, MacOsSafetyGuard, SafetyGuard, SoftwareItem};
use serde::{Deserialize, Serialize};

/// Planned set of files eligible to be moved to Trash by the Swift host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallPlan {
    pub target: SoftwareItem,
    pub artifacts: Vec<AssociatedArtifact>,
    pub skipped_protected_paths: Vec<String>,
}

/// Coordinates associated-file discovery and safety filtering (expanded in M2).
pub struct UninstallerService {
    guard: Arc<dyn SafetyGuard>,
}

impl Default for UninstallerService {
    fn default() -> Self {
        Self::new(Arc::new(MacOsSafetyGuard))
    }
}

impl UninstallerService {
    pub fn new(guard: Arc<dyn SafetyGuard>) -> Self {
        Self { guard }
    }

    pub fn validate_path(&self, path: &Path) -> Result<(), DomainError> {
        self.guard.validate_removable(path)
    }

    /// Builds a safe M0 skeleton plan; M2 will populate `~/Library` associated artifacts.
    pub fn build_plan(&self, target: SoftwareItem) -> Result<UninstallPlan, DomainError> {
        self.guard
            .validate_removable(Path::new(&target.install_path))?;

        Ok(UninstallPlan {
            target,
            artifacts: Vec::new(),
            skipped_protected_paths: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::{BinaryArchitecture, InstallSource};

    #[test]
    fn build_plan_rejects_system_app() {
        let service = UninstallerService::default();
        let safari = SoftwareItem {
            id: "app:/System/Applications/Safari.app".into(),
            name: "Safari".into(),
            bundle_id: Some("com.apple.Safari".into()),
            version: None,
            source: InstallSource::System,
            install_path: "/System/Applications/Safari.app".into(),
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: None,
            is_protected: true,
        };

        assert!(service.build_plan(safari).is_err());
    }
}
