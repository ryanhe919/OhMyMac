use std::path::PathBuf;

use async_trait::async_trait;
use omm_domain::{
    BinaryArchitecture, DomainError, InstallSource, MacOsSafetyGuard, SafetyGuard, SoftwareItem,
    SoftwareProvider,
};

/// Discovers macOS `.app` bundles from `/Applications` and `~/Applications`.
#[derive(Debug, Default)]
pub struct AppBundleProvider {
    roots: Vec<PathBuf>,
}

impl AppBundleProvider {
    pub fn default_macos() -> Self {
        let mut roots = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home).join("Applications"));
        }
        Self { roots }
    }

    pub fn with_roots(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }
}

#[async_trait]
impl SoftwareProvider for AppBundleProvider {
    fn id(&self) -> &'static str {
        "app_bundle"
    }

    fn display_name(&self) -> &'static str {
        "macOS Applications (.app)"
    }

    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        let roots = self.roots.clone();
        let bundles = tokio::task::spawn_blocking(move || omm_scanner::discover_app_bundles(&roots))
            .await
            .map_err(|err| DomainError::ProviderFailure {
                provider: self.id().to_string(),
                message: err.to_string(),
            })?;

        let guard = MacOsSafetyGuard;
        let items = bundles
            .into_iter()
            .map(|path| {
                let name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Unknown App")
                    .to_string();
                let is_app_store = path.join("Contents/_MASReceipt/receipt").exists();
                let is_protected = guard.validate_removable(&path).is_err();
                let path_str = path.to_string_lossy().to_string();

                SoftwareItem {
                    id: format!("app:{path_str}"),
                    name,
                    bundle_id: None, // Enriched via Info.plist in M1
                    version: None,   // Enriched via Info.plist in M1
                    source: if is_app_store {
                        InstallSource::AppStore
                    } else {
                        InstallSource::AppBundle
                    },
                    install_path: path_str,
                    architecture: BinaryArchitecture::Unknown, // Enriched via Mach-O parser in M1
                    disk_bytes: None,                          // Enriched via APFS size walker in M1
                    is_protected,
                }
            })
            .collect();

        Ok(items)
    }
}

/// Fast-path Homebrew metadata provider reading Cellar and Caskroom directories directly.
#[derive(Debug, Clone)]
pub struct HomebrewProvider {
    prefix: PathBuf,
}

impl HomebrewProvider {
    pub fn default_apple_silicon() -> Self {
        Self {
            prefix: PathBuf::from("/opt/homebrew"),
        }
    }

    pub fn with_prefix(prefix: PathBuf) -> Self {
        Self { prefix }
    }
}

#[async_trait]
impl SoftwareProvider for HomebrewProvider {
    fn id(&self) -> &'static str {
        "homebrew"
    }

    fn display_name(&self) -> &'static str {
        "Homebrew (Formula & Cask)"
    }

    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        let prefix = self.prefix.clone();
        let (formulae, casks) = tokio::task::spawn_blocking(move || {
            let cellar = omm_scanner::list_child_directories(&prefix.join("Cellar"));
            let caskroom = omm_scanner::list_child_directories(&prefix.join("Caskroom"));
            (cellar, caskroom)
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: self.id().to_string(),
            message: err.to_string(),
        })?;

        let mut items = Vec::with_capacity(formulae.len() + casks.len());

        for (name, path) in formulae {
            let latest_version = omm_scanner::list_child_directories(&path)
                .into_iter()
                .last()
                .map(|(ver, _)| ver);

            items.push(SoftwareItem {
                id: format!("brew:formula:{name}"),
                name,
                bundle_id: None,
                version: latest_version,
                source: InstallSource::HomebrewFormula,
                install_path: path.to_string_lossy().to_string(),
                architecture: BinaryArchitecture::AppleSilicon,
                disk_bytes: None,
                is_protected: false,
            });
        }

        for (name, path) in casks {
            let latest_version = omm_scanner::list_child_directories(&path)
                .into_iter()
                .last()
                .map(|(ver, _)| ver);

            items.push(SoftwareItem {
                id: format!("brew:cask:{name}"),
                name,
                bundle_id: None,
                version: latest_version,
                source: InstallSource::HomebrewCask,
                install_path: path.to_string_lossy().to_string(),
                architecture: BinaryArchitecture::Unknown,
                disk_bytes: None,
                is_protected: false,
            });
        }

        Ok(items)
    }
}
