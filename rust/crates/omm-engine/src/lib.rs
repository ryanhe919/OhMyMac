use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use omm_cleanup::DeepCleanupService;
use omm_domain::{
    CleanupActionOutcome, CleanupActionRequest, CleanupConfig, CleanupScanReport, CoreHealthInfo,
    DomainError, ScanProgressEvent, SoftwareItem, SoftwareProvider,
};
use omm_providers::{AppBundleProvider, HomebrewProvider};
use omm_storage::InMemorySoftwareStore;
use omm_uninstaller::UninstallerService;

/// Primary facade orchestrating providers, uninstaller safety rules, deep cleanup, and storage.
pub struct OhMyMacEngine {
    providers: Vec<Arc<dyn SoftwareProvider>>,
    uninstaller: UninstallerService,
    cleanup: DeepCleanupService,
    storage: InMemorySoftwareStore,
    started_at: Instant,
}

impl OhMyMacEngine {
    /// Creates an engine wired with default macOS providers and deep cleanup service.
    pub fn new_default() -> Self {
        let providers: Vec<Arc<dyn SoftwareProvider>> = vec![
            Arc::new(AppBundleProvider::default_macos()),
            Arc::new(HomebrewProvider::default_apple_silicon()),
        ];

        Self {
            providers,
            uninstaller: UninstallerService::default(),
            cleanup: DeepCleanupService::default(),
            storage: InMemorySoftwareStore::default(),
            started_at: Instant::now(),
        }
    }

    /// Creates an engine with custom providers (useful for tests and plugins).
    pub fn with_providers(providers: Vec<Arc<dyn SoftwareProvider>>) -> Self {
        Self {
            providers,
            uninstaller: UninstallerService::default(),
            cleanup: DeepCleanupService::default(),
            storage: InMemorySoftwareStore::default(),
            started_at: Instant::now(),
        }
    }

    pub fn health(&self) -> CoreHealthInfo {
        CoreHealthInfo {
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            rust_target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            host_arch: std::env::consts::ARCH.to_string(),
            registered_providers: self
                .providers
                .iter()
                .map(|provider| provider.id().to_string())
                .collect(),
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }

    pub fn cached_software(&self) -> Vec<SoftwareItem> {
        self.storage.list_all()
    }

    pub fn validate_removable_path(&self, path: &Path) -> Result<(), DomainError> {
        self.uninstaller.validate_path(path)
    }

    /// Runs all registered software providers sequentially/asynchronously while streaming progress.
    pub async fn scan_all<F>(&self, on_progress: F) -> Result<Vec<SoftwareItem>, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let total_steps = self.providers.len() as u32;
        let mut all_items = Vec::new();

        on_progress(ScanProgressEvent {
            stage: "starting".to_string(),
            message: format!("开始扫描，共 {} 个软件源...", total_steps),
            completed_steps: 0,
            total_steps,
            discovered_count: 0,
        });

        for (index, provider) in self.providers.iter().enumerate() {
            let step = (index + 1) as u32;
            on_progress(ScanProgressEvent {
                stage: provider.id().to_string(),
                message: format!("正在扫描 {}...", provider.display_name()),
                completed_steps: index as u32,
                total_steps,
                discovered_count: all_items.len() as u32,
            });

            let mut discovered = provider.scan().await?;
            all_items.append(&mut discovered);

            on_progress(ScanProgressEvent {
                stage: provider.id().to_string(),
                message: format!("已完成 {} 扫描", provider.display_name()),
                completed_steps: step,
                total_steps,
                discovered_count: all_items.len() as u32,
            });
        }

        all_items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        self.storage.replace_all(all_items.clone());

        on_progress(ScanProgressEvent {
            stage: "completed".to_string(),
            message: format!("扫描完成，共发现 {} 项软件", all_items.len()),
            completed_steps: total_steps,
            total_steps,
            discovered_count: all_items.len() as u32,
        });

        Ok(all_items)
    }

    // MARK: - Deep Cleanup Facade

    pub fn cleanup_config(&self) -> CleanupConfig {
        self.cleanup.config()
    }

    pub fn save_cleanup_config(&self, config: CleanupConfig) -> Result<CleanupConfig, DomainError> {
        self.cleanup.update_config(config, true)
    }

    pub fn add_cleanup_ignored_path(&self, path_or_id: String) -> Result<CleanupConfig, DomainError> {
        self.cleanup.add_ignored_path(path_or_id, true)
    }

    pub fn cached_cleanup_report(&self) -> Option<CleanupScanReport> {
        self.cleanup.cached_report()
    }

    pub async fn scan_deep_cleanup<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.cleanup.scan(override_config, on_progress).await
    }

    pub async fn execute_cleanup_action(
        &self,
        request: &CleanupActionRequest,
    ) -> CleanupActionOutcome {
        self.cleanup.execute_cli_action(request).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn engine_scans_with_progress_events() {
        let engine = OhMyMacEngine::with_providers(vec![Arc::new(
            AppBundleProvider::with_roots(vec![]),
        )]);
        let event_count = AtomicUsize::new(0);
        let items = engine
            .scan_all(|_| {
                event_count.fetch_add(1, Ordering::Relaxed);
            })
            .await
            .expect("scan should succeed");

        assert!(items.is_empty());
        assert!(event_count.load(Ordering::Relaxed) >= 3);
    }
}
