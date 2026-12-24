pub mod active_guard;
pub mod ai_caches;
pub mod config;
pub mod dev_caches;
pub mod docker;
pub mod duplicates;
pub mod installers;
pub mod large_old_files;
pub mod orphaned_leftovers;
pub mod stale_projects;
pub mod system_app_caches;
pub mod xcode_apple;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupActionOutcome, CleanupActionRequest,
    CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel, CleanupScanReport, DomainError,
    MacOsSafetyGuard, SafetyGuard, ScanProgressEvent,
};

use crate::active_guard::ActiveUsageSnapshot;
use crate::config::{
    load_default_config, resolve_project_roots, resolve_scan_directories, save_default_config,
};

/// Orchestrates all Deep Cleanup analyzers, configuration persistence, and CLI cleanup execution.
pub struct DeepCleanupService {
    guard: Arc<dyn SafetyGuard>,
    config: RwLock<CleanupConfig>,
    last_report: RwLock<Option<CleanupScanReport>>,
}

impl Default for DeepCleanupService {
    fn default() -> Self {
        Self::new(Arc::new(MacOsSafetyGuard), load_default_config())
    }
}

impl DeepCleanupService {
    pub fn new(guard: Arc<dyn SafetyGuard>, initial_config: CleanupConfig) -> Self {
        Self {
            guard,
            config: RwLock::new(initial_config),
            last_report: RwLock::new(None),
        }
    }

    pub fn config(&self) -> CleanupConfig {
        self.config
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| CleanupConfig::default_macos())
    }

    pub fn update_config(
        &self,
        next: CleanupConfig,
        persist: bool,
    ) -> Result<CleanupConfig, DomainError> {
        if persist {
            save_default_config(&next)?;
        }
        if let Ok(mut guard) = self.config.write() {
            *guard = next.clone();
        }
        Ok(next)
    }

    pub fn add_ignored_path(
        &self,
        path_or_id: String,
        persist: bool,
    ) -> Result<CleanupConfig, DomainError> {
        let mut cfg = self.config();
        let trimmed = path_or_id.trim().to_string();
        if !trimmed.is_empty() && !cfg.ignored_paths.contains(&trimmed) {
            cfg.ignored_paths.push(trimmed);
        }
        self.update_config(cfg, persist)
    }

    pub fn cached_report(&self) -> Option<CleanupScanReport> {
        self.last_report.read().ok().and_then(|r| r.clone())
    }

    /// Runs all enabled Deep Cleanup analyzers with real-time streaming progress updates.
    pub async fn scan<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let started = Instant::now();
        let cfg = override_config.unwrap_or_else(|| self.config());
        let project_roots = resolve_project_roots(&cfg);
        let scan_dirs = resolve_scan_directories(&cfg);

        let enabled: Vec<CleanupCategory> = CleanupCategory::all()
            .into_iter()
            .filter(|c| cfg.is_category_enabled(*c))
            .collect();
        let total_steps = (enabled.len() + 1) as u32; // +1 for active usage & docker runtime probe

        on_progress(ScanProgressEvent {
            stage: "init".to_string(),
            message: "正在检测活跃进程、常驻服务与 Docker 环境...".to_string(),
            completed_steps: 0,
            total_steps,
            discovered_count: 0,
        });

        let need_docker_probe = cfg.is_category_enabled(CleanupCategory::DockerSlimming)
            || cfg.is_category_enabled(CleanupCategory::StaleProjectArtifacts);

        let docker_discovery = if need_docker_probe {
            docker::scan_docker(
                &cfg,
                cfg.is_category_enabled(CleanupCategory::DockerSlimming),
            )
            .await
        } else {
            docker::DockerDiscovery {
                binary: None,
                available: false,
                runtime_name: None,
                status_note: None,
                bind_mounts: Vec::new(),
                items: Vec::new(),
            }
        };

        let need_active_guard = cfg.is_category_enabled(CleanupCategory::StaleProjectArtifacts)
            || cfg.is_category_enabled(CleanupCategory::OrphanedAppLeftovers);
        let bind_mounts = docker_discovery.bind_mounts.clone();
        let active_guard = if need_active_guard {
            tokio::task::spawn_blocking(move || ActiveUsageSnapshot::collect(bind_mounts))
                .await
                .unwrap_or_default()
        } else {
            ActiveUsageSnapshot::default()
        };

        let mut all_items: Vec<CleanupItem> = Vec::new();
        let mut category_notes: HashMap<CleanupCategory, String> = HashMap::new();
        let mut warnings: Vec<String> = Vec::new();

        if let Some(note) = docker_discovery.status_note.clone() {
            category_notes.insert(CleanupCategory::DockerSlimming, note);
        } else if let Some(ref rt) = docker_discovery.runtime_name {
            category_notes.insert(CleanupCategory::DockerSlimming, format!("已连接 {rt}"));
        }

        if cfg.is_category_enabled(CleanupCategory::StaleProjectArtifacts)
            && project_roots.is_empty()
        {
            let msg =
                "未自动发现常见代码目录，可在「扫描设置」中手动添加你的项目文件夹".to_string();
            category_notes.insert(CleanupCategory::StaleProjectArtifacts, msg.clone());
            warnings.push(msg);
        }

        for (idx, category) in enabled.iter().enumerate() {
            let step_before = (idx + 1) as u32;
            on_progress(ScanProgressEvent {
                stage: category.id().to_string(),
                message: format!("正在扫描 {}...", category.display_name()),
                completed_steps: step_before,
                total_steps,
                discovered_count: all_items.len() as u32,
            });

            let mut discovered = match category {
                CleanupCategory::StaleProjectArtifacts => {
                    let roots = project_roots.clone();
                    let c = cfg.clone();
                    let guard_snap = active_guard.clone();
                    tokio::task::spawn_blocking(move || {
                        stale_projects::scan_stale_projects(&roots, &c, &guard_snap)
                    })
                    .await
                    .unwrap_or_default()
                }
                CleanupCategory::DuplicateFiles => {
                    let dirs = scan_dirs.clone();
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || duplicates::scan_duplicate_files(&dirs, &c))
                        .await
                        .unwrap_or_default()
                }
                CleanupCategory::OldInstallers => {
                    let dirs = scan_dirs.clone();
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || installers::scan_old_installers(&dirs, &c))
                        .await
                        .unwrap_or_default()
                }
                CleanupCategory::DockerSlimming => docker_discovery.items.clone(),
                CleanupCategory::DevToolCaches => {
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || dev_caches::scan_dev_tool_caches(&c))
                        .await
                        .unwrap_or_default()
                }
                CleanupCategory::XcodeAppleDev => {
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || xcode_apple::scan_xcode_apple_dev(&c))
                        .await
                        .unwrap_or_default()
                }
                CleanupCategory::AiModelsAndCaches => {
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || ai_caches::scan_ai_models_and_caches(&c))
                        .await
                        .unwrap_or_default()
                }
                CleanupCategory::OrphanedAppLeftovers => {
                    let c = cfg.clone();
                    let guard_snap = active_guard.clone();
                    tokio::task::spawn_blocking(move || {
                        orphaned_leftovers::scan_orphaned_leftovers(&c, &guard_snap)
                    })
                    .await
                    .unwrap_or_default()
                }
                CleanupCategory::LargeOldFiles => {
                    let dirs = scan_dirs.clone();
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || {
                        large_old_files::scan_large_old_files(&dirs, &c)
                    })
                    .await
                    .unwrap_or_default()
                }
                CleanupCategory::SystemAndAppCaches => {
                    let c = cfg.clone();
                    tokio::task::spawn_blocking(move || {
                        system_app_caches::scan_system_and_app_caches(&c)
                    })
                    .await
                    .unwrap_or_default()
                }
            };

            // Enforce SafetyGuard on all MoveToTrash items before ever exposing them to UI
            discovered.retain(|item| {
                if item.action == CleanupActionKind::MoveToTrash {
                    self.guard
                        .validate_removable(Path::new(&item.target_path))
                        .is_ok()
                } else {
                    true
                }
            });

            all_items.append(&mut discovered);
            let completed_steps = (idx + 2) as u32;

            on_progress(ScanProgressEvent {
                stage: category.id().to_string(),
                message: format!("已完成 {}", category.display_name()),
                completed_steps,
                total_steps,
                discovered_count: all_items.len() as u32,
            });
        }

        let report = build_report(
            all_items,
            category_notes,
            project_roots,
            scan_dirs,
            docker_discovery.runtime_name,
            docker_discovery.available,
            warnings,
            started.elapsed().as_millis() as u64,
        );

        if let Ok(mut slot) = self.last_report.write() {
            *slot = Some(report.clone());
        }

        on_progress(ScanProgressEvent {
            stage: "completed".to_string(),
            message: format!("深度清理扫描完成，共发现 {} 项", report.items.len()),
            completed_steps: total_steps,
            total_steps,
            discovered_count: report.items.len() as u32,
        });

        Ok(report)
    }

    /// Executes a CLI-backed cleanup action (Docker or Ollama). Filesystem deletions are
    /// intentionally executed on the Swift host via `FileManager.trashItem` after `SafetyGuard` validation.
    pub async fn execute_cli_action(&self, request: &CleanupActionRequest) -> CleanupActionOutcome {
        match request.action {
            CleanupActionKind::DockerImageRemove
            | CleanupActionKind::DockerVolumeRemove
            | CleanupActionKind::DockerContainerRemove
            | CleanupActionKind::DockerBuildCachePrune => {
                docker::execute_docker_action(request).await
            }
            CleanupActionKind::OllamaModelRemove => ai_caches::execute_ollama_remove(request).await,
            CleanupActionKind::MoveToTrash => CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: false,
                reclaimed_bytes: 0,
                message: "文件类清理应通过 macOS 废纸篓（FileManager.trashItem）执行以保证可撤销"
                    .to_string(),
            },
            CleanupActionKind::AdvisoryOnly => CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: false,
                reclaimed_bytes: 0,
                message: "该条目为受保护项或只读提示，禁止自动删除".to_string(),
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    items: Vec<CleanupItem>,
    category_notes: HashMap<CleanupCategory, String>,
    project_roots: Vec<std::path::PathBuf>,
    scan_dirs: Vec<std::path::PathBuf>,
    docker_runtime: Option<String>,
    docker_available: bool,
    warnings: Vec<String>,
    duration_ms: u64,
) -> CleanupScanReport {
    let mut category_summaries = Vec::new();
    let mut total_reclaimable_bytes: u64 = 0;
    let mut safe_reclaimable_bytes: u64 = 0;

    for cat in CleanupCategory::all() {
        let mut count = 0u32;
        let mut reclaimable = 0u64;
        let mut protected = 0u32;

        for item in items.iter().filter(|i| i.category == cat) {
            count += 1;
            if item.risk == CleanupRiskLevel::Protected
                || item.action == CleanupActionKind::AdvisoryOnly
            {
                protected += 1;
                continue;
            }
            // Do not count the primary retained copy in duplicate / installer groups toward reclaimable space
            if item.is_group_primary {
                continue;
            }
            reclaimable = reclaimable.saturating_add(item.size_bytes);
            if item.recommended_selected {
                safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(item.size_bytes);
            }
        }

        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(reclaimable);

        category_summaries.push(CategorySummary {
            category: cat,
            item_count: count,
            reclaimable_bytes: reclaimable,
            protected_count: protected,
            status_note: category_notes.get(&cat).cloned(),
        });
    }

    CleanupScanReport {
        items,
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        scanned_project_roots: project_roots
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        scanned_directories: scan_dirs
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        docker_runtime,
        docker_available,
        warnings,
        duration_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn full_service_scans_custom_dirs_and_respects_safety_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let docs = root.join("Documents");
        let dl = root.join("Downloads");
        fs::create_dir_all(&docs).unwrap();
        fs::create_dir_all(&dl).unwrap();

        let payload = vec![9u8; 4096];
        fs::write(docs.join("spec.pdf"), &payload).unwrap();
        fs::write(dl.join("spec (1).pdf"), &payload).unwrap();
        fs::write(dl.join("MyApp-1.0.0.dmg"), vec![1u8; 4096]).unwrap();
        fs::write(dl.join("MyApp-1.2.0.dmg"), vec![2u8; 4096]).unwrap();

        let mut cfg = CleanupConfig::default_macos();
        cfg.auto_detect_project_roots = false;
        cfg.project_roots = vec![];
        cfg.scan_directories = vec![
            docs.to_string_lossy().to_string(),
            dl.to_string_lossy().to_string(),
        ];
        cfg.duplicate_min_bytes = 1024;
        cfg.enabled_categories = vec![
            CleanupCategory::DuplicateFiles,
            CleanupCategory::OldInstallers,
        ];

        let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), cfg.clone());
        let report = service.scan(Some(cfg), |_| {}).await.unwrap();

        assert!(
            report
                .items
                .iter()
                .any(|i| i.category == CleanupCategory::DuplicateFiles)
        );
        assert!(
            report
                .items
                .iter()
                .any(|i| i.category == CleanupCategory::OldInstallers)
        );
        // Primary copies must NOT be counted in total_reclaimable_bytes
        assert!(report.total_reclaimable_bytes > 0);
        assert!(report.safe_reclaimable_bytes > 0);
    }

    #[test]
    fn scans_dev_caches_ai_caches_xcode_orphans_and_large_old_files() {
        use std::time::{Duration, SystemTime};
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();

        // Dev cache: .cache/uv
        let uv_cache = home.join(".cache/uv");
        fs::create_dir_all(&uv_cache).unwrap();
        fs::write(uv_cache.join("wheel.bin"), vec![1u8; 8192]).unwrap();

        // Xcode DerivedData
        let derived =
            home.join("Library/Developer/Xcode/DerivedData/MyApp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        fs::create_dir_all(&derived).unwrap();
        fs::write(derived.join("build.dat"), vec![2u8; 8192]).unwrap();

        // AI cache: Hugging Face model
        let hf_model = home.join(".cache/huggingface/hub/models--Qwen--Qwen2.5-7B");
        fs::create_dir_all(&hf_model).unwrap();
        fs::write(hf_model.join("model.safetensors"), vec![3u8; 8192]).unwrap();

        // Orphaned leftover
        let orphan = home.join("Library/Application Support/GhostOldApp");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("data.db"), vec![4u8; 8192]).unwrap();

        // Large & old file
        let dl = home.join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        let old_iso = dl.join("ubuntu-old.iso");
        fs::write(&old_iso, vec![5u8; 8192]).unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(120 * 86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_iso)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        // Safe browser cache
        let chrome = home.join("Library/Caches/Google/Chrome");
        fs::create_dir_all(&chrome).unwrap();
        fs::write(chrome.join("cache.bin"), vec![6u8; 8192]).unwrap();

        let mut cfg = CleanupConfig::default_macos();
        cfg.large_file_min_bytes = 1024;
        cfg.large_file_inactive_days = 90;

        let dev_items = dev_caches::scan_dev_tool_caches_in(home, &cfg, 0);
        assert!(dev_items.iter().any(|i| i.title.contains("uv")));

        let xcode_items = xcode_apple::scan_xcode_apple_dev_in(home, &cfg, 0);
        assert!(xcode_items.iter().any(|i| i.title.contains("MyApp")));

        let ai_items = ai_caches::scan_ai_models_and_caches_in(home, &cfg, 0);
        let hf_item = ai_items
            .iter()
            .find(|i| i.title == "Qwen/Qwen2.5-7B")
            .expect("HF model formatted");
        assert_eq!(hf_item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(!hf_item.recommended_selected);

        let installed = orphaned_leftovers::InstalledSignatures::default();
        let orphan_items = orphaned_leftovers::scan_orphaned_leftovers_in(
            home,
            &installed,
            &cfg,
            &ActiveUsageSnapshot::default(),
            0,
        );
        assert!(orphan_items.iter().any(|i| i.title == "GhostOldApp"));

        let large_items = large_old_files::scan_large_old_files(&[dl], &cfg);
        assert!(large_items.iter().any(|i| i.title == "ubuntu-old.iso"));

        let sys_items = system_app_caches::scan_system_and_app_caches_in(home, &cfg, 0);
        assert!(sys_items.iter().any(|i| i.title.contains("Chrome")));
    }
}
