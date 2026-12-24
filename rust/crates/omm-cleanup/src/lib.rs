//! 深度清理核心服务编排、配置管理与命令行清理执行入口。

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
use std::path::{Path, PathBuf};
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

/// 统筹全部深度清理扫描器、配置持久化与命令行清理执行的顶层服务。
pub struct DeepCleanupService {
    guard: Arc<dyn SafetyGuard>,
    config: RwLock<CleanupConfig>,
    last_report: RwLock<Option<CleanupScanReport>>,
}

/// 封装单个分类扫描执行时共享的配置、目录与环境上下文。
struct CategoryScanContext<'a> {
    config: &'a CleanupConfig,
    project_roots: &'a [PathBuf],
    scan_dirs: &'a [PathBuf],
    active_guard: &'a ActiveUsageSnapshot,
    docker_items: &'a [CleanupItem],
}

/// 封装汇总生成深度清理报告所需的全部输入数据。
struct ReportBuildInput {
    items: Vec<CleanupItem>,
    category_notes: HashMap<CleanupCategory, String>,
    project_roots: Vec<PathBuf>,
    scan_dirs: Vec<PathBuf>,
    docker_runtime: Option<String>,
    docker_available: bool,
    warnings: Vec<String>,
    duration_ms: u64,
}

impl Default for DeepCleanupService {
    /// 创建使用默认安全守卫和持久化配置的深度清理服务实例。
    fn default() -> Self {
        Self::new(Arc::new(MacOsSafetyGuard), load_default_config())
    }
}

impl DeepCleanupService {
    /// 使用指定的安全守卫与初始配置构造深度清理服务。
    pub fn new(guard: Arc<dyn SafetyGuard>, initial_config: CleanupConfig) -> Self {
        Self {
            guard,
            config: RwLock::new(initial_config),
            last_report: RwLock::new(None),
        }
    }

    /// 获取当前生效的深度清理配置副本。
    pub fn config(&self) -> CleanupConfig {
        self.config
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| CleanupConfig::default_macos())
    }

    /// 更新当前清理配置并按需持久化保存至本地配置文件。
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

    /// 将指定路径或资源标识加入忽略列表并按需持久化。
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

    /// 返回最近一次扫描缓存的深度清理报告。
    pub fn cached_report(&self) -> Option<CleanupScanReport> {
        self.last_report.read().ok().and_then(|r| r.clone())
    }

    /// 按配置并发调度全部已启用的深度清理分析器并实时回报扫描进度。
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
        let total_steps = (enabled.len() + 1) as u32;

        on_progress(ScanProgressEvent {
            stage: "init".to_string(),
            message: "正在检测活跃进程、常驻服务与 Docker 环境...".to_string(),
            completed_steps: 0,
            total_steps,
            discovered_count: 0,
        });

        let docker_discovery = probe_docker_context(&cfg).await;
        let active_guard = collect_active_guard(&cfg, docker_discovery.bind_mounts.clone()).await;
        let (category_notes, warnings) =
            build_initial_notes_and_warnings(&cfg, &project_roots, &docker_discovery);

        let scan_ctx = CategoryScanContext {
            config: &cfg,
            project_roots: &project_roots,
            scan_dirs: &scan_dirs,
            active_guard: &active_guard,
            docker_items: &docker_discovery.items,
        };
        let mut all_items: Vec<CleanupItem> = Vec::new();

        for (idx, category) in enabled.iter().enumerate() {
            let step_before = (idx + 1) as u32;
            on_progress(ScanProgressEvent {
                stage: category.id().to_string(),
                message: format!("正在扫描 {}...", category.display_name()),
                completed_steps: step_before,
                total_steps,
                discovered_count: all_items.len() as u32,
            });

            let mut discovered = run_category_scanner(*category, &scan_ctx).await;
            self.filter_removable_items(&mut discovered);
            all_items.append(&mut discovered);

            on_progress(ScanProgressEvent {
                stage: category.id().to_string(),
                message: format!("已完成 {}", category.display_name()),
                completed_steps: (idx + 2) as u32,
                total_steps,
                discovered_count: all_items.len() as u32,
            });
        }

        let report = build_report(ReportBuildInput {
            items: all_items,
            category_notes,
            project_roots,
            scan_dirs,
            docker_runtime: docker_discovery.runtime_name,
            docker_available: docker_discovery.available,
            warnings,
            duration_ms: started.elapsed().as_millis() as u64,
        });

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

    /// 执行基于命令行的清理动作，并对废纸篓类及只读项返回安全提示。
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

    /// 使用安全守卫过滤所有废纸篓移除类条目，阻止不安全路径暴露给上层界面。
    fn filter_removable_items(&self, items: &mut Vec<CleanupItem>) {
        items.retain(|item| {
            if item.action == CleanupActionKind::MoveToTrash {
                self.guard
                    .validate_removable(Path::new(&item.target_path))
                    .is_ok()
            } else {
                true
            }
        });
    }
}

/// 按当前启用分类决定是否探测 Docker 环境及扫描容器清理项。
async fn probe_docker_context(cfg: &CleanupConfig) -> docker::DockerDiscovery {
    let need_docker_probe = cfg.is_category_enabled(CleanupCategory::DockerSlimming)
        || cfg.is_category_enabled(CleanupCategory::StaleProjectArtifacts);

    if need_docker_probe {
        docker::scan_docker(
            cfg,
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
    }
}

/// 按当前启用分类按需采集系统活跃进程、常驻服务与容器挂载保护快照。
async fn collect_active_guard(
    cfg: &CleanupConfig,
    bind_mounts: Vec<(String, PathBuf)>,
) -> ActiveUsageSnapshot {
    let need_active_guard = cfg.is_category_enabled(CleanupCategory::StaleProjectArtifacts)
        || cfg.is_category_enabled(CleanupCategory::OrphanedAppLeftovers);
    if need_active_guard {
        tokio::task::spawn_blocking(move || ActiveUsageSnapshot::collect(bind_mounts))
            .await
            .unwrap_or_default()
    } else {
        ActiveUsageSnapshot::default()
    }
}

/// 根据前置环境探测结果构建分类状态说明与全局警告列表。
fn build_initial_notes_and_warnings(
    cfg: &CleanupConfig,
    project_roots: &[PathBuf],
    docker_discovery: &docker::DockerDiscovery,
) -> (HashMap<CleanupCategory, String>, Vec<String>) {
    let mut category_notes = HashMap::new();
    let mut warnings = Vec::new();

    if let Some(note) = docker_discovery.status_note.clone() {
        category_notes.insert(CleanupCategory::DockerSlimming, note);
    } else if let Some(ref rt) = docker_discovery.runtime_name {
        category_notes.insert(CleanupCategory::DockerSlimming, format!("已连接 {rt}"));
    }

    if cfg.is_category_enabled(CleanupCategory::StaleProjectArtifacts) && project_roots.is_empty() {
        let msg = "未自动发现常见代码目录，可在「扫描设置」中手动添加你的项目文件夹".to_string();
        category_notes.insert(CleanupCategory::StaleProjectArtifacts, msg.clone());
        warnings.push(msg);
    }

    (category_notes, warnings)
}

/// 调度执行单个深度清理分类对应的扫描分析任务。
async fn run_category_scanner(
    category: CleanupCategory,
    ctx: &CategoryScanContext<'_>,
) -> Vec<CleanupItem> {
    let cfg = ctx.config.clone();
    match category {
        CleanupCategory::StaleProjectArtifacts => {
            let roots = ctx.project_roots.to_vec();
            let guard_snap = ctx.active_guard.clone();
            tokio::task::spawn_blocking(move || {
                stale_projects::scan_stale_projects(&roots, &cfg, &guard_snap)
            })
            .await
            .unwrap_or_default()
        }
        CleanupCategory::DuplicateFiles => {
            let dirs = ctx.scan_dirs.to_vec();
            tokio::task::spawn_blocking(move || duplicates::scan_duplicate_files(&dirs, &cfg))
                .await
                .unwrap_or_default()
        }
        CleanupCategory::OldInstallers => {
            let dirs = ctx.scan_dirs.to_vec();
            tokio::task::spawn_blocking(move || installers::scan_old_installers(&dirs, &cfg))
                .await
                .unwrap_or_default()
        }
        CleanupCategory::DockerSlimming => ctx.docker_items.to_vec(),
        CleanupCategory::DevToolCaches => {
            tokio::task::spawn_blocking(move || dev_caches::scan_dev_tool_caches(&cfg))
                .await
                .unwrap_or_default()
        }
        CleanupCategory::XcodeAppleDev => {
            tokio::task::spawn_blocking(move || xcode_apple::scan_xcode_apple_dev(&cfg))
                .await
                .unwrap_or_default()
        }
        CleanupCategory::AiModelsAndCaches => {
            tokio::task::spawn_blocking(move || ai_caches::scan_ai_models_and_caches(&cfg))
                .await
                .unwrap_or_default()
        }
        CleanupCategory::OrphanedAppLeftovers => {
            let guard_snap = ctx.active_guard.clone();
            tokio::task::spawn_blocking(move || {
                orphaned_leftovers::scan_orphaned_leftovers(&cfg, &guard_snap)
            })
            .await
            .unwrap_or_default()
        }
        CleanupCategory::LargeOldFiles => {
            let dirs = ctx.scan_dirs.to_vec();
            tokio::task::spawn_blocking(move || large_old_files::scan_large_old_files(&dirs, &cfg))
                .await
                .unwrap_or_default()
        }
        CleanupCategory::SystemAndAppCaches => {
            tokio::task::spawn_blocking(move || system_app_caches::scan_system_and_app_caches(&cfg))
                .await
                .unwrap_or_default()
        }
    }
}

/// 按分类汇总全部扫描结果并统计可回收与安全可回收空间总量。
fn build_report(input: ReportBuildInput) -> CleanupScanReport {
    let mut category_summaries = Vec::new();
    let mut total_reclaimable_bytes: u64 = 0;
    let mut safe_reclaimable_bytes: u64 = 0;

    for cat in CleanupCategory::all() {
        let mut count = 0u32;
        let mut reclaimable = 0u64;
        let mut protected = 0u32;

        for item in input.items.iter().filter(|i| i.category == cat) {
            count += 1;
            if item.risk == CleanupRiskLevel::Protected
                || item.action == CleanupActionKind::AdvisoryOnly
            {
                protected += 1;
                continue;
            }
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
            status_note: input.category_notes.get(&cat).cloned(),
        });
    }

    CleanupScanReport {
        items: input.items,
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        scanned_project_roots: input
            .project_roots
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        scanned_directories: input
            .scan_dirs
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        docker_runtime: input.docker_runtime,
        docker_available: input.docker_available,
        warnings: input.warnings,
        duration_ms: input.duration_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// 验证完整清理服务可扫描自定义目录并遵守主副本与安全守卫约束。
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
        assert!(report.total_reclaimable_bytes > 0);
        assert!(report.safe_reclaimable_bytes > 0);
    }

    /// 验证开发者缓存、模型缓存、Xcode、残留应用、大文件及应用缓存各扫描模块协同正常。
    #[test]
    fn scans_dev_caches_ai_caches_xcode_orphans_and_large_old_files() {
        use std::time::{Duration, SystemTime};
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();

        let uv_cache = home.join(".cache/uv");
        fs::create_dir_all(&uv_cache).unwrap();
        fs::write(uv_cache.join("wheel.bin"), vec![1u8; 8192]).unwrap();

        let derived =
            home.join("Library/Developer/Xcode/DerivedData/MyApp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        fs::create_dir_all(&derived).unwrap();
        fs::write(derived.join("build.dat"), vec![2u8; 8192]).unwrap();

        let hf_model = home.join(".cache/huggingface/hub/models--Qwen--Qwen2.5-7B");
        fs::create_dir_all(&hf_model).unwrap();
        fs::write(hf_model.join("model.safetensors"), vec![3u8; 8192]).unwrap();

        let orphan = home.join("Library/Application Support/GhostOldApp");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("data.db"), vec![4u8; 8192]).unwrap();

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
