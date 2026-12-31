//! 深度清理核心服务编排、配置管理与命令行清理执行入口。

pub mod active_guard;
pub mod ai_agent_caches;
pub mod ai_caches;
pub mod binary_slimming;
mod binary_slimming_backup;
pub mod binary_slimming_exec;
mod binary_slimming_guard;
mod binary_slimming_lang;
#[cfg(test)]
mod binary_slimming_tests;
pub mod broken_launch_items;
pub mod broken_prefs;
pub mod config;
pub mod dev_caches;
pub mod docker;
pub mod downloads_clutter;
pub mod duplicates;
pub mod external_volumes;
pub mod installers;
pub mod ios_backups;
pub mod large_old_files;
pub mod mail_attachments;
#[cfg(test)]
mod mail_attachments_tests;
pub mod media_versions;
pub mod orphaned_leftovers;
mod report_prune;
mod scan_dispatch;
pub mod stale_projects;
pub mod system_app_caches;
mod system_cache_scan;
pub mod timemachine;
#[cfg(test)]
mod timemachine_tests;
pub mod trash_bins;
#[cfg(test)]
mod trash_bins_tests;
mod trash_fd;
pub mod xcode_apple;
mod xcode_simctl;

pub use report_prune::{prune_report_by_ids_and_paths, reconcile_grouped_items};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupScanReport, DomainError, MacOsSafetyGuard, SafetyGuard, ScanProgressEvent,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::active_guard::ActiveUsageSnapshot;
use crate::config::{
    load_default_config, resolve_project_roots, resolve_scan_directories, save_default_config,
};
use crate::scan_dispatch::{
    CATEGORY_SCAN_CONCURRENCY, SharedScanContext, is_scan_cancelled, run_category_scanner,
};

/// 统筹全部深度清理扫描器、配置持久化与命令行清理执行的顶层服务。
pub struct DeepCleanupService {
    guard: Arc<dyn SafetyGuard>,
    config: RwLock<CleanupConfig>,
    last_report: RwLock<Option<CleanupScanReport>>,
    persist_config: bool,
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
            persist_config: true,
        }
    }

    /// 构造完全隔离的内存态深度清理服务，不读写宿主机 `cleanup_config.json`。
    pub fn new_in_memory() -> Self {
        Self {
            guard: Arc::new(MacOsSafetyGuard),
            config: RwLock::new(CleanupConfig::default_macos()),
            last_report: RwLock::new(None),
            persist_config: false,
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
        if persist && self.persist_config {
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

    /// 从内存缓存的深度清理报告中移除指定已清理条目并重算汇总统计。
    pub fn prune_cached_items(&self, removed_ids: &HashSet<String>) -> Option<CleanupScanReport> {
        self.prune_cached_by_ids_and_paths(removed_ids, &HashSet::new())
    }

    /// 按条目标识或规范路径从内存缓存的深度清理报告中裁剪已移除项并维护重复分组不变量。
    pub fn prune_cached_by_ids_and_paths(
        &self,
        removed_ids: &HashSet<String>,
        removed_paths: &HashSet<String>,
    ) -> Option<CleanupScanReport> {
        if removed_ids.is_empty() && removed_paths.is_empty() {
            return None;
        }
        let mut slot = self.last_report.write().ok()?;
        let rebuilt = report_prune::prune_report_by_ids_and_paths(
            slot.as_ref()?,
            removed_ids,
            removed_paths,
        )?;
        *slot = Some(rebuilt.clone());
        Some(rebuilt)
    }

    /// 按配置并发调度全部已启用的深度清理分析器并更新深度清理缓存。
    pub async fn scan<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_internal(override_config, true, None, on_progress)
            .await
    }

    /// 按配置并附带协作取消标志并发调度全部已启用的深度清理分析器并更新深度清理缓存。
    pub async fn scan_with_cancel<F>(
        &self,
        override_config: Option<CleanupConfig>,
        cancel_flag: Option<Arc<AtomicBool>>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_internal(override_config, true, cancel_flag, on_progress)
            .await
    }

    /// 执行隔离只读深度清理扫描且不覆盖深度清理页已缓存的完整扫描报告。
    pub async fn scan_isolated<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_internal(override_config, false, None, on_progress)
            .await
    }

    /// 执行带协作取消标志的隔离只读深度清理扫描且不覆盖深度清理页缓存。
    pub async fn scan_isolated_with_cancel<F>(
        &self,
        override_config: Option<CleanupConfig>,
        cancel_flag: Option<Arc<AtomicBool>>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_internal(override_config, false, cancel_flag, on_progress)
            .await
    }

    /// 按配置以有界并发度调度深度清理分析器并在取消时及时回收任务与返回取消错误。
    async fn scan_internal<F>(
        &self,
        override_config: Option<CleanupConfig>,
        update_cache: bool,
        cancel_flag: Option<Arc<AtomicBool>>,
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

        if is_scan_cancelled(cancel_flag.as_ref()) {
            return Err(cleanup_cancelled_error());
        }

        let docker_discovery = probe_docker_context(&cfg).await;
        if is_scan_cancelled(cancel_flag.as_ref()) {
            return Err(cleanup_cancelled_error());
        }
        let active_guard = collect_active_guard(&cfg, docker_discovery.bind_mounts.clone()).await;
        let (mut category_notes, mut warnings) =
            build_initial_notes_and_warnings(&cfg, &project_roots, &docker_discovery);

        let shared_ctx = Arc::new(SharedScanContext {
            config: cfg,
            project_roots: project_roots.clone(),
            scan_dirs: scan_dirs.clone(),
            active_guard,
            docker_items: docker_discovery.items,
            cancel_flag: cancel_flag.clone(),
        });

        let all_items = self
            .collect_concurrent_category_results(
                enabled,
                shared_ctx,
                &mut category_notes,
                &mut warnings,
                &on_progress,
            )
            .await?;

        let report = report_prune::build_report(report_prune::ReportBuildInput {
            items: all_items,
            category_notes,
            project_roots,
            scan_dirs,
            docker_runtime: docker_discovery.runtime_name,
            docker_available: docker_discovery.available,
            warnings,
            duration_ms: started.elapsed().as_millis() as u64,
        });

        if update_cache && let Ok(mut slot) = self.last_report.write() {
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

    /// 按有界并发度执行各清理分类扫描任务、应用安全守卫并响应协作取消信号。
    async fn collect_concurrent_category_results<F>(
        &self,
        enabled: Vec<CleanupCategory>,
        shared_ctx: Arc<SharedScanContext>,
        category_notes: &mut HashMap<CleanupCategory, String>,
        warnings: &mut Vec<String>,
        on_progress: &F,
    ) -> Result<Vec<CleanupItem>, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let total_steps = (enabled.len() + 1) as u32;
        let cancel_flag = shared_ctx.cancel_flag.clone();
        let semaphore = Arc::new(Semaphore::new(CATEGORY_SCAN_CONCURRENCY));
        let mut join_set = JoinSet::new();
        for category in enabled {
            let ctx_clone = Arc::clone(&shared_ctx);
            let sem_clone = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let _permit = sem_clone.acquire_owned().await.ok();
                let outcome = run_category_scanner(category, ctx_clone).await;
                (category, outcome)
            });
        }

        let mut all_items: Vec<CleanupItem> = Vec::new();
        let mut completed_categories: u32 = 0;
        while let Some(joined) = join_set.join_next().await {
            if is_scan_cancelled(cancel_flag.as_ref()) {
                join_set.abort_all();
                return Err(cleanup_cancelled_error());
            }
            let Ok((category, mut outcome)) = joined else {
                continue;
            };
            self.filter_removable_items(&mut outcome.items);
            if let Some(note) = outcome.status_note {
                category_notes.entry(category).or_insert(note);
            }
            if !outcome.warnings.is_empty() {
                category_notes
                    .entry(category)
                    .or_insert_with(|| outcome.warnings[0].clone());
                warnings.extend(outcome.warnings);
            }
            all_items.append(&mut outcome.items);
            completed_categories = completed_categories.saturating_add(1);

            on_progress(ScanProgressEvent {
                stage: category.id().to_string(),
                message: format!("已完成 {}", category.display_name()),
                completed_steps: completed_categories.saturating_add(1).min(total_steps),
                total_steps,
                discovered_count: all_items.len() as u32,
            });
        }

        if is_scan_cancelled(cancel_flag.as_ref()) {
            return Err(cleanup_cancelled_error());
        }
        Ok(all_items)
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
            CleanupActionKind::XcodeUnavailableSimulatorsPrune => {
                xcode_apple::execute_unavailable_simulators_prune(request).await
            }
            CleanupActionKind::EmptyTrashVolume => {
                trash_bins::execute_empty_trash_volume(request).await
            }
            CleanupActionKind::TimeMachineThinSnapshots => {
                timemachine::execute_timemachine_action(request).await
            }
            CleanupActionKind::RemoveAppLanguages => {
                let preserved = self.config().preserved_languages;
                binary_slimming_exec::execute_remove_app_languages(request, &preserved).await
            }
            CleanupActionKind::ThinUniversalBinary => {
                binary_slimming_exec::execute_thin_universal_binary(request).await
            }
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

    /// 使用安全守卫过滤所有本地文件与瘦身移除类条目，并在过滤后维护分组主副本与非单元素不变量。
    fn filter_removable_items(&self, items: &mut Vec<CleanupItem>) {
        items.retain(|item| {
            if matches!(
                item.action,
                CleanupActionKind::MoveToTrash
                    | CleanupActionKind::RemoveAppLanguages
                    | CleanupActionKind::ThinUniversalBinary
            ) {
                self.guard
                    .validate_removable(Path::new(&item.target_path))
                    .is_ok()
            } else {
                true
            }
        });
        *items = report_prune::reconcile_grouped_items(std::mem::take(items));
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
        || cfg.is_category_enabled(CleanupCategory::OrphanedAppLeftovers)
        || cfg.is_category_enabled(CleanupCategory::SystemAndAppCaches)
        || cfg.is_category_enabled(CleanupCategory::AiModelsAndCaches);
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

/// 构造深度清理扫描被协作取消时返回的统一领域错误。
fn cleanup_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "cleanup".to_string(),
        message: "Deep cleanup scan cancelled".to_string(),
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
