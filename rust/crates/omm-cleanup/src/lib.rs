//! 深度清理核心服务编排、配置管理与命令行清理执行入口。

pub mod active_guard;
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
pub mod duplicates;
pub mod installers;
pub mod ios_backups;
pub mod large_old_files;
pub mod mail_attachments;
#[cfg(test)]
mod mail_attachments_tests;
pub mod media_versions;
pub mod orphaned_leftovers;
mod report_prune;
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

use std::collections::{HashMap, HashSet};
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

/// 封装单个分类扫描任务返回的候选项、可选状态提示与非致命告警集合。
#[derive(Default)]
struct CategoryScanOutput {
    items: Vec<CleanupItem>,
    status_note: Option<String>,
    warnings: Vec<String>,
}

impl CategoryScanOutput {
    /// 构造仅包含清理候选项且无额外告警的分类扫描输出。
    fn from_items(items: Vec<CleanupItem>) -> Self {
        Self {
            items,
            status_note: None,
            warnings: Vec::new(),
        }
    }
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

    /// 从内存缓存的深度清理报告中移除指定已清理条目并重算汇总统计。
    pub fn prune_cached_items(&self, removed_ids: &HashSet<String>) -> Option<CleanupScanReport> {
        if removed_ids.is_empty() {
            return self.cached_report();
        }
        let mut slot = self.last_report.write().ok()?;
        let rebuilt = report_prune::prune_report_items(slot.as_ref()?, removed_ids)?;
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
        self.scan_internal(override_config, true, on_progress).await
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
        self.scan_internal(override_config, false, on_progress)
            .await
    }

    /// 按配置调度深度清理分析器并根据参数决定是否刷新服务级缓存。
    async fn scan_internal<F>(
        &self,
        override_config: Option<CleanupConfig>,
        update_cache: bool,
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
        let (mut category_notes, mut warnings) =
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

            let mut outcome = run_category_scanner(*category, &scan_ctx).await;
            self.filter_removable_items(&mut outcome.items);
            if let Some(note) = outcome.status_note {
                category_notes.entry(*category).or_insert(note);
            }
            if !outcome.warnings.is_empty() {
                category_notes
                    .entry(*category)
                    .or_insert_with(|| outcome.warnings[0].clone());
                warnings.extend(outcome.warnings);
            }
            all_items.append(&mut outcome.items);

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

    /// 使用安全守卫过滤所有本地文件与瘦身移除类条目，阻止不安全路径暴露给上层界面。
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
        || cfg.is_category_enabled(CleanupCategory::SystemAndAppCaches);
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
) -> CategoryScanOutput {
    let cfg = ctx.config.clone();
    match category {
        CleanupCategory::StaleProjectArtifacts => {
            let roots = ctx.project_roots.to_vec();
            let guard_snap = ctx.active_guard.clone();
            CategoryScanOutput::from_items(
                tokio::task::spawn_blocking(move || {
                    stale_projects::scan_stale_projects(&roots, &cfg, &guard_snap)
                })
                .await
                .unwrap_or_default(),
            )
        }
        CleanupCategory::DuplicateFiles => {
            let dirs = ctx.scan_dirs.to_vec();
            CategoryScanOutput::from_items(
                tokio::task::spawn_blocking(move || duplicates::scan_duplicate_files(&dirs, &cfg))
                    .await
                    .unwrap_or_default(),
            )
        }
        CleanupCategory::OldInstallers => {
            let dirs = ctx.scan_dirs.to_vec();
            CategoryScanOutput::from_items(
                tokio::task::spawn_blocking(move || installers::scan_old_installers(&dirs, &cfg))
                    .await
                    .unwrap_or_default(),
            )
        }
        CleanupCategory::DockerSlimming => {
            CategoryScanOutput::from_items(ctx.docker_items.to_vec())
        }
        CleanupCategory::DevToolCaches => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || dev_caches::scan_dev_tool_caches(&cfg))
                .await
                .unwrap_or_default(),
        ),
        CleanupCategory::XcodeAppleDev => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || xcode_apple::scan_xcode_apple_dev(&cfg))
                .await
                .unwrap_or_default(),
        ),
        CleanupCategory::AiModelsAndCaches => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || ai_caches::scan_ai_models_and_caches(&cfg))
                .await
                .unwrap_or_default(),
        ),
        CleanupCategory::OrphanedAppLeftovers => {
            let guard_snap = ctx.active_guard.clone();
            CategoryScanOutput::from_items(
                tokio::task::spawn_blocking(move || {
                    orphaned_leftovers::scan_orphaned_leftovers(&cfg, &guard_snap)
                })
                .await
                .unwrap_or_default(),
            )
        }
        CleanupCategory::LargeOldFiles => {
            let dirs = ctx.scan_dirs.to_vec();
            CategoryScanOutput::from_items(
                tokio::task::spawn_blocking(move || {
                    large_old_files::scan_large_old_files(&dirs, &cfg)
                })
                .await
                .unwrap_or_default(),
            )
        }
        CleanupCategory::SystemAndAppCaches => {
            let guard_snap = ctx.active_guard.clone();
            tokio::task::spawn_blocking(move || scan_all_system_junk(&cfg, &guard_snap))
                .await
                .unwrap_or_default()
        }
    }
}

/// 聚合系统与应用缓存、日志、邮件附件、废纸篓、快照、损坏偏好、启动项、iOS 备份与媒体缓存全量扫描。
fn scan_all_system_junk(
    cfg: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> CategoryScanOutput {
    let sys_out = system_app_caches::scan_system_and_app_caches_with_diagnostics(cfg, active_guard);
    let mut items = sys_out.items;
    let mut warnings = sys_out.warnings;
    items.extend(broken_prefs::scan_broken_preferences(cfg));
    items.extend(broken_launch_items::scan_broken_launch_items(cfg));

    let ios_out = ios_backups::scan_ios_backups_and_firmware(cfg);
    items.extend(ios_out.items);
    warnings.extend(ios_out.warnings);

    let media_out = media_versions::scan_media_and_versions(cfg);
    items.extend(media_out.items);
    warnings.extend(media_out.warnings);

    if cfg.enable_binary_slimming {
        let slim_out = binary_slimming::scan_binary_slimming(cfg, active_guard);
        items.extend(slim_out.items);
        warnings.extend(slim_out.warnings);
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    CategoryScanOutput {
        items,
        status_note: sys_out.status_note,
        warnings,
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
#[path = "lib_tests.rs"]
mod tests;
