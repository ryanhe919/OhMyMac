//! 深度清理各分类扫描器的有界并发调度、协作取消传递与系统垃圾聚合执行模块。

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{CleanupCategory, CleanupConfig, CleanupItem, DuplicateRetentionPolicy};

use crate::active_guard::ActiveUsageSnapshot;
use crate::{
    ai_caches, binary_slimming, broken_launch_items, broken_prefs, dev_caches, duplicates,
    installers, ios_backups, large_old_files, media_versions, orphaned_leftovers, stale_projects,
    system_app_caches, xcode_apple,
};

pub(crate) const CATEGORY_SCAN_CONCURRENCY: usize = 4; // 深度清理独立分类并发扫描的有界任务上限

/// 封装跨分类并发任务共享的配置、路径、保护快照、Docker 条目与协作取消标志。
pub(crate) struct SharedScanContext {
    pub(crate) config: CleanupConfig,
    pub(crate) project_roots: Vec<PathBuf>,
    pub(crate) scan_dirs: Vec<PathBuf>,
    pub(crate) active_guard: ActiveUsageSnapshot,
    pub(crate) docker_items: Vec<CleanupItem>,
    pub(crate) cancel_flag: Option<Arc<AtomicBool>>,
}

/// 封装单个分类扫描任务返回的候选项、可选状态提示与非致命告警集合。
#[derive(Default)]
pub(crate) struct CategoryScanOutput {
    pub(crate) items: Vec<CleanupItem>,
    pub(crate) status_note: Option<String>,
    pub(crate) warnings: Vec<String>,
}

impl CategoryScanOutput {
    /// 构造仅包含清理候选项且无额外告警的分类扫描输出。
    pub(crate) fn from_items(items: Vec<CleanupItem>) -> Self {
        Self {
            items,
            status_note: None,
            warnings: Vec::new(),
        }
    }
}

/// 检查可选协作取消标志是否已被置位。
pub(crate) fn is_scan_cancelled(cancel_flag: Option<&Arc<AtomicBool>>) -> bool {
    cancel_flag.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// 调度执行单个深度清理分类对应的扫描分析任务并将协作取消标志下沉至重型扫描器。
pub(crate) async fn run_category_scanner(
    category: CleanupCategory,
    ctx: Arc<SharedScanContext>,
) -> CategoryScanOutput {
    if is_scan_cancelled(ctx.cancel_flag.as_ref()) {
        return CategoryScanOutput::default();
    }
    match category {
        CleanupCategory::StaleProjectArtifacts => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || {
                stale_projects::scan_stale_projects_with_cancel(
                    &ctx.project_roots,
                    &ctx.config,
                    &ctx.active_guard,
                    ctx.cancel_flag.as_deref(),
                )
            })
            .await
            .unwrap_or_default(),
        ),
        CleanupCategory::DuplicateFiles => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || {
                duplicates::scan_duplicate_files_with_policy_and_cancel(
                    &ctx.scan_dirs,
                    &ctx.config,
                    DuplicateRetentionPolicy::PreferDocuments,
                    ctx.cancel_flag.as_deref(),
                )
            })
            .await
            .unwrap_or_default(),
        ),
        CleanupCategory::OldInstallers => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || {
                installers::scan_old_installers(&ctx.scan_dirs, &ctx.config)
            })
            .await
            .unwrap_or_default(),
        ),
        CleanupCategory::DockerSlimming => CategoryScanOutput::from_items(ctx.docker_items.clone()),
        CleanupCategory::DevToolCaches => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || dev_caches::scan_dev_tool_caches(&ctx.config))
                .await
                .unwrap_or_default(),
        ),
        CleanupCategory::XcodeAppleDev => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || xcode_apple::scan_xcode_apple_dev(&ctx.config))
                .await
                .unwrap_or_default(),
        ),
        CleanupCategory::AiModelsAndCaches => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || {
                ai_caches::scan_ai_models_and_caches_with_guard(&ctx.config, &ctx.active_guard)
            })
            .await
            .unwrap_or_default(),
        ),
        CleanupCategory::OrphanedAppLeftovers => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || {
                orphaned_leftovers::scan_orphaned_leftovers(&ctx.config, &ctx.active_guard)
            })
            .await
            .unwrap_or_default(),
        ),
        CleanupCategory::LargeOldFiles => CategoryScanOutput::from_items(
            tokio::task::spawn_blocking(move || {
                large_old_files::scan_large_old_files_with_thresholds_and_cancel(
                    &ctx.scan_dirs,
                    &ctx.config,
                    ctx.config.large_file_min_bytes,
                    ctx.config.large_file_inactive_days,
                    ctx.cancel_flag.as_deref(),
                )
            })
            .await
            .unwrap_or_default(),
        ),
        CleanupCategory::SystemAndAppCaches => tokio::task::spawn_blocking(move || {
            scan_all_system_junk(&ctx.config, &ctx.active_guard, ctx.cancel_flag.as_deref())
        })
        .await
        .unwrap_or_default(),
    }
}

/// 聚合系统与应用缓存、日志、邮件附件、废纸篓、快照、损坏偏好、启动项、iOS 备份与媒体缓存全量扫描。
fn scan_all_system_junk(
    cfg: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    cancel_flag: Option<&AtomicBool>,
) -> CategoryScanOutput {
    let cancelled = || cancel_flag.is_some_and(|flag| flag.load(Ordering::Relaxed));
    let sys_out = system_app_caches::scan_system_and_app_caches_with_diagnostics(cfg, active_guard);
    let mut items = sys_out.items;
    let mut warnings = sys_out.warnings;
    if cancelled() {
        return CategoryScanOutput::default();
    }
    items.extend(broken_prefs::scan_broken_preferences(cfg));
    items.extend(broken_launch_items::scan_broken_launch_items(cfg));
    if cancelled() {
        return CategoryScanOutput::default();
    }

    let ios_out = ios_backups::scan_ios_backups_and_firmware(cfg);
    items.extend(ios_out.items);
    warnings.extend(ios_out.warnings);

    let media_out = media_versions::scan_media_and_versions(cfg);
    items.extend(media_out.items);
    warnings.extend(media_out.warnings);

    if cfg.enable_binary_slimming && !cancelled() {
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
