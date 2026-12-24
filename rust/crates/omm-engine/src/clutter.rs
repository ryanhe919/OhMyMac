//! 编排个人杂乱文件四维扫描、跨标签主副本保护、路径去重汇总、作用域隔离忽略与异步取消守卫。

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use omm_cleanup::ai_agent_caches::{filter_safe_ai_items, is_protected_ai_user_data_path};
use omm_cleanup::{ai_caches, downloads_clutter, duplicates, external_volumes, large_old_files};
use omm_domain::{
    CleanupActionKind, CleanupConfig, CleanupItem, CleanupRiskLevel, ClutterScanReport,
    ClutterScanRequest, ClutterVolumeOption, DomainError, DownloadClutterItem, IgnoreRule,
    IgnoreScope, MacOsSafetyGuard, SafetyGuard, ScanProgressEvent,
};
use omm_scanner::now_epoch_secs;
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;

const CLUTTER_TOTAL_STEPS: u32 = 5; // 个人杂乱整理五阶段统一进度总步数

static CLUTTER_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 杂乱整理扫描任务编号单调递增计数器

/// 在作用域退出或异步任务被提前丢弃时自动注销取消令牌并中止取消桥接协程的守卫。
struct ClutterCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
    cancel_flag: Arc<AtomicBool>,
    bridge_task: JoinHandle<()>,
}

impl Drop for ClutterCancellationGuard<'_> {
    /// 触发底层扫描中断标记、中止监听协程并清理引擎取消表登记。
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bridge_task.abort();
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

/// 封装杂乱整理阻塞扫描阶段所需的全部不可变上下文参数。
struct ClutterBlockingContext {
    request: ClutterScanRequest,
    config: CleanupConfig,
    ignore_rules: Vec<IgnoreRule>,
    cancel_flag: Arc<AtomicBool>,
}

impl OhMyMacEngine {
    /// 返回当前已挂载可供杂乱整理扫描切换的本机外置磁盘卷列表。
    pub async fn list_clutter_volumes(&self) -> Vec<ClutterVolumeOption> {
        tokio::task::spawn_blocking(external_volumes::discover_external_volumes)
            .await
            .unwrap_or_default()
    }

    /// 异步执行个人杂乱文件四维扫描，支持实时取消竞速、跨标签主副本锁定与路径去重统计。
    pub async fn scan_clutter<F>(
        &self,
        request: ClutterScanRequest,
        on_progress: F,
    ) -> Result<ClutterScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        let op_id = request
            .operation_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(next_clutter_operation_id);
        let cancel_signal = self.register_cancellation(&op_id);
        let cancel_flag = Arc::new(AtomicBool::new(cancel_signal.is_cancelled()));
        let watcher_signal = Arc::clone(&cancel_signal);
        let watcher_flag = Arc::clone(&cancel_flag);
        let bridge_task = tokio::spawn(async move {
            watcher_signal.cancelled().await;
            watcher_flag.store(true, Ordering::SeqCst);
        });
        let _guard = ClutterCancellationGuard {
            engine: self,
            operation_id: op_id,
            cancel_flag: Arc::clone(&cancel_flag),
            bridge_task,
        };

        ensure_clutter_not_cancelled(&cancel_flag)?;
        let (effective_config, ignore_rules) = self.build_clutter_cleanup_config_and_rules();
        let ctx = ClutterBlockingContext {
            request,
            config: effective_config,
            ignore_rules,
            cancel_flag: Arc::clone(&cancel_flag),
        };
        let progress_cb: Arc<dyn Fn(ScanProgressEvent) + Send + Sync> = Arc::new(on_progress);
        let mut blocking_task =
            tokio::task::spawn_blocking(move || run_clutter_scan_blocking(ctx, progress_cb));

        tokio::select! {
            _ = cancel_signal.cancelled() => {
                cancel_flag.store(true, Ordering::SeqCst);
                Err(DomainError::ProviderFailure {
                    provider: "clutter".to_string(),
                    message: "clutter scan cancelled".to_string(),
                })
            }
            joined = &mut blocking_task => {
                joined.map_err(|err| DomainError::ProviderFailure {
                    provider: "clutter".to_string(),
                    message: err.to_string(),
                })?
            }
        }
    }

    /// 构建仅合并 Global 与 Clutter 作用域持久化忽略规则的独立配置，避免泄漏 Cleanup 专属忽略项。
    fn build_clutter_cleanup_config_and_rules(&self) -> (CleanupConfig, Vec<IgnoreRule>) {
        let mut config = CleanupConfig::default_macos();
        let base_cfg = self.cleanup.config();
        config.duplicate_min_bytes = base_cfg.duplicate_min_bytes;
        config.ignored_paths.clear();

        let rules: Vec<IgnoreRule> = self
            .persistent_store
            .list_ignore_rules(None)
            .unwrap_or_default()
            .into_iter()
            .filter(|rule| matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Clutter))
            .collect();

        let mut seen = BTreeSet::new();
        for rule in &rules {
            if seen.insert(rule.target.clone()) {
                config.ignored_paths.push(rule.target.clone());
            }
        }
        (config, rules)
    }
}

/// 在专用阻塞线程池中按阶段执行杂乱整理扫描并执行跨标签主副本保护与路径去重统计。
fn run_clutter_scan_blocking(
    ctx: ClutterBlockingContext,
    on_progress: Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
) -> Result<ClutterScanReport, DomainError> {
    let started = Instant::now();
    let guard = MacOsSafetyGuard;
    emit_clutter_progress(&on_progress, "init", "正在校验扫描目录与外置磁盘卷…", 0, 0);
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;

    let available_volumes = external_volumes::discover_external_volumes();
    let (scan_roots, is_custom_scope, mut warnings) =
        resolve_clutter_scan_roots(&ctx.request.scan_roots, &guard);

    let mut downloads =
        scan_downloads_stage(&ctx, &scan_roots, is_custom_scope, &guard, &on_progress)?;
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;

    let mut duplicates =
        scan_duplicates_stage(&ctx, &scan_roots, &guard, downloads.len(), &on_progress)?;
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;

    let mut large_old_files = scan_large_old_stage(
        &ctx,
        &scan_roots,
        &guard,
        downloads.len() + duplicates.len(),
        &on_progress,
    )?;
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;

    let mut ai_clutter = scan_ai_clutter_stage(
        &ctx,
        is_custom_scope,
        &guard,
        downloads.len() + duplicates.len() + large_old_files.len(),
        &on_progress,
    )?;
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;

    apply_ignore_rules_all(
        &ctx.ignore_rules,
        &mut downloads,
        &mut duplicates,
        &mut large_old_files,
        &mut ai_clutter,
    );
    enforce_cross_tab_primary_protection(&duplicates, &mut downloads, &mut large_old_files);

    if scan_roots.is_empty() && !ctx.request.scan_roots.is_empty() {
        warnings.push("指定的扫描目录均未通过安全校验或不存在，请重新选择目录".to_string());
    }

    let total_reclaimable_bytes =
        compute_clutter_reclaimable_bytes(&downloads, &duplicates, &large_old_files, &ai_clutter);
    let total_found =
        (downloads.len() + duplicates.len() + large_old_files.len() + ai_clutter.len()) as u32;

    emit_clutter_progress(
        &on_progress,
        "completed",
        &format!("杂乱整理扫描完成，共发现 {total_found} 项"),
        CLUTTER_TOTAL_STEPS,
        total_found,
    );

    Ok(ClutterScanReport {
        scanned_roots: scan_roots
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        available_volumes,
        downloads,
        duplicates,
        large_old_files,
        ai_clutter,
        total_reclaimable_bytes,
        warnings,
        duration_ms: started.elapsed().as_millis() as u64,
        scanned_at_epoch_secs: now_epoch_secs(),
    })
}

/// 解析并安全校验杂乱整理扫描根目录列表；为空时回退至默认用户文稿与下载目录。
fn resolve_clutter_scan_roots(
    requested: &[String],
    guard: &dyn SafetyGuard,
) -> (Vec<PathBuf>, bool, Vec<String>) {
    if requested.is_empty() {
        let mut defaults = Vec::new();
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            for sub in ["Downloads", "Documents", "Desktop"] {
                let candidate = home.join(sub);
                if candidate.is_dir() {
                    defaults.push(candidate);
                }
            }
        }
        return (defaults, false, Vec::new());
    }

    let mut validated = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = BTreeSet::new();

    for raw in requested {
        match external_volumes::validate_clutter_scan_root(raw, guard) {
            Ok(canon) => {
                if seen.insert(canon.clone()) {
                    validated.push(canon);
                }
            }
            Err(err) => warnings.push(format!("已跳过不安全或无效目录（{raw}）：{err}")),
        }
    }

    (validated, true, warnings)
}

/// 执行下载目录来源归类扫描阶段，自定义或外置卷范围绝不将普通业务文件夹列为下载项。
fn scan_downloads_stage(
    ctx: &ClutterBlockingContext,
    scan_roots: &[PathBuf],
    is_custom_scope: bool,
    guard: &dyn SafetyGuard,
    on_progress: &Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
) -> Result<Vec<DownloadClutterItem>, DomainError> {
    emit_clutter_progress(
        on_progress,
        "downloads",
        "正在归类下载目录来源与类型…",
        1,
        0,
    );
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;
    if !ctx.request.include_downloads {
        return Ok(Vec::new());
    }

    if is_custom_scope {
        let mut items = Vec::new();
        for root in scan_roots {
            ensure_clutter_not_cancelled(&ctx.cancel_flag)?;
            items.extend(
                downloads_clutter::scan_custom_root_downloads_in_with_cancel(
                    root,
                    &ctx.config,
                    guard,
                    Some(&ctx.cancel_flag),
                ),
            );
        }
        items.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.title.cmp(&b.title))
        });
        return Ok(items);
    }

    Ok(downloads_clutter::scan_downloads_clutter_with_cancel(
        &ctx.config,
        Some(&ctx.cancel_flag),
    ))
}

/// 执行重复文件三阶段摘要扫描并应用用户指定的保留策略与取消标记。
fn scan_duplicates_stage(
    ctx: &ClutterBlockingContext,
    scan_roots: &[PathBuf],
    guard: &dyn SafetyGuard,
    discovered_so_far: usize,
    on_progress: &Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
) -> Result<Vec<CleanupItem>, DomainError> {
    emit_clutter_progress(
        on_progress,
        "duplicates",
        "正在执行 BLAKE3 重复文件校验…",
        2,
        discovered_so_far as u32,
    );
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;
    if !ctx.request.include_duplicates || scan_roots.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = duplicates::scan_duplicate_files_with_policy_and_cancel(
        scan_roots,
        &ctx.config,
        ctx.request.duplicate_policy,
        Some(&ctx.cancel_flag),
    );
    retain_guard_verified_items(&mut items, guard);
    prune_singleton_duplicate_groups(&mut items);
    Ok(items)
}

/// 执行大旧文件多维阈值扫描阶段并响应取消标记。
fn scan_large_old_stage(
    ctx: &ClutterBlockingContext,
    scan_roots: &[PathBuf],
    guard: &dyn SafetyGuard,
    discovered_so_far: usize,
    on_progress: &Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
) -> Result<Vec<CleanupItem>, DomainError> {
    emit_clutter_progress(
        on_progress,
        "large_old",
        "正在筛选大体积与长期未修改文件…",
        3,
        discovered_so_far as u32,
    );
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;
    if !ctx.request.include_large_old || scan_roots.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = large_old_files::scan_large_old_files_with_thresholds_and_cancel(
        scan_roots,
        &ctx.config,
        ctx.request.large_file_min_bytes,
        ctx.request.large_file_min_days,
        Some(&ctx.cancel_flag),
    );
    retain_guard_verified_items(&mut items, guard);
    Ok(items)
}

/// 执行本地 AI 模型权重与 AI 编程工具严格可重建缓存扫描并二次过筛受保护路径。
fn scan_ai_clutter_stage(
    ctx: &ClutterBlockingContext,
    is_custom_scope: bool,
    guard: &dyn SafetyGuard,
    discovered_so_far: usize,
    on_progress: &Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
) -> Result<Vec<CleanupItem>, DomainError> {
    emit_clutter_progress(
        on_progress,
        "ai_clutter",
        "正在扫描本地 AI 模型与可重建编程缓存…",
        4,
        discovered_so_far as u32,
    );
    ensure_clutter_not_cancelled(&ctx.cancel_flag)?;
    if !ctx.request.include_ai_clutter || is_custom_scope {
        return Ok(Vec::new());
    }

    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    let mut items = filter_safe_ai_items(
        ai_caches::scan_ai_models_and_caches(&ctx.config),
        env_home.as_deref(),
    );
    retain_guard_verified_items(&mut items, guard);
    Ok(items)
}

/// 统一应用 Global 与 Clutter 作用域下的路径前缀与精确 ID 忽略规则。
fn apply_ignore_rules_all(
    rules: &[IgnoreRule],
    downloads: &mut Vec<DownloadClutterItem>,
    duplicates: &mut Vec<CleanupItem>,
    large_old_files: &mut Vec<CleanupItem>,
    ai_clutter: &mut Vec<CleanupItem>,
) {
    if rules.is_empty() {
        return;
    }
    downloads.retain(|item| !matches_any_clutter_ignore(rules, &item.id, &item.path));
    duplicates.retain(|item| !matches_any_clutter_ignore(rules, &item.id, &item.target_path));
    prune_singleton_duplicate_groups(duplicates);
    large_old_files.retain(|item| !matches_any_clutter_ignore(rules, &item.id, &item.target_path));
    ai_clutter.retain(|item| {
        !matches_any_clutter_ignore(rules, &item.id, &item.target_path)
            && !rules
                .iter()
                .any(|rule| rule.matches(IgnoreScope::Clutter, &item.resource_id))
    });
}

/// 判断单条杂乱条目的唯一标识或规范路径是否命中任意生效的忽略规则。
fn matches_any_clutter_ignore(rules: &[IgnoreRule], id: &str, path: &str) -> bool {
    let canonical = canonicalize_or_raw(path);
    rules.iter().any(|rule| {
        rule.matches(IgnoreScope::Clutter, id)
            || rule.matches(IgnoreScope::Clutter, path)
            || rule.matches(IgnoreScope::Clutter, &canonical)
    })
}

/// 锁定已被重复文件保留策略选为主副本的规范路径，禁止从下载或大旧文件标签页误删。
fn enforce_cross_tab_primary_protection(
    duplicates: &[CleanupItem],
    downloads: &mut [DownloadClutterItem],
    large_old_files: &mut [CleanupItem],
) {
    let locked_primaries: HashSet<String> = duplicates
        .iter()
        .filter(|item| item.is_group_primary)
        .map(|item| canonicalize_or_raw(&item.target_path))
        .collect();
    if locked_primaries.is_empty() {
        return;
    }

    for item in downloads.iter_mut() {
        if locked_primaries.contains(&canonicalize_or_raw(&item.path)) {
            item.is_protected = true;
        }
    }
    for item in large_old_files.iter_mut() {
        if locked_primaries.contains(&canonicalize_or_raw(&item.target_path)) {
            item.risk = CleanupRiskLevel::Protected;
            item.action = CleanupActionKind::AdvisoryOnly;
            item.recommended_selected = false;
            item.protection_reason =
                Some("已由重复文件保留策略锁定为唯一主副本，禁止从其他标签页删除".to_string());
        }
    }
}

/// 移除过滤后仅剩单份文件的伪重复分组。
fn prune_singleton_duplicate_groups(duplicates: &mut Vec<CleanupItem>) {
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for item in duplicates.iter() {
        let key = item.group_id.clone().unwrap_or_else(|| item.id.clone());
        *counts.entry(key).or_default() += 1;
    }
    duplicates.retain(|item| {
        let key = item.group_id.as_deref().unwrap_or(item.id.as_str());
        counts.get(key).copied().unwrap_or(0) >= 2
    });
}

/// 过滤待移除文件系统条目，确保全部移入废纸篓候选项均通过安全守卫且不触碰受保护 AI 数据。
fn retain_guard_verified_items(items: &mut Vec<CleanupItem>, guard: &dyn SafetyGuard) {
    items.retain(|item| {
        if item.action == CleanupActionKind::MoveToTrash {
            let target = Path::new(&item.target_path);
            guard.validate_removable(target).is_ok() && !is_protected_ai_user_data_path(target)
        } else {
            true
        }
    });
}

/// 按规范路径与祖先/子孙包含关系去重统计四维报告实际可通过废纸篓回收的字节总数。
pub(crate) fn compute_clutter_reclaimable_bytes(
    downloads: &[DownloadClutterItem],
    duplicates: &[CleanupItem],
    large_old_files: &[CleanupItem],
    ai_clutter: &[CleanupItem],
) -> u64 {
    let locked_primaries: HashSet<String> = duplicates
        .iter()
        .filter(|item| item.is_group_primary)
        .map(|item| canonicalize_or_raw(&item.target_path))
        .collect();

    let mut candidates: Vec<(PathBuf, u64)> = Vec::new();
    for item in downloads {
        let canon = canonicalize_or_raw(&item.path);
        if !item.is_protected && !locked_primaries.contains(&canon) {
            candidates.push((PathBuf::from(canon), item.size_bytes));
        }
    }
    for item in duplicates
        .iter()
        .chain(large_old_files.iter())
        .chain(ai_clutter.iter())
    {
        if item.is_group_primary
            || item.risk == CleanupRiskLevel::Protected
            || item.action != CleanupActionKind::MoveToTrash
        {
            continue;
        }
        let canon = canonicalize_or_raw(&item.target_path);
        if !locked_primaries.contains(&canon) {
            candidates.push((PathBuf::from(canon), item.size_bytes));
        }
    }

    candidates.sort_by(|a, b| {
        a.0.components()
            .count()
            .cmp(&b.0.components().count())
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| b.1.cmp(&a.1))
    });

    let mut counted: Vec<PathBuf> = Vec::new();
    let mut total: u64 = 0;
    for (path, size_bytes) in candidates {
        if counted
            .iter()
            .any(|existing| path == *existing || path.starts_with(existing))
        {
            continue;
        }
        total = total.saturating_add(size_bytes);
        counted.push(path);
    }
    total
}

/// 返回路径规范化后的字符串表示，失败时回退至去除尾部斜杠的原始路径。
fn canonicalize_or_raw(raw: &str) -> String {
    fs::canonicalize(raw)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| raw.trim_end_matches('/').to_string())
}

/// 向外部回调发送统一格式的杂乱整理扫描进度事件。
fn emit_clutter_progress(
    on_progress: &Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
    stage: &str,
    message: &str,
    completed_steps: u32,
    discovered_count: u32,
) {
    on_progress(ScanProgressEvent {
        stage: stage.to_string(),
        message: message.to_string(),
        completed_steps,
        total_steps: CLUTTER_TOTAL_STEPS,
        discovered_count,
    });
}

/// 检查取消标记是否已触发并在取消时立即返回中断错误。
fn ensure_clutter_not_cancelled(flag: &AtomicBool) -> Result<(), DomainError> {
    if flag.load(Ordering::SeqCst) {
        return Err(DomainError::ProviderFailure {
            provider: "clutter".to_string(),
            message: "clutter scan cancelled".to_string(),
        });
    }
    Ok(())
}

/// 生成进程内唯一且不碰撞的杂乱整理操作追踪编号。
fn next_clutter_operation_id() -> String {
    let seq = CLUTTER_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("clutter:{}:{seq}", now_epoch_secs())
}

#[cfg(test)]
#[path = "clutter_tests.rs"]
mod tests;
