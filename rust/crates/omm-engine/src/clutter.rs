//! 编排个人杂乱文件四维扫描、外置卷列表查询、全局忽略规则合并与异步取消守卫。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use omm_cleanup::{ai_caches, downloads_clutter, duplicates, external_volumes, large_old_files};
use omm_domain::{
    CleanupActionKind, CleanupConfig, CleanupItem, CleanupRiskLevel, ClutterScanReport,
    ClutterScanRequest, ClutterVolumeOption, DomainError, DownloadClutterItem, IgnoreScope,
    MacOsSafetyGuard, SafetyGuard, ScanProgressEvent,
};
use omm_scanner::now_epoch_secs;

use crate::OhMyMacEngine;
use crate::cancellation::CancellationSignal;

const CLUTTER_TOTAL_STEPS: u32 = 5; // 个人杂乱整理五阶段统一进度总步数

static CLUTTER_OP_SEQ: AtomicU64 = AtomicU64::new(1); // 杂乱整理扫描任务编号单调递增计数器

/// 在作用域退出或异步任务被提前丢弃时自动注销杂乱整理取消令牌的守卫。
struct ClutterCancellationGuard<'a> {
    engine: &'a OhMyMacEngine,
    operation_id: String,
}

impl Drop for ClutterCancellationGuard<'_> {
    /// 清理引擎取消表登记以防止已完成或中止任务的取消条目泄漏。
    fn drop(&mut self) {
        self.engine.cleanup_cancellation(&self.operation_id);
    }
}

/// 封装杂乱整理阻塞扫描阶段所需的全部不可变上下文参数。
struct ClutterBlockingContext {
    request: ClutterScanRequest,
    config: CleanupConfig,
    cancel_signal: Arc<CancellationSignal>,
}

impl OhMyMacEngine {
    /// 返回当前已挂载可供杂乱整理扫描切换的本机外置磁盘卷列表。
    pub async fn list_clutter_volumes(&self) -> Vec<ClutterVolumeOption> {
        tokio::task::spawn_blocking(external_volumes::discover_external_volumes)
            .await
            .unwrap_or_default()
    }

    /// 异步执行个人杂乱文件四维扫描（下载归类、重复文件、大旧文件与 AI 杂乱）并流式推送进度。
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
        let _guard = ClutterCancellationGuard {
            engine: self,
            operation_id: op_id,
        };

        let effective_config = self.build_clutter_cleanup_config();
        let ctx = ClutterBlockingContext {
            request,
            config: effective_config,
            cancel_signal,
        };
        let progress_cb: Arc<dyn Fn(ScanProgressEvent) + Send + Sync> = Arc::new(on_progress);

        tokio::task::spawn_blocking(move || run_clutter_scan_blocking(ctx, progress_cb))
            .await
            .map_err(|err| DomainError::ProviderFailure {
                provider: "clutter".to_string(),
                message: err.to_string(),
            })?
    }

    /// 构建合并全局与杂乱整理作用域持久化忽略规则后的扫描配置副本。
    fn build_clutter_cleanup_config(&self) -> CleanupConfig {
        let mut config = self.cleanup_config();
        let Ok(rules) = self.persistent_store.list_ignore_rules(None) else {
            return config;
        };
        let mut seen: BTreeSet<String> = config
            .ignored_paths
            .iter()
            .map(|entry| entry.trim().trim_end_matches('/').to_string())
            .collect();

        for rule in rules {
            if !matches!(rule.scope, IgnoreScope::Global | IgnoreScope::Clutter) {
                continue;
            }
            if seen.insert(rule.target.clone()) {
                config.ignored_paths.push(rule.target);
            }
        }
        config
    }
}

/// 在专用阻塞线程池中按阶段执行杂乱整理扫描并周期性响应取消信号。
fn run_clutter_scan_blocking(
    ctx: ClutterBlockingContext,
    on_progress: Arc<dyn Fn(ScanProgressEvent) + Send + Sync>,
) -> Result<ClutterScanReport, DomainError> {
    let started = Instant::now();
    let guard = MacOsSafetyGuard;
    emit_clutter_progress(&on_progress, "init", "正在校验扫描目录与外置磁盘卷…", 0, 0);
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;

    let available_volumes = external_volumes::discover_external_volumes();
    let (scan_roots, is_custom_scope, mut warnings) =
        resolve_clutter_scan_roots(&ctx.request.scan_roots, &guard);

    let downloads = scan_downloads_stage(&ctx, &scan_roots, is_custom_scope, &guard, &on_progress)?;
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;

    let duplicates =
        scan_duplicates_stage(&ctx, &scan_roots, &guard, downloads.len(), &on_progress)?;
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;

    let large_old_files = scan_large_old_stage(
        &ctx,
        &scan_roots,
        &guard,
        downloads.len() + duplicates.len(),
        &on_progress,
    )?;
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;

    let ai_clutter = scan_ai_clutter_stage(
        &ctx,
        is_custom_scope,
        &guard,
        downloads.len() + duplicates.len() + large_old_files.len(),
        &on_progress,
    )?;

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

/// 执行下载目录来源归类扫描阶段。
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
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;
    if !ctx.request.include_downloads {
        return Ok(Vec::new());
    }

    if is_custom_scope {
        let mut items = Vec::new();
        for root in scan_roots {
            ensure_clutter_not_cancelled(&ctx.cancel_signal)?;
            items.extend(downloads_clutter::scan_downloads_clutter_in(
                root,
                &ctx.config,
                guard,
            ));
        }
        items.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.title.cmp(&b.title))
        });
        return Ok(items);
    }

    Ok(downloads_clutter::scan_downloads_clutter(&ctx.config))
}

/// 执行重复文件三阶段摘要扫描并应用用户指定的保留策略。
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
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;
    if !ctx.request.include_duplicates || scan_roots.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = duplicates::scan_duplicate_files_with_policy(
        scan_roots,
        &ctx.config,
        ctx.request.duplicate_policy,
    );
    retain_guard_verified_items(&mut items, guard);
    Ok(items)
}

/// 执行大旧文件多维阈值扫描阶段。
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
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;
    if !ctx.request.include_large_old || scan_roots.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = large_old_files::scan_large_old_files_with_thresholds(
        scan_roots,
        &ctx.config,
        ctx.request.large_file_min_bytes,
        ctx.request.large_file_min_days,
    );
    retain_guard_verified_items(&mut items, guard);
    Ok(items)
}

/// 执行本地 AI 模型权重与 AI 编程工具严格可重建缓存扫描阶段。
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
    ensure_clutter_not_cancelled(&ctx.cancel_signal)?;
    if !ctx.request.include_ai_clutter || is_custom_scope {
        return Ok(Vec::new());
    }

    let mut items = ai_caches::scan_ai_models_and_caches(&ctx.config);
    retain_guard_verified_items(&mut items, guard);
    Ok(items)
}

/// 过滤待移除文件系统条目，确保全部移入废纸篓候选项均通过不可绕过安全护栏校验。
fn retain_guard_verified_items(items: &mut Vec<CleanupItem>, guard: &dyn SafetyGuard) {
    items.retain(|item| {
        if item.action == CleanupActionKind::MoveToTrash {
            guard
                .validate_removable(Path::new(&item.target_path))
                .is_ok()
        } else {
            true
        }
    });
}

/// 汇总杂乱整理四维报告中实际可安全回收的磁盘字节总数（排除主副本与受保护项）。
fn compute_clutter_reclaimable_bytes(
    downloads: &[DownloadClutterItem],
    duplicates: &[CleanupItem],
    large_old_files: &[CleanupItem],
    ai_clutter: &[CleanupItem],
) -> u64 {
    let mut total: u64 = 0;
    for item in downloads {
        if !item.is_protected {
            total = total.saturating_add(item.size_bytes);
        }
    }
    for item in duplicates
        .iter()
        .chain(large_old_files.iter())
        .chain(ai_clutter.iter())
    {
        if !item.is_group_primary
            && item.risk != CleanupRiskLevel::Protected
            && item.action != CleanupActionKind::AdvisoryOnly
        {
            total = total.saturating_add(item.size_bytes);
        }
    }
    total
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

/// 检查取消信号是否已触发并在取消时立即返回中断错误。
fn ensure_clutter_not_cancelled(signal: &CancellationSignal) -> Result<(), DomainError> {
    if signal.is_cancelled() {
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
mod tests {
    use super::*;
    use omm_domain::{DuplicateRetentionPolicy, IgnoreMatchKind, NewIgnoreRule};
    use std::fs;
    use std::time::{Duration, SystemTime};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 验证引擎杂乱整理扫描可正确执行自定义目录扫描、保留策略切换、全局忽略规则及取消控制。
    #[tokio::test]
    async fn scan_clutter_respects_ignore_scope_policy_and_cancellation() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let docs = root.join("Documents");
        let extra = root.join("Extra");
        fs::create_dir_all(&docs)?;
        fs::create_dir_all(&extra)?;

        let payload = vec![0x42u8; 2_097_152];
        let keep_doc = docs.join("brief.pdf");
        let dup_extra = extra.join("brief_copy.pdf");
        let ignored_file = root.join("ignored.dmg");
        fs::write(&keep_doc, &payload)?;
        fs::write(&dup_extra, &payload)?;
        fs::write(&ignored_file, vec![0x11u8; 4096])?;

        let old_time = SystemTime::now() - Duration::from_secs(200 * 86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&keep_doc)?
            .set_modified(old_time)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&dup_extra)?
            .set_modified(old_time)?;

        let engine = OhMyMacEngine::new_in_memory()?;
        let _ = engine.add_ignore_rule(NewIgnoreRule {
            scope: IgnoreScope::Clutter,
            match_kind: IgnoreMatchKind::PathPrefix,
            target: ignored_file.to_string_lossy().to_string(),
            note: Some("clutter test ignore".to_string()),
        })?;

        let req = ClutterScanRequest {
            scan_roots: vec![root.to_string_lossy().to_string()],
            include_downloads: true,
            include_duplicates: true,
            include_large_old: true,
            include_ai_clutter: false,
            duplicate_policy: DuplicateRetentionPolicy::PreferDocuments,
            large_file_min_bytes: 1_048_576,
            large_file_min_days: 30,
            operation_id: Some("test-clutter-op".to_string()),
        };

        let report = engine.scan_clutter(req.clone(), |_| {}).await?;
        assert_eq!(
            report.scanned_roots,
            vec![root.to_string_lossy().to_string()]
        );
        assert!(!report.downloads.iter().any(|d| d.title == "ignored.dmg"));
        assert_eq!(report.duplicates.len(), 2);
        let primary = report
            .duplicates
            .iter()
            .find(|d| d.is_group_primary)
            .ok_or("missing primary")?;
        assert_eq!(primary.title, "brief.pdf");
        assert_eq!(report.large_old_files.len(), 2);

        let _ = engine.cancel_operation("test-clutter-cancelled");
        let cancelled_req = ClutterScanRequest {
            operation_id: Some("test-clutter-cancelled".to_string()),
            ..req
        };
        assert!(engine.scan_clutter(cancelled_req, |_| {}).await.is_err());
        Ok(())
    }
}
