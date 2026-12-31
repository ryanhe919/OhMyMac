//! 实现后台静默定期增量恶意软件查杀引擎，跳过未修改洁净文件并在规则升级后自动重索引复扫。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, UNIX_EPOCH};

use omm_domain::{
    DomainError, IncrementalCacheEntry, IncrementalScanReport, IncrementalScanRequest,
    MalwareScanMode, MalwareScanReport, MalwareThreat, MalwareWhitelistEntry, RealtimeAlertSource,
    RealtimeMalwareAlert,
};

use crate::malware_heuristics::inspect_macos_heuristics;
use crate::malware_rules::CompiledMalwareRuleSet;
use crate::malware_scan_io::{FileReadOutcome, read_file_and_full_sha256_bounded};
use crate::malware_scanner::{
    MAX_SCAN_FILE_BYTES, MAX_STREAM_HASH_BYTES, MAX_TRAVERSAL_DEPTH, MalwareScanConfig,
    build_threat_record, build_whitelist_sets, collect_excluded_internal_dirs,
};
use crate::malware_updater::load_active_ruleset;
use crate::path_safety::stable_short_hash;
use crate::realtime::filter::{
    RealtimePathFilter, is_incomplete_download_path, resolve_existing_watch_roots,
};

/// 封装一次后台静默增量扫描所需的路径配置、白名单、自定义排除目录与已有缓存快照。
pub struct IncrementalScanInput {
    /// 基础恶意软件扫描配置（含主目录、规则库与隔离区自排除目录）。
    pub config: MalwareScanConfig,
    /// 本次增量扫描请求范围（默认高危路径或自定义沙盒路径）。
    pub request: IncrementalScanRequest,
    /// 用户额外追加排除的构建或缓存目录名称列表。
    pub excluded_dir_names: Vec<String>,
    /// 当前生效的持久化恶意软件误报白名单列表。
    pub whitelist: Vec<MalwareWhitelistEntry>,
    /// 从持久化数据库加载的既有洁净文件元数据缓存表。
    pub existing_cache: HashMap<String, IncrementalCacheEntry>,
}

/// 封装后台增量扫描完成后的汇总报告、待批量落盘的新洁净缓存条目与需驱逐的失效缓存路径。
pub struct IncrementalScanOutput {
    /// 面向界面、FFI 与 CLI 的增量扫描报告。
    pub report: IncrementalScanReport,
    /// 本次新核验通过且需批量更新至持久化缓存的洁净文件条目。
    pub updated_cache_entries: Vec<IncrementalCacheEntry>,
    /// 本次检出威胁后必须从洁净增量缓存中立即驱逐的规范路径列表。
    pub evicted_cache_paths: Vec<String>,
}

/// 聚合单次增量扫描过程中的过滤规则、缓存表、环路守卫与统计计数器。
struct IncrementalContext<'a> {
    ruleset: &'a CompiledMalwareRuleSet,
    filter: RealtimePathFilter,
    whitelist_hashes: HashSet<String>,
    whitelist_paths: HashSet<String>,
    existing_cache: &'a HashMap<String, IncrementalCacheEntry>,
    visited_dirs: HashSet<(u64, u64)>,
    cancel_flag: &'a AtomicBool,
    threats: Vec<MalwareThreat>,
    new_alerts: Vec<RealtimeMalwareAlert>,
    updated_cache_entries: Vec<IncrementalCacheEntry>,
    evicted_cache_paths: Vec<String>,
    scanned_file_count: u64,
    skipped_unmodified_count: u64,
    skipped_whitelisted_count: u64,
    restricted_dir_count: u32,
    warnings: Vec<String>,
}

/// 执行后台静默增量扫描：未修改且规则版本一致的洁净文件零读取跳过，新增、改动或规则升级后文件完整复检。
pub fn scan_malware_incremental(
    input: IncrementalScanInput,
    cancel_flag: &AtomicBool,
) -> Result<IncrementalScanOutput, DomainError> {
    let started = Instant::now();
    check_cancelled(cancel_flag)?;

    let ruleset = load_active_ruleset(&input.config.rules_dir, &input.config.trusted_keys)?;
    let active_rule_version = ruleset.version;
    let reindexed_due_to_rule_update = input
        .existing_cache
        .values()
        .any(|entry| entry.rule_version != active_rule_version);

    let targets = collect_incremental_targets(&input.config, &input.request);
    let internal_excluded = collect_excluded_internal_dirs(&input.config);
    let filter = RealtimePathFilter::new(
        targets.clone(),
        internal_excluded,
        &input.excluded_dir_names,
    );
    let (whitelist_hashes, whitelist_paths) = build_whitelist_sets(&input.whitelist);

    let mut ctx = IncrementalContext {
        ruleset: &ruleset,
        filter,
        whitelist_hashes,
        whitelist_paths,
        existing_cache: &input.existing_cache,
        visited_dirs: HashSet::new(),
        cancel_flag,
        threats: Vec::new(),
        new_alerts: Vec::new(),
        updated_cache_entries: Vec::new(),
        evicted_cache_paths: Vec::new(),
        scanned_file_count: 0,
        skipped_unmodified_count: 0,
        skipped_whitelisted_count: 0,
        restricted_dir_count: 0,
        warnings: Vec::new(),
    };

    for target in &targets {
        check_cancelled(cancel_flag)?;
        walk_incremental_entry(&mut ctx, target, 0)?;
    }

    ctx.threats.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
    });

    let scanned_at = omm_scanner::now_epoch_secs();
    let scan_report = MalwareScanReport {
        mode: MalwareScanMode::Quick,
        threats: ctx.threats,
        scanned_file_count: ctx.scanned_file_count,
        scanned_archive_entries: 0,
        skipped_whitelisted_count: ctx.skipped_whitelisted_count,
        restricted_dir_count: ctx.restricted_dir_count,
        rule_db: ruleset.db_info(),
        warnings: ctx.warnings,
        duration_ms: started.elapsed().as_millis() as u64,
        scanned_at_epoch_secs: scanned_at,
    };

    let mut distinct_keys: HashSet<&str> =
        input.existing_cache.keys().map(String::as_str).collect();
    for evicted in &ctx.evicted_cache_paths {
        distinct_keys.remove(evicted.as_str());
    }
    for updated in &ctx.updated_cache_entries {
        distinct_keys.insert(updated.canonical_path.as_str());
    }
    let estimated_cache_count = distinct_keys.len() as u64;
    let report = IncrementalScanReport {
        scan_report,
        skipped_unmodified_count: ctx.skipped_unmodified_count,
        cache_entries_count: estimated_cache_count,
        reindexed_due_to_rule_update,
        new_alerts: ctx.new_alerts,
    };

    Ok(IncrementalScanOutput {
        report,
        updated_cache_entries: ctx.updated_cache_entries,
        evicted_cache_paths: ctx.evicted_cache_paths,
    })
}

/// 收集增量扫描目标路径列表（按需合并自定义路径与默认高危目录并自动排除符号链接根目录）。
fn collect_incremental_targets(
    config: &MalwareScanConfig,
    request: &IncrementalScanRequest,
) -> Vec<PathBuf> {
    let mut raw_paths = Vec::new();
    for custom in &request.custom_paths {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            raw_paths.push(PathBuf::from(trimmed));
        }
    }
    if request.include_default_targets {
        let defaults =
            resolve_existing_watch_roots(&[], &config.home_dir, config.include_host_system_targets);
        raw_paths.extend(defaults);
    }

    let mut seen = HashSet::new();
    let mut deduped = Vec::new();
    for path in raw_paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let canon = fs::canonicalize(&path).unwrap_or(path);
        if seen.insert(canon.clone()) {
            deduped.push(canon);
        }
    }
    deduped
}

/// 递归遍历增量扫描目录树，跳过符号链接、构建目录、内部目录与环路。
fn walk_incremental_entry(
    ctx: &mut IncrementalContext<'_>,
    path: &Path,
    depth: usize,
) -> Result<(), DomainError> {
    check_cancelled(ctx.cancel_flag)?;
    if depth > MAX_TRAVERSAL_DEPTH || ctx.filter.is_internal_excluded(path) {
        return Ok(());
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            ctx.restricted_dir_count = ctx.restricted_dir_count.saturating_add(1);
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        inspect_incremental_file(ctx, path, &meta)?;
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    if depth > 0
        && let Some(dir_name) = path.file_name().and_then(|n| n.to_str())
        && ctx.filter.is_excluded_dir_name(dir_name)
    {
        return Ok(());
    }
    if !mark_dir_visited(ctx, &meta) {
        return Ok(());
    }

    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            ctx.restricted_dir_count = ctx.restricted_dir_count.saturating_add(1);
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        walk_incremental_entry(ctx, &entry.path(), depth + 1)?;
    }
    Ok(())
}

/// 校验单个常规文件增量元数据缓存，命中未修改直接零读取跳过，否则执行完整规则与启发式检测。
fn inspect_incremental_file(
    ctx: &mut IncrementalContext<'_>,
    path: &Path,
    meta: &fs::Metadata,
) -> Result<(), DomainError> {
    if is_incomplete_download_path(path) || omm_scanner::is_dataless_file(meta) {
        return Ok(());
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if ctx.filter.is_internal_excluded(&canonical) {
        return Ok(());
    }
    let canonical_str = canonical.to_string_lossy().to_string();
    if ctx.whitelist_paths.contains(&canonical_str) {
        ctx.skipped_whitelisted_count = ctx.skipped_whitelisted_count.saturating_add(1);
        return Ok(());
    }

    let (mtime_secs, mtime_nanos) = metadata_mtime_secs_nanos(meta);
    let file_size = meta.len();
    if let Some(cached) = ctx.existing_cache.get(&canonical_str)
        && cached.mtime_secs == mtime_secs
        && cached.mtime_nanos == mtime_nanos
        && cached.file_size == file_size
        && cached.rule_version == ctx.ruleset.version
    {
        ctx.skipped_unmodified_count = ctx.skipped_unmodified_count.saturating_add(1);
        return Ok(());
    }

    let (bytes, digest, actual_size) = match read_file_and_full_sha256_bounded(
        &canonical,
        MAX_SCAN_FILE_BYTES,
        MAX_STREAM_HASH_BYTES,
        ctx.cancel_flag,
    )? {
        FileReadOutcome::Inspected {
            bytes,
            full_sha256_hex,
            file_size,
        } => (bytes, full_sha256_hex, file_size),
        FileReadOutcome::SkippedOversized { file_size } => {
            ctx.warnings.push(format!(
                "skipped oversized file {} ({file_size} bytes > {MAX_STREAM_HASH_BYTES} byte hash cap)",
                canonical.display()
            ));
            return Ok(());
        }
        FileReadOutcome::PermissionDenied => {
            ctx.restricted_dir_count = ctx.restricted_dir_count.saturating_add(1);
            return Ok(());
        }
        FileReadOutcome::SkippedDataless | FileReadOutcome::Unreadable => return Ok(()),
    };

    ctx.scanned_file_count = ctx.scanned_file_count.saturating_add(1);
    if ctx.whitelist_hashes.contains(&digest) {
        ctx.skipped_whitelisted_count = ctx.skipped_whitelisted_count.saturating_add(1);
        return Ok(());
    }

    let matched = ctx
        .ruleset
        .evaluate(&canonical, &bytes, &digest)
        .or_else(|| inspect_macos_heuristics(&canonical, &bytes));

    if let Some(hit) = matched {
        let threat = build_threat_record(&canonical, None, &digest, actual_size, hit);
        let now = omm_scanner::now_epoch_secs();
        let alert = RealtimeMalwareAlert {
            id: format!(
                "rta-{}",
                stable_short_hash(&format!("{}:{canonical_str}:{digest}", threat.rule_id))
            ),
            threat: threat.clone(),
            source: RealtimeAlertSource::PeriodicIncremental,
            detected_at_epoch_secs: now,
            acknowledged: false,
            quarantined: false,
        };
        ctx.evicted_cache_paths.push(canonical_str);
        ctx.threats.push(threat);
        ctx.new_alerts.push(alert);
        return Ok(());
    }

    ctx.updated_cache_entries.push(IncrementalCacheEntry {
        canonical_path: canonical_str,
        mtime_secs,
        mtime_nanos,
        file_size: actual_size,
        rule_version: ctx.ruleset.version,
        last_scanned_epoch_secs: omm_scanner::now_epoch_secs(),
    });
    Ok(())
}

/// 从文件系统元数据中提取 Unix 秒级与亚秒纳秒级修改时间戳。
fn metadata_mtime_secs_nanos(meta: &fs::Metadata) -> (i64, u32) {
    meta.modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .and_then(|dur| {
            i64::try_from(dur.as_secs())
                .ok()
                .map(|secs| (secs, dur.subsec_nanos()))
        })
        .unwrap_or((0, 0))
}

/// 在类 Unix 平台上以 `(st_dev, st_ino)` 防护目录挂载环路。
fn mark_dir_visited(ctx: &mut IncrementalContext<'_>, meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        ctx.visited_dirs.insert((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = (ctx, meta);
        true
    }
}

/// 检查协作取消标志并在置位时立即返回中断错误。
fn check_cancelled(cancel_flag: &AtomicBool) -> Result<(), DomainError> {
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "incremental malware scan cancelled".to_string(),
        });
    }
    Ok(())
}
