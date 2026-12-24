//! 实现基于 Rayon 并行遍历与 Tokio 阻塞线程池隔离的高速 APFS 目录树扫描与硬链接去重引擎。

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, UNIX_EPOCH};

use omm_domain::{DomainError, ScanProgressEvent, SpaceLensSessionSummary, SpaceNodeKind};
use omm_scanner::{file_disk_bytes, now_epoch_secs};
use rayon::prelude::*;

use crate::tree_index::{RawSubtree, SpaceTreeIndex, validate_clean_absolute_path};
use crate::volume_stats::{ScannedVolumeHints, compute_volume_breakdown};

const PARALLEL_DEPTH_LIMIT: usize = 3; // 触发子目录并行扇出的最大目录深度
const PROGRESS_THROTTLE_MS: u64 = 75; // 实时进度回调的最小节流间隔毫秒数
const PROGRESS_TOTAL_STEPS: u32 = 100; // 空间透镜扫描进度上报总步长刻度

/// 描述一次空间透镜目录树扫描的输入路径、会话标识与取消控制令牌。
#[derive(Debug, Clone)]
pub struct SpaceLensScanOptions {
    /// 待扫描的根目录绝对路径。
    pub root_path: PathBuf,
    /// 本次扫描会话的唯一标识。
    pub session_id: String,
    /// 供调用方随时触发即时中止的共享原子取消标志。
    pub cancel_flag: Arc<AtomicBool>,
}

/// 封装扫描期间跨工作线程共享的原子计数器、硬链接去重集合与进度节流状态。
struct ScanContext<F: Fn(ScanProgressEvent) + Send + Sync> {
    cancel_flag: Arc<AtomicBool>,
    seen_hardlinks: Mutex<HashSet<(u64, u64)>>,
    files_scanned: AtomicU64,
    dirs_scanned: AtomicU64,
    bytes_scanned: AtomicU64,
    app_bytes_scanned: AtomicU64,
    restricted_dirs: AtomicU32,
    hardlink_dedups: AtomicU64,
    last_progress_ms: AtomicU64,
    started_at: Instant,
    on_progress: F,
}

impl<F: Fn(ScanProgressEvent) + Send + Sync> ScanContext<F> {
    /// 创建初始化完成的扫描共享上下文。
    fn new(cancel_flag: Arc<AtomicBool>, on_progress: F) -> Self {
        Self {
            cancel_flag,
            seen_hardlinks: Mutex::new(HashSet::new()),
            files_scanned: AtomicU64::new(0),
            dirs_scanned: AtomicU64::new(0),
            bytes_scanned: AtomicU64::new(0),
            app_bytes_scanned: AtomicU64::new(0),
            restricted_dirs: AtomicU32::new(0),
            hardlink_dedups: AtomicU64::new(0),
            last_progress_ms: AtomicU64::new(0),
            started_at: Instant::now(),
            on_progress,
        }
    }

    /// 检查当前扫描任务是否已收到取消指令。
    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    /// 对多硬链接文件执行 `(dev, ino)` 线程安全去重并返回是否首次计入物理占用。
    fn claim_hardlink_first_occurrence(&self, dev: u64, ino: u64) -> bool {
        let mut guard = self
            .seen_hardlinks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let first = guard.insert((dev, ino));
        if !first {
            self.hardlink_dedups.fetch_add(1, Ordering::Relaxed);
        }
        first
    }

    /// 按节流窗口向调用方推送扫描进行中的实时进度事件。
    fn maybe_emit_progress(&self, current_dir: &Path) {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let last = self.last_progress_ms.load(Ordering::Relaxed);
        if elapsed_ms.saturating_sub(last) < PROGRESS_THROTTLE_MS {
            return;
        }
        if self
            .last_progress_ms
            .compare_exchange(last, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let files = self.files_scanned.load(Ordering::Relaxed);
        let dirs = self.dirs_scanned.load(Ordering::Relaxed);
        let step = ((dirs / 16).min(90) as u32).max(5);
        (self.on_progress)(ScanProgressEvent {
            stage: "scanning".to_string(),
            message: format!(
                "正在扫描 {}（{} 文件）",
                display_short_name(current_dir),
                files
            ),
            completed_steps: step,
            total_steps: PROGRESS_TOTAL_STEPS,
            discovered_count: files.min(u32::MAX as u64) as u32,
        });
    }
}

/// 汇总单个目录中收集到的直接文件列表与待遍历子目录列表。
struct DirReadEntries {
    files: Vec<RawSubtree>,
    subdirs: Vec<(PathBuf, fs::Metadata)>,
    is_restricted: bool,
}

/// 提供空间透镜目录树异步与同步并行扫描入口的无状态服务门面。
#[derive(Debug, Default, Clone, Copy)]
pub struct SpaceLensService;

impl SpaceLensService {
    /// 在 Tokio 专用阻塞线程池中执行并行目录树扫描，确保绝不阻塞异步工作线程。
    pub async fn scan_directory_async<F>(
        options: SpaceLensScanOptions,
        on_progress: F,
    ) -> Result<SpaceTreeIndex, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync + 'static,
    {
        tokio::task::spawn_blocking(move || Self::scan_directory_blocking(options, on_progress))
            .await
            .map_err(|err| DomainError::ProviderFailure {
                provider: "space_lens".to_string(),
                message: format!("space lens worker join error: {err}"),
            })?
    }

    /// 在当前阻塞线程上调度 Rayon 并行遍历并构建紧凑连续数组目录树索引。
    pub fn scan_directory_blocking<F>(
        options: SpaceLensScanOptions,
        on_progress: F,
    ) -> Result<SpaceTreeIndex, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let canonical_root = validate_and_canonicalize_root(&options.root_path)?;
        let ctx = ScanContext::new(options.cancel_flag, on_progress);

        (ctx.on_progress)(ScanProgressEvent {
            stage: "starting".to_string(),
            message: format!("正在准备扫描 {}...", canonical_root.display()),
            completed_steps: 0,
            total_steps: PROGRESS_TOTAL_STEPS,
            discovered_count: 0,
        });

        let root_meta =
            fs::symlink_metadata(&canonical_root).map_err(|source| DomainError::Io {
                path: canonical_root.clone(),
                source,
            })?;
        let raw_root = walk_directory(&canonical_root, &root_meta, 0, false, &ctx)
            .ok_or_else(scan_cancelled_error)?;

        if ctx.is_cancelled() {
            return Err(scan_cancelled_error());
        }

        let summary = build_session_summary(&options.session_id, &canonical_root, &raw_root, &ctx);
        (ctx.on_progress)(ScanProgressEvent {
            stage: "completed".to_string(),
            message: format!(
                "扫描完成：{} 文件，{} 目录",
                summary.total_files, summary.total_directories
            ),
            completed_steps: PROGRESS_TOTAL_STEPS,
            total_steps: PROGRESS_TOTAL_STEPS,
            discovered_count: summary.total_files.min(u32::MAX as u64) as u32,
        });

        Ok(SpaceTreeIndex::from_raw_tree(
            canonical_root,
            raw_root,
            summary,
        ))
    }
}

/// 校验根目录合法性、防止路径穿越并解析规范化绝对目录路径。
fn validate_and_canonicalize_root(root_path: &Path) -> Result<PathBuf, DomainError> {
    validate_clean_absolute_path(root_path)?;
    let canonical = fs::canonicalize(root_path).map_err(|source| DomainError::Io {
        path: root_path.to_path_buf(),
        source,
    })?;
    let meta = fs::symlink_metadata(&canonical).map_err(|source| DomainError::Io {
        path: canonical.clone(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(DomainError::InvalidArgument(format!(
            "space lens root path is not a directory: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// 递归扫描单个目录并在浅层深度利用 Rayon 并行遍历子目录，遇到取消标记时立即返回空。
fn walk_directory<F: Fn(ScanProgressEvent) + Send + Sync>(
    dir_path: &Path,
    dir_meta: &fs::Metadata,
    depth: usize,
    inside_app_bundle: bool,
    ctx: &ScanContext<F>,
) -> Option<RawSubtree> {
    if ctx.is_cancelled() {
        return None;
    }
    ctx.dirs_scanned.fetch_add(1, Ordering::Relaxed);
    ctx.maybe_emit_progress(dir_path);

    let kind = classify_directory_kind(dir_path);
    let next_inside_app = inside_app_bundle || kind == SpaceNodeKind::AppBundle;
    let read = read_directory_entries(dir_path, ctx)?;
    let mut children = read.files;
    let subdir_nodes = walk_subdirectories(&read.subdirs, depth + 1, next_inside_app, ctx)?;
    children.extend(subdir_nodes);

    let (size_bytes, apparent_size_bytes, item_count, any_child_restricted) =
        rollup_children_metrics(&children);
    if kind == SpaceNodeKind::AppBundle && !inside_app_bundle {
        ctx.app_bytes_scanned
            .fetch_add(size_bytes, Ordering::Relaxed);
    }

    Some(RawSubtree {
        name: display_short_name(dir_path).into_boxed_str(),
        kind,
        size_bytes,
        apparent_size_bytes,
        item_count,
        is_restricted: read.is_restricted || any_child_restricted,
        modified_epoch_secs: metadata_mtime_epoch(dir_meta),
        children,
    })
}

/// 根据深度与子目录数量选择并行或串行方式遍历直接子目录集合。
fn walk_subdirectories<F: Fn(ScanProgressEvent) + Send + Sync>(
    subdirs: &[(PathBuf, fs::Metadata)],
    next_depth: usize,
    inside_app_bundle: bool,
    ctx: &ScanContext<F>,
) -> Option<Vec<RawSubtree>> {
    if subdirs.is_empty() {
        return Some(Vec::new());
    }
    if next_depth <= PARALLEL_DEPTH_LIMIT && subdirs.len() >= 2 {
        return subdirs
            .par_iter()
            .map(|(path, meta)| walk_directory(path, meta, next_depth, inside_app_bundle, ctx))
            .collect();
    }
    let mut out = Vec::with_capacity(subdirs.len());
    for (path, meta) in subdirs {
        out.push(walk_directory(
            path,
            meta,
            next_depth,
            inside_app_bundle,
            ctx,
        )?);
    }
    Some(out)
}

/// 读取单个目录的直接子项，对文件执行硬链接去重统计且绝不跟随任何目录符号链接。
fn read_directory_entries<F: Fn(ScanProgressEvent) + Send + Sync>(
    dir_path: &Path,
    ctx: &ScanContext<F>,
) -> Option<DirReadEntries> {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) => {
            let restricted = err.kind() == ErrorKind::PermissionDenied;
            if restricted {
                ctx.restricted_dirs.fetch_add(1, Ordering::Relaxed);
            }
            return Some(DirReadEntries {
                files: Vec::new(),
                subdirs: Vec::new(),
                is_restricted: restricted,
            });
        }
    };

    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        if ctx.is_cancelled() {
            return None;
        }
        let child_path = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            files.push(build_symlink_leaf(&child_path, &cmeta, ctx));
        } else if cmeta.is_dir() {
            subdirs.push((child_path, cmeta));
        } else if cmeta.is_file() {
            files.push(build_regular_file_leaf(&child_path, &cmeta, ctx));
        }
    }

    Some(DirReadEntries {
        files,
        subdirs,
        is_restricted: false,
    })
}

/// 构造符号链接叶子节点而不跟随其指向目标。
fn build_symlink_leaf<F: Fn(ScanProgressEvent) + Send + Sync>(
    path: &Path,
    meta: &fs::Metadata,
    ctx: &ScanContext<F>,
) -> RawSubtree {
    ctx.files_scanned.fetch_add(1, Ordering::Relaxed);
    RawSubtree {
        name: display_short_name(path).into_boxed_str(),
        kind: SpaceNodeKind::File,
        size_bytes: 0,
        apparent_size_bytes: meta.len(),
        item_count: 1,
        is_restricted: false,
        modified_epoch_secs: metadata_mtime_epoch(meta),
        children: Vec::new(),
    }
}

/// 构造常规文件叶子节点，计算 APFS 实际块占用并对多硬链接执行 `(dev, ino)` 去重。
fn build_regular_file_leaf<F: Fn(ScanProgressEvent) + Send + Sync>(
    path: &Path,
    meta: &fs::Metadata,
    ctx: &ScanContext<F>,
) -> RawSubtree {
    let apparent = meta.len();
    let is_first = if meta.nlink() > 1 {
        ctx.claim_hardlink_first_occurrence(meta.dev(), meta.ino())
    } else {
        true
    };
    let size_bytes = if is_first { file_disk_bytes(meta) } else { 0 };
    ctx.files_scanned.fetch_add(1, Ordering::Relaxed);
    ctx.bytes_scanned.fetch_add(size_bytes, Ordering::Relaxed);

    RawSubtree {
        name: display_short_name(path).into_boxed_str(),
        kind: SpaceNodeKind::File,
        size_bytes,
        apparent_size_bytes: apparent,
        item_count: 1,
        is_restricted: false,
        modified_epoch_secs: metadata_mtime_epoch(meta),
        children: Vec::new(),
    }
}

/// 汇总所有直接子节点的物理占用、逻辑大小、条目计数与受限标志。
fn rollup_children_metrics(children: &[RawSubtree]) -> (u64, u64, u64, bool) {
    let mut size: u64 = 0;
    let mut apparent: u64 = 0;
    let mut items: u64 = 0;
    let mut restricted = false;
    for child in children {
        size = size.saturating_add(child.size_bytes);
        apparent = apparent.saturating_add(child.apparent_size_bytes);
        items = items.saturating_add(child.item_count);
        restricted |= child.is_restricted;
    }
    (size, apparent, items, restricted)
}

/// 汇总扫描计数器与卷空间统计构造完整会话摘要对象。
fn build_session_summary<F: Fn(ScanProgressEvent) + Send + Sync>(
    session_id: &str,
    canonical_root: &Path,
    raw_root: &RawSubtree,
    ctx: &ScanContext<F>,
) -> SpaceLensSessionSummary {
    let root_users_bytes = raw_root
        .children
        .iter()
        .find(|child| child.name.as_ref() == "Users")
        .map(|child| child.size_bytes);
    let root_applications_bytes = raw_root
        .children
        .iter()
        .find(|child| child.name.as_ref() == "Applications")
        .map(|child| child.size_bytes);

    let hints = ScannedVolumeHints {
        total_scanned_bytes: raw_root.size_bytes,
        scanned_app_bytes: ctx.app_bytes_scanned.load(Ordering::Relaxed),
        root_users_bytes,
        root_applications_bytes,
    };
    let volume_breakdown = compute_volume_breakdown(canonical_root, hints);

    SpaceLensSessionSummary {
        session_id: session_id.to_string(),
        root_path: canonical_root.to_string_lossy().to_string(),
        total_scanned_bytes: raw_root.size_bytes,
        total_files: ctx.files_scanned.load(Ordering::Relaxed),
        total_directories: ctx.dirs_scanned.load(Ordering::Relaxed),
        restricted_dir_count: ctx.restricted_dirs.load(Ordering::Relaxed),
        hardlink_dedup_count: ctx.hardlink_dedups.load(Ordering::Relaxed),
        duration_ms: ctx.started_at.elapsed().as_millis() as u64,
        volume_breakdown,
        scanned_at_epoch_secs: now_epoch_secs(),
    }
}

/// 判断目录路径是否属于 `.app` 应用程序包或普通目录。
fn classify_directory_kind(path: &Path) -> SpaceNodeKind {
    let is_app = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    if is_app {
        SpaceNodeKind::AppBundle
    } else {
        SpaceNodeKind::Directory
    }
}

/// 从文件元信息中提取最近修改时间的 Unix 秒级时间戳。
fn metadata_mtime_epoch(meta: &fs::Metadata) -> Option<i64> {
    let modified = meta.modified().ok()?;
    let duration = modified.duration_since(UNIX_EPOCH).ok()?;
    Some(duration.as_secs() as i64)
}

/// 提取路径末尾文件名用于节点与进度展示，根目录回退为 `/`。
fn display_short_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string()
}

/// 构造空间透镜扫描被用户主动取消时返回的领域错误。
fn scan_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "space_lens".to_string(),
        message: "Space Lens scan cancelled".to_string(),
    }
}
