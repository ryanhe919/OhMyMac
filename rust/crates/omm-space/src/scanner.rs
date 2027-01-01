//! 实现基于 Rayon 浅层并行扇出与深层直写扁平内存池的空间透镜低内存高速 APFS 目录树扫描引擎。

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{DomainError, ScanProgressEvent, SpaceNodeKind};
use rayon::prelude::*;

use crate::arena_builder::{
    FoldedLeafStats, LeafBucket, LeafRetentionPolicy, NodeInsert, RetainedFile, ScannedSubtree,
    ShallowBranch, SubtreeArena,
};
use crate::prune::validate_clean_absolute_path;
use crate::tree_index::{FLAG_RESTRICTED, NO_NODE, SpaceTreeIndex};
use crate::walk_helpers::{
    PROGRESS_TOTAL_STEPS, ScanContext, build_session_summary, classify_directory_kind,
    display_entry_name_boxed, display_short_name, display_short_name_boxed, measure_regular_file,
    measure_symlink_file, metadata_mtime_sentinel, scan_cancelled_error, should_enter_subdirectory,
};

const PARALLEL_SPLIT_LIMIT: usize = 3; // 触发子目录并行扇出的最大分叉层数上限
const PARALLEL_MAX_DEPTH: usize = 8; // 浅层并行遍历自动转入深层扁平内存池的最大绝对深度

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

/// 封装浅层并行递归过程中传递的当前目录深度、已分叉层数与应用包上下文标记。
#[derive(Debug, Clone, Copy)]
struct WalkCursor {
    depth: usize,
    parallel_splits: usize,
    inside_app_bundle: bool,
}

/// 封装构建浅层目录骨架所需的名称、类型、应用包上下文与时间戳元信息。
struct ShallowDirHeader<'a> {
    path: &'a Path,
    meta: &'a fs::Metadata,
    kind: SpaceNodeKind,
    inside_app_bundle: bool,
}

/// 汇总单个目录中按预算筛选保留的直接文件、折叠统计与待遍历同卷子目录列表。
struct DirReadEntries {
    files: Vec<RetainedFile>,
    folded: FoldedLeafStats,
    subdirs: Vec<(PathBuf, fs::Metadata)>,
    is_restricted: bool,
}

/// 显式堆栈迭代遍历深层目录树时暂存的父目录构建帧与实时累计统计。
struct IterativeDirFrame {
    node_idx: u32,
    kind: SpaceNodeKind,
    inside_app_bundle: bool,
    depth: usize,
    size_bytes: u64,
    apparent_size_bytes: u64,
    item_count: u64,
    is_restricted: bool,
    last_child: u32,
    pending_subdirs: Vec<(PathBuf, fs::Metadata)>,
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

    /// 在当前阻塞线程上调度 Rayon 并行遍历并构建低内存紧凑连续数组目录树索引。
    pub fn scan_directory_blocking<F>(
        options: SpaceLensScanOptions,
        on_progress: F,
    ) -> Result<SpaceTreeIndex, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let canonical_root = validate_and_canonicalize_root(&options.root_path)?;
        let root_meta =
            fs::symlink_metadata(&canonical_root).map_err(|source| DomainError::Io {
                path: canonical_root.clone(),
                source,
            })?;
        let scanning_startup_root = canonical_root == Path::new("/");
        let ctx = ScanContext::new(
            root_meta.dev(),
            root_meta.ino(),
            scanning_startup_root,
            options.cancel_flag,
            on_progress,
        );

        (ctx.on_progress)(ScanProgressEvent {
            stage: "starting".to_string(),
            message: format!("正在准备扫描 {}...", canonical_root.display()),
            completed_steps: 0,
            total_steps: PROGRESS_TOTAL_STEPS,
            discovered_count: 0,
        });

        let root_cursor = WalkCursor {
            depth: 0,
            parallel_splits: 0,
            inside_app_bundle: false,
        };
        let scanned_root = walk_directory_parallel(&canonical_root, &root_meta, root_cursor, &ctx)
            .ok_or_else(scan_cancelled_error)?;

        if ctx.is_cancelled() {
            return Err(scan_cancelled_error());
        }

        let summary =
            build_session_summary(&options.session_id, &canonical_root, &scanned_root, &ctx);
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
        drop(ctx);

        Ok(SpaceTreeIndex::from_scanned_tree(
            canonical_root,
            scanned_root,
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

/// 在浅层分叉窗口内执行 Rayon 并行扇出，超限后转入零独立分配的深层扁平内存池迭代遍历。
fn walk_directory_parallel<F: Fn(ScanProgressEvent) + Send + Sync>(
    dir_path: &Path,
    dir_meta: &fs::Metadata,
    cursor: WalkCursor,
    ctx: &ScanContext<F>,
) -> Option<ScannedSubtree> {
    if cursor.parallel_splits >= PARALLEL_SPLIT_LIMIT || cursor.depth >= PARALLEL_MAX_DEPTH {
        let arena = walk_directory_iterative(
            dir_path,
            dir_meta,
            cursor.depth,
            cursor.inside_app_bundle,
            ctx,
        )?;
        return Some(ScannedSubtree::Flat(arena));
    }
    if ctx.is_cancelled() {
        return None;
    }
    ctx.dirs_scanned.fetch_add(1, Ordering::Relaxed);
    ctx.maybe_emit_progress(dir_path);

    let kind = classify_directory_kind(dir_path);
    let next_inside_app = cursor.inside_app_bundle || kind == SpaceNodeKind::AppBundle;
    let read = read_directory_entries(dir_path, cursor.depth, ctx)?;
    let fanout = read.subdirs.len() >= 2;
    let next_cursor = WalkCursor {
        depth: cursor.depth + 1,
        parallel_splits: cursor.parallel_splits + usize::from(fanout),
        inside_app_bundle: next_inside_app,
    };

    let subdirs = if fanout {
        read.subdirs
            .par_iter()
            .map(|(path, meta)| walk_directory_parallel(path, meta, next_cursor, ctx))
            .collect::<Option<Vec<_>>>()?
    } else {
        let mut serial = Vec::with_capacity(read.subdirs.len());
        for (path, meta) in &read.subdirs {
            serial.push(walk_directory_parallel(path, meta, next_cursor, ctx)?);
        }
        serial
    };

    let header = ShallowDirHeader {
        path: dir_path,
        meta: dir_meta,
        kind,
        inside_app_bundle: cursor.inside_app_bundle,
    };
    Some(finalize_shallow_branch(header, read, subdirs, ctx))
}

/// 汇总浅层目录分支的直接保留文件、折叠叶子与子目录指标并构造轻量骨架节点。
fn finalize_shallow_branch<F: Fn(ScanProgressEvent) + Send + Sync>(
    header: ShallowDirHeader<'_>,
    read: DirReadEntries,
    subdirs: Vec<ScannedSubtree>,
    ctx: &ScanContext<F>,
) -> ScannedSubtree {
    let mut size_bytes = read.folded.size_bytes;
    let mut apparent_size_bytes = read.folded.apparent_size_bytes;
    let mut item_count = read.folded.file_count;
    let mut is_restricted = read.is_restricted;

    for file in &read.files {
        size_bytes = size_bytes.saturating_add(file.size_bytes);
        apparent_size_bytes = apparent_size_bytes.saturating_add(file.apparent_size_bytes);
        item_count = item_count.saturating_add(1);
    }
    for sub in &subdirs {
        let (sub_size, sub_apparent, sub_items, sub_restricted) = sub.metrics();
        size_bytes = size_bytes.saturating_add(sub_size);
        apparent_size_bytes = apparent_size_bytes.saturating_add(sub_apparent);
        item_count = item_count.saturating_add(sub_items);
        is_restricted |= sub_restricted;
    }
    if header.kind == SpaceNodeKind::AppBundle && !header.inside_app_bundle {
        ctx.app_bytes_scanned
            .fetch_add(size_bytes, Ordering::Relaxed);
    }

    ScannedSubtree::Branch(Box::new(ShallowBranch {
        name: display_short_name_boxed(header.path),
        kind: header.kind,
        size_bytes,
        apparent_size_bytes,
        item_count,
        is_restricted,
        modified_epoch_secs: metadata_mtime_sentinel(header.meta),
        folded: read.folded,
        files: read.files,
        subdirs,
    }))
}

/// 使用显式堆栈直接向扁平内存池写入任意深度子树，兼顾防栈溢出与极低峰值内存占用。
fn walk_directory_iterative<F: Fn(ScanProgressEvent) + Send + Sync>(
    root_path: &Path,
    root_meta: &fs::Metadata,
    root_depth: usize,
    root_inside_app: bool,
    ctx: &ScanContext<F>,
) -> Option<SubtreeArena> {
    let mut arena = SubtreeArena::new();
    let first = open_iterative_frame(
        &mut arena,
        NO_NODE,
        root_path,
        root_meta,
        (root_depth, root_inside_app),
        ctx,
    )?;
    let mut stack = vec![first];

    while let Some(top) = stack.last_mut() {
        if ctx.is_cancelled() {
            return None;
        }
        if let Some((next_path, next_meta)) = top.pending_subdirs.pop() {
            let parent_idx = top.node_idx;
            let child_depth = top.depth + 1;
            let child_inside_app = top.inside_app_bundle || top.kind == SpaceNodeKind::AppBundle;
            let child = open_iterative_frame(
                &mut arena,
                parent_idx,
                &next_path,
                &next_meta,
                (child_depth, child_inside_app),
                ctx,
            )?;
            arena.append_child_link(parent_idx, &mut top.last_child, child.node_idx);
            stack.push(child);
            continue;
        }
        let finished = stack.pop()?;
        arena.finalize_dir_metrics(
            finished.node_idx,
            finished.size_bytes,
            finished.apparent_size_bytes,
            finished.item_count,
            finished.is_restricted,
        );
        if finished.kind == SpaceNodeKind::AppBundle && !finished.inside_app_bundle {
            ctx.app_bytes_scanned
                .fetch_add(finished.size_bytes, Ordering::Relaxed);
        }
        if let Some(parent) = stack.last_mut() {
            parent.size_bytes = parent.size_bytes.saturating_add(finished.size_bytes);
            parent.apparent_size_bytes = parent
                .apparent_size_bytes
                .saturating_add(finished.apparent_size_bytes);
            parent.item_count = parent.item_count.saturating_add(finished.item_count);
            parent.is_restricted |= finished.is_restricted;
        } else {
            return Some(arena);
        }
    }
    None
}

/// 打开单个深层目录并立即将其保留叶子文件与折叠统计写入连续内存池。
fn open_iterative_frame<F: Fn(ScanProgressEvent) + Send + Sync>(
    arena: &mut SubtreeArena,
    parent_idx: u32,
    dir_path: &Path,
    dir_meta: &fs::Metadata,
    state: (usize, bool),
    ctx: &ScanContext<F>,
) -> Option<IterativeDirFrame> {
    if ctx.is_cancelled() {
        return None;
    }
    let (depth, inside_app_bundle) = state;
    ctx.dirs_scanned.fetch_add(1, Ordering::Relaxed);
    ctx.maybe_emit_progress(dir_path);

    let kind = classify_directory_kind(dir_path);
    let read = read_directory_entries(dir_path, depth, ctx)?;
    let initial_flags = if read.is_restricted {
        FLAG_RESTRICTED
    } else {
        0
    };
    let node_idx = arena.push_node(NodeInsert {
        parent: parent_idx,
        name: display_short_name(dir_path),
        kind,
        flags: initial_flags,
        metrics: (0, 0, 0),
        modified_epoch_secs: metadata_mtime_sentinel(dir_meta),
    });
    arena.record_folded(node_idx, read.folded);

    let mut size_bytes = read.folded.size_bytes;
    let mut apparent_size_bytes = read.folded.apparent_size_bytes;
    let mut item_count = read.folded.file_count;
    let mut last_child = NO_NODE;
    for file in read.files {
        size_bytes = size_bytes.saturating_add(file.size_bytes);
        apparent_size_bytes = apparent_size_bytes.saturating_add(file.apparent_size_bytes);
        item_count = item_count.saturating_add(1);
        let file_idx = arena.push_node(NodeInsert {
            parent: node_idx,
            name: &file.name,
            kind: SpaceNodeKind::File,
            flags: 0,
            metrics: (file.size_bytes, file.apparent_size_bytes, 1),
            modified_epoch_secs: file.modified_epoch_secs,
        });
        arena.append_child_link(node_idx, &mut last_child, file_idx);
    }

    let mut pending_subdirs = read.subdirs;
    pending_subdirs.reverse();

    Some(IterativeDirFrame {
        node_idx,
        kind,
        inside_app_bundle,
        depth,
        size_bytes,
        apparent_size_bytes,
        item_count,
        is_restricted: read.is_restricted,
        last_child,
        pending_subdirs,
    })
}

/// 读取单个目录直接子项，对叶子文件按预算实时折叠且仅对目录构造完整子路径。
fn read_directory_entries<F: Fn(ScanProgressEvent) + Send + Sync>(
    dir_path: &Path,
    depth: usize,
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
                folded: FoldedLeafStats::default(),
                subdirs: Vec::new(),
                is_restricted: restricted,
            });
        }
    };

    let retained_so_far = ctx.retained_leaf_files.load(Ordering::Relaxed);
    let mut bucket = LeafBucket::new(LeafRetentionPolicy::for_directory(depth, retained_so_far));
    let mut subdirs = Vec::new();

    for entry in entries.flatten() {
        if ctx.is_cancelled() {
            return None;
        }
        let Ok(cmeta) = entry.metadata() else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            let (size, apparent) = measure_symlink_file(&cmeta, ctx);
            bucket.push_or_fold(size, apparent, metadata_mtime_sentinel(&cmeta), || {
                display_entry_name_boxed(&entry)
            });
        } else if cmeta.is_dir() {
            let child_path = entry.path();
            if should_enter_subdirectory(&child_path, &cmeta, ctx) {
                subdirs.push((child_path, cmeta));
            }
        } else if cmeta.is_file() {
            let (size, apparent) = measure_regular_file(&cmeta, ctx);
            bucket.push_or_fold(size, apparent, metadata_mtime_sentinel(&cmeta), || {
                display_entry_name_boxed(&entry)
            });
        }
    }

    let (files, folded) = bucket.finish();
    if !files.is_empty() {
        ctx.retained_leaf_files
            .fetch_add(files.len() as u64, Ordering::Relaxed);
    }

    Some(DirReadEntries {
        files,
        folded,
        subdirs,
        is_restricted: false,
    })
}
