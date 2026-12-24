//! 实现基于 Rayon 浅层并行扇出与显式堆栈深层迭代的空间透镜高速 APFS 目录树扫描引擎。

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{DomainError, ScanProgressEvent, SpaceNodeKind};
use rayon::prelude::*;

use crate::prune::validate_clean_absolute_path;
use crate::tree_index::{RawSubtree, SpaceTreeIndex};
use crate::walk_helpers::{
    PROGRESS_TOTAL_STEPS, ScanContext, build_regular_file_leaf, build_session_summary,
    build_symlink_leaf, classify_directory_kind, display_short_name, metadata_mtime_epoch,
    rollup_children_metrics, scan_cancelled_error, should_enter_subdirectory,
};

const PARALLEL_DEPTH_LIMIT: usize = 3; // 触发子目录并行扇出的最大目录深度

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

/// 汇总单个目录中收集到的直接文件列表与待遍历同卷子目录列表。
struct DirReadEntries {
    files: Vec<RawSubtree>,
    subdirs: Vec<(PathBuf, fs::Metadata)>,
    is_restricted: bool,
}

/// 封装构建单个目录汇总节点所需的标量元信息。
struct DirNodeMeta {
    name: Box<str>,
    kind: SpaceNodeKind,
    inside_app_bundle: bool,
    is_restricted: bool,
    modified_epoch_secs: Option<i64>,
}

/// 显式堆栈迭代遍历深层目录树时暂存的父目录构建帧。
struct IterativeDirFrame {
    meta: DirNodeMeta,
    children: Vec<RawSubtree>,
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

    /// 在当前阻塞线程上调度 Rayon 并行遍历并构建紧凑连续数组目录树索引。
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

        let raw_root = walk_directory_parallel(&canonical_root, &root_meta, 0, false, &ctx)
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

/// 在浅层深度通过 Rayon 并行扇出扫描目录，超过并行深度阈值后自动转入显式堆栈迭代扫描。
fn walk_directory_parallel<F: Fn(ScanProgressEvent) + Send + Sync>(
    dir_path: &Path,
    dir_meta: &fs::Metadata,
    depth: usize,
    inside_app_bundle: bool,
    ctx: &ScanContext<F>,
) -> Option<RawSubtree> {
    if depth >= PARALLEL_DEPTH_LIMIT {
        return walk_directory_iterative(dir_path, dir_meta, inside_app_bundle, ctx);
    }
    if ctx.is_cancelled() {
        return None;
    }
    ctx.dirs_scanned.fetch_add(1, Ordering::Relaxed);
    ctx.maybe_emit_progress(dir_path);

    let kind = classify_directory_kind(dir_path);
    let next_inside_app = inside_app_bundle || kind == SpaceNodeKind::AppBundle;
    let read = read_directory_entries(dir_path, ctx)?;
    let mut children = read.files;
    let subdir_nodes = if read.subdirs.len() >= 2 {
        read.subdirs
            .par_iter()
            .map(|(path, meta)| {
                walk_directory_parallel(path, meta, depth + 1, next_inside_app, ctx)
            })
            .collect::<Option<Vec<_>>>()?
    } else {
        let mut serial = Vec::with_capacity(read.subdirs.len());
        for (path, meta) in &read.subdirs {
            serial.push(walk_directory_parallel(
                path,
                meta,
                depth + 1,
                next_inside_app,
                ctx,
            )?);
        }
        serial
    };
    children.extend(subdir_nodes);

    let meta = DirNodeMeta {
        name: display_short_name(dir_path).into_boxed_str(),
        kind,
        inside_app_bundle,
        is_restricted: read.is_restricted,
        modified_epoch_secs: metadata_mtime_epoch(dir_meta),
    };
    Some(finalize_directory_node(meta, children, ctx))
}

/// 使用显式堆栈深度优先遍历任意深度的子树，彻底杜绝极深嵌套目录引发线程栈溢出。
fn walk_directory_iterative<F: Fn(ScanProgressEvent) + Send + Sync>(
    root_path: &Path,
    root_meta: &fs::Metadata,
    root_inside_app: bool,
    ctx: &ScanContext<F>,
) -> Option<RawSubtree> {
    let first_frame = open_iterative_frame(root_path, root_meta, root_inside_app, ctx)?;
    let mut stack = vec![first_frame];

    while let Some(top) = stack.last_mut() {
        if ctx.is_cancelled() {
            return None;
        }
        if let Some((next_path, next_meta)) = top.pending_subdirs.pop() {
            let child_inside_app =
                top.meta.inside_app_bundle || top.meta.kind == SpaceNodeKind::AppBundle;
            let child_frame = open_iterative_frame(&next_path, &next_meta, child_inside_app, ctx)?;
            stack.push(child_frame);
            continue;
        }
        let finished = stack.pop()?;
        let built = finalize_directory_node(finished.meta, finished.children, ctx);
        if let Some(parent) = stack.last_mut() {
            parent.children.push(built);
        } else {
            return Some(built);
        }
    }
    None
}

/// 打开单个目录并构造用于显式堆栈迭代的待处理帧。
fn open_iterative_frame<F: Fn(ScanProgressEvent) + Send + Sync>(
    dir_path: &Path,
    dir_meta: &fs::Metadata,
    inside_app_bundle: bool,
    ctx: &ScanContext<F>,
) -> Option<IterativeDirFrame> {
    if ctx.is_cancelled() {
        return None;
    }
    ctx.dirs_scanned.fetch_add(1, Ordering::Relaxed);
    ctx.maybe_emit_progress(dir_path);

    let read = read_directory_entries(dir_path, ctx)?;
    let mut pending_subdirs = read.subdirs;
    pending_subdirs.reverse();

    Some(IterativeDirFrame {
        meta: DirNodeMeta {
            name: display_short_name(dir_path).into_boxed_str(),
            kind: classify_directory_kind(dir_path),
            inside_app_bundle,
            is_restricted: read.is_restricted,
            modified_epoch_secs: metadata_mtime_epoch(dir_meta),
        },
        children: read.files,
        pending_subdirs,
    })
}

/// 汇总已收集完成的目录直接子项指标并记录顶层应用包体积统计。
fn finalize_directory_node<F: Fn(ScanProgressEvent) + Send + Sync>(
    meta: DirNodeMeta,
    children: Vec<RawSubtree>,
    ctx: &ScanContext<F>,
) -> RawSubtree {
    let (size_bytes, apparent_size_bytes, item_count, any_child_restricted) =
        rollup_children_metrics(&children);
    if meta.kind == SpaceNodeKind::AppBundle && !meta.inside_app_bundle {
        ctx.app_bytes_scanned
            .fetch_add(size_bytes, Ordering::Relaxed);
    }
    RawSubtree {
        name: meta.name,
        kind: meta.kind,
        size_bytes,
        apparent_size_bytes,
        item_count,
        is_restricted: meta.is_restricted || any_child_restricted,
        modified_epoch_secs: meta.modified_epoch_secs,
        children,
    }
}

/// 读取单个目录的直接子项，强制同卷设备边界、Firmlink/伪文件系统排重且绝不跟随符号链接。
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
            if should_enter_subdirectory(&child_path, &cmeta, ctx) {
                subdirs.push((child_path, cmeta));
            }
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
