//! 执行显式栈有界云盘元数据遍历，跳过复合文档包内部、拦截符号链接与硬链接并有界保留 Top-K 条目。

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{CloudProviderSummary, CloudScanRequest, CloudStorageItem, DomainError};
use omm_scanner::is_macos_package_bundle;

use crate::metadata::{
    classify_file_metadata, deterministic_cloud_item_id, is_icloud_placeholder_name,
};
use crate::providers::{CloudMountRoot, CloudScanSubroot};

const CANCEL_POLL_INTERVAL: u64 = 64; // 遍历期间检查取消标志的条目步长
const MAX_WARNINGS_PER_MOUNT: usize = 8; // 单个挂载卷保留的最大受限目录告警条数
const SKIPPED_SYSTEM_NAMES: &[&str] = &[
    // 遍历期间自动忽略的系统隐藏与版本控制元数据名称集合
    ".Trash",
    ".Trashes",
    ".fseventsd",
    ".Spotlight-V100",
    ".TemporaryItems",
    ".DocumentRevisions-V100",
    ".DS_Store",
    ".git",
];

/// 按物理占用优先、逻辑占用次之、路径升序的确定性反序包装，用于维护有界 Top-K 小顶堆。
#[derive(Debug, Clone, Eq, PartialEq)]
struct BoundedMinHeapEntry(CloudStorageItem);

impl Ord for BoundedMinHeapEntry {
    /// 反转标准展示顺序使小顶堆顶始终为当前 Top-K 集合中最弱的待淘汰条目。
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .0
            .physical_bytes
            .cmp(&self.0.physical_bytes)
            .then_with(|| other.0.logical_bytes.cmp(&self.0.logical_bytes))
            .then_with(|| self.0.path.cmp(&other.0.path))
    }
}

impl PartialOrd for BoundedMinHeapEntry {
    /// 委托全序比较实现偏序比较。
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// 封装单个云盘挂载卷遍历后产出的统计摘要、有界 Top-K 条目与受限告警。
pub(crate) struct MountWalkOutcome {
    /// 该挂载卷的本地与云端统计汇总。
    pub summary: CloudProviderSummary,
    /// 按展示优先级排好序的有界候选文件条目列表。
    pub items: Vec<CloudStorageItem>,
    /// 遍历过程中遇到的权限受限目录计数。
    pub restricted_dir_count: u32,
    /// 遍历过程中记录的非致命告警文本。
    pub warnings: Vec<String>,
}

/// 维护单个挂载卷显式栈遍历的可变上下文状态与有界 Top-K 堆。
struct MountWalkState<'a> {
    mount: &'a CloudMountRoot,
    request: &'a CloudScanRequest,
    cancel_flag: &'a AtomicBool,
    now_secs: i64,
    item_cap: usize,
    visited_dirs: HashSet<(u64, u64)>,
    visited_hardlinks: HashSet<(u64, u64)>,
    scanned_entries: u64,
    summary: CloudProviderSummary,
    top_items: BinaryHeap<BoundedMinHeapEntry>,
    restricted_dir_count: u32,
    warnings: Vec<String>,
}

/// 对单个云盘挂载卷执行零回拉显式栈遍历并有界收集本地物理占用与云端占位信息。
pub(crate) fn walk_cloud_mount(
    mount: &CloudMountRoot,
    request: &CloudScanRequest,
    cancel_flag: &AtomicBool,
    now_secs: i64,
    item_cap: usize,
) -> Result<MountWalkOutcome, DomainError> {
    let mut state = MountWalkState {
        mount,
        request,
        cancel_flag,
        now_secs,
        item_cap: item_cap.max(1),
        visited_dirs: HashSet::new(),
        visited_hardlinks: HashSet::new(),
        scanned_entries: 0,
        summary: CloudProviderSummary {
            provider: mount.provider,
            display_name: mount.display_name.clone(),
            mount_path: mount.mount_path.to_string_lossy().to_string(),
            downloaded_file_count: 0,
            dataless_file_count: 0,
            local_physical_bytes: 0,
            cloud_only_logical_bytes: 0,
            total_logical_bytes: 0,
            supports_safe_eviction: mount.supports_safe_eviction,
        },
        top_items: BinaryHeap::with_capacity(item_cap.min(1024)),
        restricted_dir_count: 0,
        warnings: Vec::new(),
    };

    for subroot in &mount.subroots {
        walk_subroot(&mut state, subroot)?;
    }

    let mut items: Vec<CloudStorageItem> = state.top_items.into_iter().map(|e| e.0).collect();
    sort_cloud_items(&mut items);

    Ok(MountWalkOutcome {
        summary: state.summary,
        items,
        restricted_dir_count: state.restricted_dir_count,
        warnings: state.warnings,
    })
}

/// 按物理占用降序、逻辑占用降序、绝对路径升序排列云盘条目列表。
pub(crate) fn sort_cloud_items(items: &mut [CloudStorageItem]) {
    items.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
}

/// 使用显式目录栈遍历单个挂载子根，杜绝递归溢出、符号链接逃逸、复合包拆解与硬链接重复计费。
fn walk_subroot(
    state: &mut MountWalkState<'_>,
    subroot: &CloudScanSubroot,
) -> Result<(), DomainError> {
    let Ok(root_meta) = fs::symlink_metadata(&subroot.path) else {
        return Ok(());
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Ok(());
    }
    if !state
        .visited_dirs
        .insert((root_meta.dev(), root_meta.ino()))
    {
        return Ok(());
    }

    let mut stack: Vec<PathBuf> = vec![subroot.path.clone()];
    while let Some(current_dir) = stack.pop() {
        if state.cancel_flag.load(Ordering::Relaxed) {
            return Err(cancelled_error());
        }
        let entries = match fs::read_dir(&current_dir) {
            Ok(rd) => rd,
            Err(err) => {
                record_dir_error(state, &current_dir, err.kind());
                continue;
            }
        };
        for entry in entries.flatten() {
            state.scanned_entries = state.scanned_entries.saturating_add(1);
            if state.scanned_entries.is_multiple_of(CANCEL_POLL_INTERVAL)
                && state.cancel_flag.load(Ordering::Relaxed)
            {
                return Err(cancelled_error());
            }
            process_entry(
                state,
                subroot,
                &entry.path(),
                &entry.file_name().to_string_lossy(),
                &mut stack,
            );
        }
    }
    Ok(())
}

/// 基于 `lstat` 分类处理单个目录项，跳过 macOS 复合文档包内部或压栈普通子目录并维护 Top-K 堆。
fn process_entry(
    state: &mut MountWalkState<'_>,
    subroot: &CloudScanSubroot,
    child_path: &Path,
    file_name: &str,
    stack: &mut Vec<PathBuf>,
) {
    if should_skip_entry_name(file_name) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(child_path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if is_macos_package_bundle(child_path) {
            return;
        }
        if state.visited_dirs.insert((meta.dev(), meta.ino())) {
            stack.push(child_path.to_path_buf());
        }
        return;
    }
    if !meta.is_file() {
        return;
    }
    if meta.nlink() > 1 && !state.visited_hardlinks.insert((meta.dev(), meta.ino())) {
        return;
    }

    let classified = classify_file_metadata(state.mount.provider, file_name, &meta, state.now_secs);
    accumulate_summary(&mut state.summary, &classified);

    if !matches_request_filters(state.request, &classified) {
        return;
    }
    let full_path = child_path.to_string_lossy().to_string();
    let relative_path = build_relative_path(subroot, child_path, &classified.display_name);
    let item = CloudStorageItem {
        id: deterministic_cloud_item_id(state.mount.provider, &full_path),
        provider: state.mount.provider,
        display_name: classified.display_name,
        path: full_path,
        relative_path,
        logical_bytes: classified.logical_bytes,
        physical_bytes: classified.physical_bytes,
        is_dataless: classified.is_dataless,
        last_accessed_epoch_secs: classified.last_accessed_epoch_secs,
        modified_epoch_secs: classified.modified_epoch_secs,
        age_days: classified.age_days,
        supports_safe_eviction: state.mount.supports_safe_eviction && !classified.is_dataless,
    };
    push_bounded_item(&mut state.top_items, item, state.item_cap);
}

/// 维护有界小顶堆以在 O(log K) 内存与时间内保留每个挂载卷最占空间的 Top-K 条目。
fn push_bounded_item(
    heap: &mut BinaryHeap<BoundedMinHeapEntry>,
    item: CloudStorageItem,
    cap: usize,
) {
    let entry = BoundedMinHeapEntry(item);
    if heap.len() < cap {
        heap.push(entry);
    } else if let Some(worst) = heap.peek()
        && entry < *worst
    {
        let _ = heap.pop();
        heap.push(entry);
    }
}

/// 将单个已分类文件的字节数与计数安全累加至挂载卷汇总模型。
fn accumulate_summary(
    summary: &mut CloudProviderSummary,
    classified: &crate::metadata::CloudFileMetadata,
) {
    summary.total_logical_bytes = summary
        .total_logical_bytes
        .saturating_add(classified.logical_bytes);
    if classified.is_dataless {
        summary.dataless_file_count = summary.dataless_file_count.saturating_add(1);
        summary.cloud_only_logical_bytes = summary
            .cloud_only_logical_bytes
            .saturating_add(classified.logical_bytes);
    } else {
        summary.downloaded_file_count = summary.downloaded_file_count.saturating_add(1);
        summary.local_physical_bytes = summary
            .local_physical_bytes
            .saturating_add(classified.physical_bytes);
    }
}

/// 判断已分类的云盘文件是否满足用户请求的体积、闲置天数与占位态筛选条件。
fn matches_request_filters(
    request: &CloudScanRequest,
    classified: &crate::metadata::CloudFileMetadata,
) -> bool {
    if classified.is_dataless && !request.include_dataless {
        return false;
    }
    let effective_size = if classified.is_dataless {
        classified.logical_bytes
    } else {
        classified.physical_bytes
    };
    if effective_size < request.min_size_bytes {
        return false;
    }
    if request.min_age_days > 0 && classified.age_days < request.min_age_days {
        return false;
    }
    true
}

/// 构造相对所属云盘根目录与可选容器前缀的友好展示路径。
fn build_relative_path(
    subroot: &CloudScanSubroot,
    child_path: &Path,
    display_name: &str,
) -> String {
    let raw_rel = child_path.strip_prefix(&subroot.path).unwrap_or(child_path);
    let adjusted = match raw_rel.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            format!("{}/{display_name}", parent.to_string_lossy())
        }
        _ => display_name.to_string(),
    };
    match &subroot.relative_prefix {
        Some(prefix) if !prefix.is_empty() => format!("{prefix}/{adjusted}"),
        _ => adjusted,
    }
}

/// 判断目录项名称是否属于应跳过的系统隐藏文件或 AppleDouble 元数据（保留 `.icloud` 占位符）。
fn should_skip_entry_name(name: &str) -> bool {
    if is_icloud_placeholder_name(name) {
        return false;
    }
    SKIPPED_SYSTEM_NAMES.contains(&name) || name.starts_with("._")
}

/// 记录因权限不足而优雅跳过的受限目录统计与有界告警说明。
fn record_dir_error(state: &mut MountWalkState<'_>, dir: &Path, kind: ErrorKind) {
    if kind == ErrorKind::PermissionDenied {
        state.restricted_dir_count = state.restricted_dir_count.saturating_add(1);
        if state.warnings.len() < MAX_WARNINGS_PER_MOUNT {
            state.warnings.push(format!(
                "Skipped restricted cloud directory (permission denied): {}",
                dir.display()
            ));
        }
    }
}

/// 构造标准的云盘扫描取消领域错误。
fn cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "cloud".to_string(),
        message: "Cloud storage scan cancelled".to_string(),
    }
}
