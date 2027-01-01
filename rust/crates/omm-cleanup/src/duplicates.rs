//! 基于并行目录遍历与多阶段 BLAKE3 摘要校验的完全重复文件扫描、主副本策略与中途取消支持。

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, DirEntry, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    DuplicateRetentionPolicy,
};
use omm_scanner::{days_since, file_disk_bytes, is_dataless_file, now_epoch_secs};
use rayon::prelude::*;

use crate::config::is_skipped_scan_dir;

const QUICK_SAMPLE_BYTES: usize = 8192; // 快速摘要单段采样字节长度
const FULL_HASH_INLINE_MAX_BYTES: u64 = 32_768; // 单次读取直接完成全量摘要的小文件字节上限
const FULL_HASH_BUF_BYTES: usize = 262_144; // 全量流式校验单次顺序读取缓冲区大小
#[cfg(target_os = "macos")]
const NOCACHE_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024; // 大文件启用无页缓存读取的字节下限
const INODE_SHARD_COUNT: usize = 64; // 目录与候选文件并发去重分片锁数量
const INODE_SHARD_MASK: usize = INODE_SHARD_COUNT - 1; // 分片锁位掩码
const DEV_HASH_MIX: u64 = 0x9e37_79b9_7f4a_7c15; // 设备号与 inode 混合散列常数
const PARALLEL_SPLIT_LIMIT: usize = 3; // 目录遍历并行扇出的最大分叉层数
const PARALLEL_MAX_DEPTH: usize = 8; // 并行遍历自动转为显式栈迭代的最大深度
const EXTRA_SKIPPED_DIRS_SPEC: &str = ".hg|.svn|.bzr|.cache|.cargo|.rustup|.npm|.pnpm-store|\
.yarn|.bun|.deno|.nvm|.fnm|.pyenv|.rbenv|.conda|.m2|.ivy2|.sbt|.cocoapods|.pub-cache|.nuget|\
.virtualenvs|.tox|.nox|.pytest_cache|.mypy_cache|.ruff_cache|.turbo|.parcel-cache|.svelte-kit|\
.angular|.expo|.nx|.direnv|.cmake|.local|.docker|.orbstack|.colima|.ollama|.lmstudio|.vscode|\
.cursor|.windsurf|.claude|.codex|.gemini|.android|.Spotlight-V100|.fseventsd|\
.DocumentRevisions-V100|.TemporaryItems|.MobileBackups|.Trashes|bower_components|Carthage|\
CMakeFiles|bazel-out|bazel-bin|site-packages|miniconda3|anaconda3|miniforge3"; // 重复文件扫描额外跳过的工具缓存、虚拟环境、AI 配置与系统元数据目录

static EXTRA_SKIPPED_DIR_SET: OnceLock<HashSet<&'static str>> = OnceLock::new(); // 惰性初始化的 O(1) 跳过目录名哈希表

type InodeShards = [Mutex<HashSet<(u64, u64)>>; INODE_SHARD_COUNT];

/// 记录待参与重复检测的单个文件基础元信息与亚秒级时间戳。
#[derive(Debug, Clone)]
struct FileEntry {
    path: PathBuf,
    logical_size: u64,
    disk_size: u64,
    mtime_secs: Option<i64>,
    mtime_nanos: Option<i128>,
    ctime_nanos: Option<i128>,
}

/// 封装并行候选文件采集期间跨线程共享的配置、忽略快路径、家目录排除与分片 inode 去重表。
struct CollectContext<'a> {
    config: &'a CleanupConfig,
    has_ignores: bool,
    home_library: Option<PathBuf>,
    cancel: Option<&'a AtomicBool>,
    seen_dirs: InodeShards,
    seen_files: InodeShards,
}

/// 按兼容默认策略扫描指定目录中字节完全一致的重复文件并标记建议保留的主副本。
pub fn scan_duplicate_files(directories: &[PathBuf], config: &CleanupConfig) -> Vec<CleanupItem> {
    scan_duplicate_files_with_policy_and_cancel(
        directories,
        config,
        DuplicateRetentionPolicy::PreferDocuments,
        None,
    )
}

/// 按指定主副本保留策略扫描指定目录中字节完全一致的重复文件并确保每组保留唯一受保护主副本。
pub fn scan_duplicate_files_with_policy(
    directories: &[PathBuf],
    config: &CleanupConfig,
    policy: DuplicateRetentionPolicy,
) -> Vec<CleanupItem> {
    scan_duplicate_files_with_policy_and_cancel(directories, config, policy, None)
}

/// 支持中途取消信号的并行三阶段 BLAKE3 重复文件扫描入口。
pub fn scan_duplicate_files_with_policy_and_cancel(
    directories: &[PathBuf],
    config: &CleanupConfig,
    policy: DuplicateRetentionPolicy,
    cancel: Option<&AtomicBool>,
) -> Vec<CleanupItem> {
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let now = now_epoch_secs();
    let files = collect_candidate_files(directories, config, cancel);
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let mut by_size: HashMap<u64, Vec<FileEntry>> = HashMap::new();
    for entry in files {
        by_size.entry(entry.logical_size).or_default().push(entry);
    }
    let size_candidates: Vec<FileEntry> = by_size
        .into_values()
        .filter(|g| g.len() >= 2)
        .flatten()
        .collect();
    if size_candidates.is_empty() || is_cancelled(cancel) {
        return Vec::new();
    }
    let by_full = resolve_duplicate_groups(size_candidates, cancel);
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let home_docs = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Documents"));
    let mut items: Vec<CleanupItem> = by_full
        .into_iter()
        .filter(|(_, group)| group.len() >= 2)
        .flat_map(|((logical_size, digest), group)| {
            let hash_hex = blake3::Hash::from_bytes(digest).to_hex();
            build_duplicate_group_items(
                logical_size,
                hash_hex.as_str(),
                group,
                home_docs.as_deref(),
                policy,
                now,
            )
        })
        .collect();
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.group_id.cmp(&b.group_id))
            .then_with(|| b.is_group_primary.cmp(&a.is_group_primary))
            .then_with(|| a.target_path.cmp(&b.target_path))
    });
    items
}

/// 对小文件单次全量哈希、对大文件执行抽样摘要后再全量校验，输出精确摘要分组。
fn resolve_duplicate_groups(
    size_candidates: Vec<FileEntry>,
    cancel: Option<&AtomicBool>,
) -> HashMap<(u64, [u8; 32]), Vec<FileEntry>> {
    let (small, large): (Vec<_>, Vec<_>) = size_candidates
        .into_iter()
        .partition(|e| e.logical_size <= FULL_HASH_INLINE_MAX_BYTES);
    let mut by_full = hash_and_group_entries(small, cancel, |e| {
        compute_full_hash(&e.path, e.logical_size, cancel)
    });
    let quick_candidates: Vec<FileEntry> = hash_and_group_entries(large, cancel, |e| {
        compute_quick_hash(&e.path, e.logical_size, cancel)
    })
    .into_values()
    .filter(|g| g.len() >= 2)
    .flatten()
    .collect();
    for (key, group) in hash_and_group_entries(quick_candidates, cancel, |e| {
        compute_full_hash(&e.path, e.logical_size, cancel)
    }) {
        by_full.entry(key).or_default().extend(group);
    }
    by_full
}

/// 并行执行给定摘要函数并按 `(logical_size, digest)` 分组返回结果映射。
fn hash_and_group_entries<F>(
    entries: Vec<FileEntry>,
    cancel: Option<&AtomicBool>,
    hash_fn: F,
) -> HashMap<(u64, [u8; 32]), Vec<FileEntry>>
where
    F: Fn(&FileEntry) -> Option<[u8; 32]> + Send + Sync,
{
    if entries.is_empty() || is_cancelled(cancel) {
        return HashMap::new();
    }
    let hashed: Vec<(u64, [u8; 32], FileEntry)> = entries
        .into_par_iter()
        .filter_map(|e| Some((e.logical_size, hash_fn(&e)?, e)))
        .collect();
    let mut grouped: HashMap<(u64, [u8; 32]), Vec<FileEntry>> = HashMap::new();
    for (size, digest, entry) in hashed {
        grouped.entry((size, digest)).or_default().push(entry);
    }
    grouped
}

/// 为同一组完全一致的重复文件按指定保留策略排序主副本并生成清理项列表。
fn build_duplicate_group_items(
    logical_size: u64,
    hash_hex: &str,
    mut group: Vec<FileEntry>,
    home_docs: Option<&Path>,
    policy: DuplicateRetentionPolicy,
    now: i64,
) -> Vec<CleanupItem> {
    group.sort_by(|a, b| compare_entries_by_policy(a, b, home_docs, policy));
    let short_hash = &hash_hex[..12.min(hash_hex.len())];
    let group_id = format!("dup:{short_hash}:{logical_size}");
    let primary_name = group[0]
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("重复文件")
        .to_string();
    let copy_count = group.len();
    let group_title = format!("完全一致文件 · {primary_name}（共 {copy_count} 份）");
    let policy_name = policy.display_name();
    let notes = vec![
        format!("BLAKE3：{short_hash}…"),
        format!("精确字节数：{logical_size} B"),
        format!("同组副本数：{copy_count}"),
        format!("保留策略：{policy_name}"),
    ];
    let mut out = Vec::with_capacity(copy_count);
    for (idx, entry) in group.into_iter().enumerate() {
        let is_primary = idx == 0;
        let path_str = entry.path.to_string_lossy().to_string();
        let title = entry
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&primary_name)
            .to_string();
        let (subcategory, risk, action, reason) = if is_primary {
            (
                "受保护主副本",
                CleanupRiskLevel::Protected,
                CleanupActionKind::AdvisoryOnly,
                format!(
                    "同组共 {copy_count} 份完全一致文件（BLAKE3 校验一致），按「{policy_name}」策略保留为主副本"
                ),
            )
        } else {
            (
                "完全重复副本",
                CleanupRiskLevel::Safe,
                CleanupActionKind::MoveToTrash,
                format!("与主副本「{primary_name}」字节 100% 一致，可安全移入废纸篓释放空间"),
            )
        };
        out.push(CleanupItem {
            id: format!("dup:{short_hash}:{path_str}"),
            category: CleanupCategory::DuplicateFiles,
            subcategory: subcategory.to_string(),
            title,
            target_path: path_str.clone(),
            resource_id: path_str,
            size_bytes: entry.disk_size,
            last_modified_epoch_secs: entry.mtime_secs,
            inactive_days: entry.mtime_secs.map(|ts| days_since(ts, now)),
            risk,
            action,
            recommended_selected: !is_primary,
            reason,
            rebuild_hint: Some("移入废纸篓可随时还原，且同组严格保留 1 份主副本".to_string()),
            group_id: Some(group_id.clone()),
            group_title: Some(group_title.clone()),
            is_group_primary: is_primary,
            project_root: None,
            protection_reason: is_primary
                .then(|| format!("按「{policy_name}」策略保留的唯一主副本")),
            metadata_notes: notes.clone(),
        });
    }
    out
}

/// 根据指定保留策略对比两个重复文件副本的保留优先级（升序首位将被保留为主副本）。
fn compare_entries_by_policy(
    a: &FileEntry,
    b: &FileEntry,
    home_docs: Option<&Path>,
    policy: DuplicateRetentionPolicy,
) -> Ordering {
    let (a_mod, b_mod) = (
        a.mtime_nanos.unwrap_or(i128::MIN),
        b.mtime_nanos.unwrap_or(i128::MIN),
    );
    let (a_cre, b_cre) = (
        a.ctime_nanos.or(a.mtime_nanos).unwrap_or(i128::MAX),
        b.ctime_nanos.or(b.mtime_nanos).unwrap_or(i128::MAX),
    );
    let rank = || primary_keep_rank(&a.path, home_docs).cmp(&primary_keep_rank(&b.path, home_docs));
    match policy {
        DuplicateRetentionPolicy::NewestModified => b_mod
            .cmp(&a_mod)
            .then_with(rank)
            .then_with(|| a.path.cmp(&b.path)),
        DuplicateRetentionPolicy::OldestCreated => a_cre
            .cmp(&b_cre)
            .then_with(rank)
            .then_with(|| a.path.cmp(&b.path)),
        DuplicateRetentionPolicy::ShortestPath => a
            .path
            .components()
            .count()
            .cmp(&b.path.components().count())
            .then_with(|| a.path.as_os_str().len().cmp(&b.path.as_os_str().len()))
            .then_with(|| a.path.cmp(&b.path)),
        DuplicateRetentionPolicy::PreferDocuments => rank()
            .then_with(|| b_mod.cmp(&a_mod))
            .then_with(|| a.path.cmp(&b.path)),
    }
}

/// 并行遍历给定根目录集合，跳过高噪音工具缓存、云端占位与硬链接并收集满足体积阈值的候选文件。
fn collect_candidate_files(
    directories: &[PathBuf],
    config: &CleanupConfig,
    cancel: Option<&AtomicBool>,
) -> Vec<FileEntry> {
    let home_library = std::env::var_os("HOME").map(|h| {
        let lib = PathBuf::from(h).join("Library");
        fs::canonicalize(&lib).unwrap_or(lib)
    });
    let ctx = CollectContext {
        config,
        has_ignores: !config.ignored_paths.is_empty(),
        home_library,
        cancel,
        seen_dirs: std::array::from_fn(|_| Mutex::new(HashSet::new())),
        seen_files: std::array::from_fn(|_| Mutex::new(HashSet::new())),
    };
    let roots: Vec<(PathBuf, u64)> = directories
        .iter()
        .filter_map(|dir| {
            if is_cancelled(cancel)
                || !dir.is_dir()
                || (ctx.has_ignores && config.is_ignored(&dir.to_string_lossy()))
            {
                return None;
            }
            let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            let meta = fs::symlink_metadata(&canon).ok()?;
            let ok = !(ctx.has_ignores && config.is_ignored(&canon.to_string_lossy()))
                && meta.is_dir()
                && claim_inode(&ctx.seen_dirs, meta.dev(), meta.ino());
            ok.then_some((canon, meta.dev()))
        })
        .collect();
    roots
        .par_iter()
        .flat_map_iter(|(root, dev)| walk_dir_parallel(root, *dev, (0, 0), &ctx))
        .collect()
}

/// 在浅层分叉窗口内通过 Rayon 并行扇出收集候选文件，超限后转入显式栈迭代遍历。
fn walk_dir_parallel(
    dir: &Path,
    root_dev: u64,
    depth_state: (usize, usize),
    ctx: &CollectContext<'_>,
) -> Vec<FileEntry> {
    let (depth, splits) = depth_state;
    if is_cancelled(ctx.cancel) {
        return Vec::new();
    }
    if splits >= PARALLEL_SPLIT_LIMIT || depth >= PARALLEL_MAX_DEPTH {
        let mut stack = vec![dir.to_path_buf()];
        let mut entries = Vec::new();
        while let Some(cur) = stack.pop() {
            if is_cancelled(ctx.cancel) {
                return Vec::new();
            }
            stack.extend(scan_single_dir(&cur, root_dev, ctx, &mut entries));
        }
        return entries;
    }

    let mut local_entries = Vec::new();
    let subdirs = scan_single_dir(dir, root_dev, ctx, &mut local_entries);
    if is_cancelled(ctx.cancel) || subdirs.is_empty() {
        return local_entries;
    }
    let fanout = subdirs.len() >= 2;
    let next_state = (depth + 1, splits + usize::from(fanout));
    if fanout {
        local_entries.extend(
            subdirs
                .par_iter()
                .flat_map_iter(|sub| walk_dir_parallel(sub, root_dev, next_state, ctx))
                .collect::<Vec<_>>(),
        );
    } else {
        for sub in &subdirs {
            local_entries.extend(walk_dir_parallel(sub, root_dev, next_state, ctx));
        }
    }
    local_entries
}

/// 扫描单个目录的直接子项，利用 dirent 类型快路径跳过符号链接与排除目录并收集候选文件。
fn scan_single_dir(
    dir: &Path,
    root_dev: u64,
    ctx: &CollectContext<'_>,
    entries: &mut Vec<FileEntry>,
) -> Vec<PathBuf> {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut subdirs = Vec::new();
    for item in read_dir.flatten() {
        if is_cancelled(ctx.cancel) {
            return Vec::new();
        }
        if let Ok(ft) = item.file_type()
            && !ft.is_symlink()
        {
            if ft.is_dir() {
                subdirs.extend(accept_subdir(&item, root_dev, ctx));
            } else if ft.is_file() {
                entries.extend(accept_candidate_file(&item, ctx));
            }
        }
    }
    subdirs
}

/// 校验子目录未被排除、位于同卷设备边界且尚未访问，通过后返回规范子目录路径。
fn accept_subdir(item: &DirEntry, root_dev: u64, ctx: &CollectContext<'_>) -> Option<PathBuf> {
    let raw_name = item.file_name();
    let name = raw_name.to_str()?;
    let extra = EXTRA_SKIPPED_DIR_SET
        .get_or_init(|| EXTRA_SKIPPED_DIRS_SPEC.split('|').collect::<HashSet<_>>());
    if is_skipped_scan_dir(name, Path::new(name)) || extra.contains(name) {
        return None;
    }
    let path = item.path();
    if ctx.home_library.as_deref() == Some(path.as_path())
        || (ctx.has_ignores && ctx.config.is_ignored(&path.to_string_lossy()))
    {
        return None;
    }
    let meta = item.metadata().ok()?;
    let valid = !meta.file_type().is_symlink()
        && meta.is_dir()
        && meta.dev() == root_dev
        && claim_inode(&ctx.seen_dirs, meta.dev(), meta.ino());
    valid.then_some(path)
}

/// 校验单个常规文件，跳过元数据噪声、云端占位、小体积与硬链接同 inode 副本后构造候选项。
fn accept_candidate_file(item: &DirEntry, ctx: &CollectContext<'_>) -> Option<FileEntry> {
    let raw_name = item.file_name();
    let name = raw_name.to_str()?;
    if name == ".DS_Store" || name.starts_with("._") {
        return None;
    }
    let meta = item.metadata().ok()?;
    let logical_size = meta.len();
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || is_dataless_file(&meta)
        || logical_size < ctx.config.duplicate_min_bytes
    {
        return None;
    }
    let disk_size = file_disk_bytes(&meta);
    if disk_size == 0 {
        return None;
    }
    let path = item.path();
    if (ctx.has_ignores && ctx.config.is_ignored(&path.to_string_lossy()))
        || !claim_inode(&ctx.seen_files, meta.dev(), meta.ino())
    {
        return None;
    }
    let to_ns = |ts: std::io::Result<SystemTime>| {
        ts.ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
    };
    let mtime_nanos = to_ns(meta.modified());
    Some(FileEntry {
        path,
        logical_size,
        disk_size,
        mtime_secs: mtime_nanos.map(|ns| (ns / 1_000_000_000) as i64),
        mtime_nanos,
        ctime_nanos: to_ns(meta.created()),
    })
}

/// 向 64 分片并发去重集合登记 `(dev, ino)`，仅首次出现时返回 `true`。
fn claim_inode(shards: &InodeShards, dev: u64, ino: u64) -> bool {
    let idx = ((ino ^ dev.wrapping_mul(DEV_HASH_MIX)) as usize) & INODE_SHARD_MASK;
    shards[idx]
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert((dev, ino))
}

/// 通过单次无偏移状态 `pread` 读取首中尾采样区间并计算快速摘要值。
fn compute_quick_hash(path: &Path, size: u64, cancel: Option<&AtomicBool>) -> Option<[u8; 32]> {
    if is_cancelled(cancel) {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());
    let mut buf = [0u8; QUICK_SAMPLE_BYTES];
    let read_at = |offset: u64, out: &mut [u8]| loop {
        match file.read_at(out, offset) {
            Ok(n) => return Some(n),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    let head_len = read_at(0, &mut buf)?;
    hasher.update(&buf[..head_len]);
    let mid = (size > (QUICK_SAMPLE_BYTES as u64) * 2)
        .then(|| (size / 2).saturating_sub((QUICK_SAMPLE_BYTES / 2) as u64));
    let tail =
        (size > QUICK_SAMPLE_BYTES as u64).then(|| size.saturating_sub(QUICK_SAMPLE_BYTES as u64));
    for offset in [mid, tail].into_iter().flatten() {
        if let Some(n) = read_at(offset, &mut buf) {
            hasher.update(&buf[..n]);
        }
    }
    Some(*hasher.finalize().as_bytes())
}

/// 流式计算整个文件内容的原始 32 字节 BLAKE3 摘要并在读取循环中高频响应取消信号。
fn compute_full_hash(path: &Path, size: u64, cancel: Option<&AtomicBool>) -> Option<[u8; 32]> {
    if is_cancelled(cancel) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    #[cfg(target_os = "macos")]
    if size >= NOCACHE_THRESHOLD_BYTES {
        use std::os::unix::io::AsRawFd;
        let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) };
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; (size as usize).clamp(QUICK_SAMPLE_BYTES, FULL_HASH_BUF_BYTES)];
    while !is_cancelled(cancel) {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            return Some(*hasher.finalize().as_bytes());
        }
        hasher.update(&buf[..n]);
    }
    None
}

/// 判断可选取消标记是否已被触发。
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
}

/// 计算单个重复副本在优先文稿策略下的保留优先级元组，仅检查父目录分段以避免文件名误匹配。
fn primary_keep_rank(path: &Path, home_docs: Option<&Path>) -> (u8, u8, usize, usize) {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let has_paren = name.match_indices('(').any(|(i, _)| {
        name[i + 1..]
            .split_once(')')
            .is_some_and(|(s, _)| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
    });
    let copy_like = has_paren
        || [" copy", "副本", "-copy", "_copy"]
            .iter()
            .any(|k| name.contains(k));
    let has_seg = |target: &str| {
        path.parent().is_some_and(|p| {
            p.components()
                .any(|c| c.as_os_str().eq_ignore_ascii_case(target))
        })
    };
    let loc = if home_docs.is_some_and(|d| path.starts_with(d)) || has_seg("Documents") {
        0
    } else if has_seg("Downloads") {
        2
    } else {
        1
    };
    (
        loc,
        u8::from(copy_like),
        path.components().count(),
        name.len(),
    )
}

#[cfg(test)]
#[path = "duplicates_tests.rs"]
mod tests;
