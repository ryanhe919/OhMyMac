//! 基于多阶段摘要校验的完全重复文件扫描、可切换主副本保留策略与中途取消支持。

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::UNIX_EPOCH;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    DuplicateRetentionPolicy,
};
use omm_scanner::{
    days_since, file_disk_bytes, is_macos_package_bundle, mtime_epoch_secs, now_epoch_secs,
};
use rayon::prelude::*;

const QUICK_SAMPLE_BYTES: usize = 8192; // 快速摘要单段采样字节长度
const FULL_HASH_BUF_BYTES: usize = 65536; // 全量流式校验读取缓冲区大小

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

impl FileEntry {
    /// 返回用于最早创建策略比较的亚秒级创建时间戳，缺省回退至修改时间。
    fn effective_created_nanos(&self) -> i128 {
        self.ctime_nanos.or(self.mtime_nanos).unwrap_or(i128::MAX)
    }

    /// 返回用于最新修改策略比较的亚秒级修改时间戳。
    fn effective_modified_nanos(&self) -> i128 {
        self.mtime_nanos.unwrap_or(i128::MIN)
    }
}

/// 封装候选文件采集过程中的目录栈、去重状态与取消信号。
struct CandidateCollectState<'a> {
    config: &'a CleanupConfig,
    cancel: Option<&'a AtomicBool>,
    visited_files: HashSet<PathBuf>,
    stack: Vec<PathBuf>,
    entries: Vec<FileEntry>,
}

/// 封装重复文件分组构建清理项所需的共享上下文。
struct DuplicateGroupContext<'a> {
    logical_size: u64,
    short_hash: &'a str,
    group_id: &'a str,
    group_title: &'a str,
    primary_name: &'a str,
    copy_count: usize,
    policy: DuplicateRetentionPolicy,
    now: i64,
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

/// 支持中途取消信号的指定策略三阶段 BLAKE3 重复文件扫描入口。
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
    let size_candidates = filter_by_duplicate_size(files);
    if size_candidates.is_empty() || is_cancelled(cancel) {
        return Vec::new();
    }

    let quick_candidates = filter_by_quick_hash(size_candidates, cancel);
    if quick_candidates.is_empty() || is_cancelled(cancel) {
        return Vec::new();
    }

    let by_full = group_by_full_hash(quick_candidates, cancel);
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let home_docs = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Documents"));
    let mut items = Vec::new();

    for ((logical_size, hash_hex), group) in by_full {
        if group.len() < 2 {
            continue;
        }
        items.extend(build_duplicate_group_items(
            logical_size,
            &hash_hex,
            group,
            home_docs.as_deref(),
            policy,
            now,
        ));
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.group_id.cmp(&b.group_id))
            .then_with(|| b.is_group_primary.cmp(&a.is_group_primary))
            .then_with(|| a.target_path.cmp(&b.target_path))
    });

    items
}

/// 筛选出逻辑字节长度至少出现两次的候选文件集合。
fn filter_by_duplicate_size(files: Vec<FileEntry>) -> Vec<FileEntry> {
    let mut by_size: HashMap<u64, Vec<FileEntry>> = HashMap::new();
    for entry in files {
        by_size.entry(entry.logical_size).or_default().push(entry);
    }
    by_size
        .into_values()
        .filter(|group| group.len() >= 2)
        .flatten()
        .collect()
}

/// 筛选出快速抽样摘要一致且数量不少于两份的候选文件集合。
fn filter_by_quick_hash(
    size_candidates: Vec<FileEntry>,
    cancel: Option<&AtomicBool>,
) -> Vec<FileEntry> {
    let quick_hashed: Vec<(u64, [u8; 32], FileEntry)> = size_candidates
        .into_par_iter()
        .filter_map(|entry| {
            if is_cancelled(cancel) {
                return None;
            }
            let qh = compute_quick_hash(&entry.path, entry.logical_size)?;
            Some((entry.logical_size, qh, entry))
        })
        .collect();

    let mut by_quick: HashMap<(u64, [u8; 32]), Vec<FileEntry>> = HashMap::new();
    for (size, qh, entry) in quick_hashed {
        by_quick.entry((size, qh)).or_default().push(entry);
    }
    by_quick
        .into_values()
        .filter(|group| group.len() >= 2)
        .flatten()
        .collect()
}

/// 计算候选文件全量摘要并按精确体积与摘要值进行分组。
fn group_by_full_hash(
    quick_candidates: Vec<FileEntry>,
    cancel: Option<&AtomicBool>,
) -> HashMap<(u64, String), Vec<FileEntry>> {
    let full_hashed: Vec<(u64, String, FileEntry)> = quick_candidates
        .into_par_iter()
        .filter_map(|entry| {
            if is_cancelled(cancel) {
                return None;
            }
            let full = compute_full_hash(&entry.path, cancel)?;
            Some((entry.logical_size, full, entry))
        })
        .collect();

    let mut by_full: HashMap<(u64, String), Vec<FileEntry>> = HashMap::new();
    for (size, hash_hex, entry) in full_hashed {
        by_full.entry((size, hash_hex)).or_default().push(entry);
    }
    by_full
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
    let ctx = DuplicateGroupContext {
        logical_size,
        short_hash,
        group_id: &group_id,
        group_title: &group_title,
        primary_name: &primary_name,
        copy_count,
        policy,
        now,
    };

    group
        .into_iter()
        .enumerate()
        .map(|(idx, entry)| build_duplicate_entry_item(entry, idx == 0, &ctx))
        .collect()
}

/// 根据指定保留策略对比两个重复文件副本的保留优先级（升序首位将被保留为主副本）。
fn compare_entries_by_policy(
    a: &FileEntry,
    b: &FileEntry,
    home_docs: Option<&Path>,
    policy: DuplicateRetentionPolicy,
) -> Ordering {
    match policy {
        DuplicateRetentionPolicy::NewestModified => b
            .effective_modified_nanos()
            .cmp(&a.effective_modified_nanos())
            .then_with(|| {
                primary_keep_rank(&a.path, home_docs).cmp(&primary_keep_rank(&b.path, home_docs))
            })
            .then_with(|| a.path.cmp(&b.path)),
        DuplicateRetentionPolicy::OldestCreated => a
            .effective_created_nanos()
            .cmp(&b.effective_created_nanos())
            .then_with(|| {
                primary_keep_rank(&a.path, home_docs).cmp(&primary_keep_rank(&b.path, home_docs))
            })
            .then_with(|| a.path.cmp(&b.path)),
        DuplicateRetentionPolicy::ShortestPath => a
            .path
            .components()
            .count()
            .cmp(&b.path.components().count())
            .then_with(|| a.path.as_os_str().len().cmp(&b.path.as_os_str().len()))
            .then_with(|| a.path.cmp(&b.path)),
        DuplicateRetentionPolicy::PreferDocuments => primary_keep_rank(&a.path, home_docs)
            .cmp(&primary_keep_rank(&b.path, home_docs))
            .then_with(|| {
                b.effective_modified_nanos()
                    .cmp(&a.effective_modified_nanos())
            })
            .then_with(|| a.path.cmp(&b.path)),
    }
}

/// 将单个重复文件副本转换为对应的清理项结构并保证主副本不可自动删除。
fn build_duplicate_entry_item(
    entry: FileEntry,
    is_primary: bool,
    ctx: &DuplicateGroupContext<'_>,
) -> CleanupItem {
    let path_str = entry.path.to_string_lossy().to_string();
    let file_name = entry
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(ctx.primary_name)
        .to_string();
    let inactive = entry.mtime_secs.map(|ts| days_since(ts, ctx.now));

    let reason = if is_primary {
        format!(
            "同组共 {} 份完全一致文件（BLAKE3 校验一致），按「{}」策略保留为主副本",
            ctx.copy_count,
            ctx.policy.display_name()
        )
    } else {
        format!(
            "与主副本「{}」字节 100% 一致，可安全移入废纸篓释放空间",
            ctx.primary_name
        )
    };

    CleanupItem {
        id: format!("dup:{}:{path_str}", ctx.short_hash),
        category: CleanupCategory::DuplicateFiles,
        subcategory: if is_primary {
            "受保护主副本".to_string()
        } else {
            "完全重复副本".to_string()
        },
        title: file_name,
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes: entry.disk_size,
        last_modified_epoch_secs: entry.mtime_secs,
        inactive_days: inactive,
        risk: if is_primary {
            CleanupRiskLevel::Protected
        } else {
            CleanupRiskLevel::Safe
        },
        action: if is_primary {
            CleanupActionKind::AdvisoryOnly
        } else {
            CleanupActionKind::MoveToTrash
        },
        recommended_selected: !is_primary,
        reason,
        rebuild_hint: Some("移入废纸篓可随时还原，且同组严格保留 1 份主副本".to_string()),
        group_id: Some(ctx.group_id.to_string()),
        group_title: Some(ctx.group_title.to_string()),
        is_group_primary: is_primary,
        project_root: None,
        protection_reason: if is_primary {
            Some(format!(
                "按「{}」策略保留的唯一主副本",
                ctx.policy.display_name()
            ))
        } else {
            None
        },
        metadata_notes: vec![
            format!("BLAKE3：{}…", ctx.short_hash),
            format!("精确字节数：{} B", ctx.logical_size),
            format!("同组副本数：{}", ctx.copy_count),
            format!("保留策略：{}", ctx.policy.display_name()),
        ],
    }
}

/// 递归遍历给定目录收集满足最小体积阈值的候选文件并响应取消信号。
fn collect_candidate_files(
    directories: &[PathBuf],
    config: &CleanupConfig,
    cancel: Option<&AtomicBool>,
) -> Vec<FileEntry> {
    let mut visited_dirs = HashSet::new();
    let mut state = CandidateCollectState {
        config,
        cancel,
        visited_files: HashSet::new(),
        stack: directories.to_vec(),
        entries: Vec::new(),
    };

    while let Some(dir) = state.stack.pop() {
        if is_cancelled(state.cancel) {
            break;
        }
        if !dir.is_dir() || config.is_ignored(&dir.to_string_lossy()) {
            continue;
        }
        let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if config.is_ignored(&canon_dir.to_string_lossy()) || !visited_dirs.insert(canon_dir) {
            continue;
        }
        collect_dir_candidates(&dir, &mut state);
    }

    state.entries
}

/// 扫描单个目录下的直接子项并更新待遍历队列与候选文件列表。
fn collect_dir_candidates(dir: &Path, state: &mut CandidateCollectState<'_>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for item in read_dir.flatten() {
        if is_cancelled(state.cancel) {
            return;
        }
        let path = item.path();
        if state.config.is_ignored(&path.to_string_lossy()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };

        if meta.is_dir() {
            if !is_skipped_duplicate_dir(&name, &path) {
                state.stack.push(path);
            }
        } else if meta.is_file() {
            record_candidate_file(path, &name, &meta, state);
        }
    }
}

/// 判断目录是否属于重复文件扫描应跳过的特殊目录或应用包。
fn is_skipped_duplicate_dir(name: &str, path: &Path) -> bool {
    matches!(name, ".git" | ".Trash" | "node_modules" | ".venv" | "venv")
        || is_macos_package_bundle(path)
}

/// 校验单个常规文件并去重加入候选文件集合。
fn record_candidate_file(
    path: PathBuf,
    name: &str,
    meta: &fs::Metadata,
    state: &mut CandidateCollectState<'_>,
) {
    if name == ".DS_Store" || name.starts_with("._") {
        return;
    }
    let logical_size = meta.len();
    if logical_size < state.config.duplicate_min_bytes {
        return;
    }
    let canon_file = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if state.config.is_ignored(&canon_file.to_string_lossy())
        || !state.visited_files.insert(canon_file.clone())
    {
        return;
    }
    let mtime_secs = mtime_epoch_secs(&canon_file);
    let mtime_nanos = extract_modified_epoch_nanos(meta);
    let ctime_nanos = extract_created_epoch_nanos(meta);
    state.entries.push(FileEntry {
        mtime_secs,
        mtime_nanos,
        ctime_nanos,
        disk_size: file_disk_bytes(meta),
        logical_size,
        path: canon_file,
    });
}

/// 从文件元数据中提取亚秒级创建时间（macOS 对应 birthtime）。
fn extract_created_epoch_nanos(meta: &fs::Metadata) -> Option<i128> {
    meta.created()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
}

/// 从文件元数据中提取亚秒级修改时间。
fn extract_modified_epoch_nanos(meta: &fs::Metadata) -> Option<i128> {
    meta.modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
}

/// 计算文件首中尾采样区间的快速摘要值。
fn compute_quick_hash(path: &Path, size: u64) -> Option<[u8; 32]> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = [0u8; QUICK_SAMPLE_BYTES];
    let n = file.read(&mut buf).ok()?;
    hasher.update(&buf[..n]);

    if size > (QUICK_SAMPLE_BYTES as u64) * 2 {
        let mid = (size / 2).saturating_sub((QUICK_SAMPLE_BYTES / 2) as u64);
        if file.seek(SeekFrom::Start(mid)).is_ok()
            && let Ok(n) = file.read(&mut buf)
        {
            hasher.update(&buf[..n]);
        }
    }

    if size > QUICK_SAMPLE_BYTES as u64 {
        let tail = size.saturating_sub(QUICK_SAMPLE_BYTES as u64);
        if file.seek(SeekFrom::Start(tail)).is_ok()
            && let Ok(n) = file.read(&mut buf)
        {
            hasher.update(&buf[..n]);
        }
    }

    Some(*hasher.finalize().as_bytes())
}

/// 流式计算整个文件内容的十六进制摘要字符串并在读取循环中响应取消信号。
fn compute_full_hash(path: &Path, cancel: Option<&AtomicBool>) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_HASH_BUF_BYTES];

    loop {
        if is_cancelled(cancel) {
            return None;
        }
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

/// 判断可选取消标记是否已被触发。
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed))
}

/// 计算单个重复副本在优先文稿策略下的保留优先级元组，仅检查父目录分段以避免文件名误匹配。
fn primary_keep_rank(path: &Path, home_docs: Option<&Path>) -> (u8, u8, usize, usize) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();

    let looks_like_copy = file_name.contains(" copy")
        || file_name.contains("副本")
        || file_name.contains("-copy")
        || file_name.contains("_copy")
        || has_parenthesized_copy_number(&file_name);
    let copy_penalty = u8::from(looks_like_copy);

    let parent = path.parent();
    let in_documents = home_docs.is_some_and(|docs| path.starts_with(docs))
        || parent.is_some_and(|p| {
            p.components()
                .any(|comp| comp.as_os_str().eq_ignore_ascii_case("Documents"))
        });

    let location_rank = if in_documents {
        0
    } else if parent.is_some_and(|p| {
        p.components()
            .any(|comp| comp.as_os_str().eq_ignore_ascii_case("Downloads"))
    }) {
        2
    } else {
        1
    };

    let depth = path.components().count();
    let name_len = file_name.len();

    (location_rank, copy_penalty, depth, name_len)
}

/// 检测文件名中是否包含括号数字形式的副本编号标记。
fn has_parenthesized_copy_number(stem: &str) -> bool {
    let bytes = stem.as_bytes();
    for (idx, byte) in bytes.iter().enumerate() {
        if *byte != b'(' {
            continue;
        }
        let rest = &stem[idx + 1..];
        let Some(end) = rest.find(')') else {
            continue;
        };
        let inner = &rest[..end];
        if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "duplicates_tests.rs"]
mod tests;
