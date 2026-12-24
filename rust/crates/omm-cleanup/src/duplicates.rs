use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    days_since, file_disk_bytes, is_macos_package_bundle, mtime_epoch_secs, now_epoch_secs,
};
use rayon::prelude::*;

const QUICK_SAMPLE_BYTES: usize = 8192;
const FULL_HASH_BUF_BYTES: usize = 65536;

#[derive(Debug, Clone)]
struct FileEntry {
    path: PathBuf,
    logical_size: u64,
    disk_size: u64,
    mtime_secs: Option<i64>,
}

/// Scans configured directories (default ~/Documents & ~/Downloads) for byte-identical duplicate files
/// using a 3-stage pipeline: size grouping -> quick head/mid/tail BLAKE3 -> full streaming BLAKE3.
pub fn scan_duplicate_files(directories: &[PathBuf], config: &CleanupConfig) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let files = collect_candidate_files(directories, config);

    // Stage 1: Group by exact logical file length
    let mut by_size: HashMap<u64, Vec<FileEntry>> = HashMap::new();
    for entry in files {
        by_size.entry(entry.logical_size).or_default().push(entry);
    }
    let size_candidates: Vec<FileEntry> = by_size
        .into_values()
        .filter(|group| group.len() >= 2)
        .flatten()
        .collect();

    if size_candidates.is_empty() {
        return Vec::new();
    }

    // Stage 2: Parallel quick hash (size + head/middle/tail 8KB slices)
    let quick_hashed: Vec<(u64, [u8; 32], FileEntry)> = size_candidates
        .into_par_iter()
        .filter_map(|entry| {
            let qh = compute_quick_hash(&entry.path, entry.logical_size)?;
            Some((entry.logical_size, qh, entry))
        })
        .collect();

    let mut by_quick: HashMap<(u64, [u8; 32]), Vec<FileEntry>> = HashMap::new();
    for (size, qh, entry) in quick_hashed {
        by_quick.entry((size, qh)).or_default().push(entry);
    }
    let quick_candidates: Vec<FileEntry> = by_quick
        .into_values()
        .filter(|group| group.len() >= 2)
        .flatten()
        .collect();

    if quick_candidates.is_empty() {
        return Vec::new();
    }

    // Stage 3: Parallel full streaming BLAKE3 hash for 100% byte-identical certainty
    let full_hashed: Vec<(u64, String, FileEntry)> = quick_candidates
        .into_par_iter()
        .filter_map(|entry| {
            let full = compute_full_hash(&entry.path)?;
            Some((entry.logical_size, full, entry))
        })
        .collect();

    let mut by_full: HashMap<(u64, String), Vec<FileEntry>> = HashMap::new();
    for (size, hash_hex, entry) in full_hashed {
        by_full.entry((size, hash_hex)).or_default().push(entry);
    }

    let home_docs = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Documents"));
    let mut items = Vec::new();

    for ((logical_size, hash_hex), mut group) in by_full {
        if group.len() < 2 {
            continue;
        }
        // Rank copies to determine the single recommended primary copy to KEEP
        group.sort_by(|a, b| {
            primary_keep_rank(&a.path, home_docs.as_deref())
                .cmp(&primary_keep_rank(&b.path, home_docs.as_deref()))
                .then_with(|| a.mtime_secs.cmp(&b.mtime_secs))
                .then_with(|| a.path.cmp(&b.path))
        });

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

        for (idx, entry) in group.into_iter().enumerate() {
            let is_primary = idx == 0;
            let path_str = entry.path.to_string_lossy().to_string();
            let file_name = entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&primary_name)
                .to_string();
            let inactive = entry.mtime_secs.map(|ts| days_since(ts, now));

            let reason = if is_primary {
                format!(
                    "同组共 {copy_count} 份完全一致文件（BLAKE3 校验一致），建议保留此份为主副本"
                )
            } else {
                format!("与主副本「{primary_name}」字节 100% 一致，可安全移入废纸篓释放空间")
            };

            items.push(CleanupItem {
                id: format!("dup:{short_hash}:{path_str}"),
                category: CleanupCategory::DuplicateFiles,
                subcategory: if is_primary {
                    "建议保留副本".to_string()
                } else {
                    "完全重复副本".to_string()
                },
                title: file_name,
                target_path: path_str.clone(),
                resource_id: path_str,
                size_bytes: entry.disk_size,
                last_modified_epoch_secs: entry.mtime_secs,
                inactive_days: inactive,
                risk: CleanupRiskLevel::Safe,
                action: CleanupActionKind::MoveToTrash,
                recommended_selected: !is_primary,
                reason,
                rebuild_hint: Some("移入废纸篓可随时还原，且同组至少保留 1 份主副本".to_string()),
                group_id: Some(group_id.clone()),
                group_title: Some(group_title.clone()),
                is_group_primary: is_primary,
                project_root: None,
                protection_reason: None,
                metadata_notes: vec![
                    format!("BLAKE3：{short_hash}…"),
                    format!("精确字节数：{logical_size} B"),
                    format!("同组副本数：{copy_count}"),
                ],
            });
        }
    }

    // Sort groups by reclaimable size descending, keeping primary copy first inside each group
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.group_id.cmp(&b.group_id))
            .then_with(|| b.is_group_primary.cmp(&a.is_group_primary))
            .then_with(|| a.target_path.cmp(&b.target_path))
    });

    items
}

fn collect_candidate_files(directories: &[PathBuf], config: &CleanupConfig) -> Vec<FileEntry> {
    let mut entries = Vec::new();
    let mut visited_files = HashSet::new();
    let mut visited_dirs = HashSet::new();
    let mut stack: Vec<PathBuf> = directories.to_vec();

    while let Some(dir) = stack.pop() {
        if !dir.is_dir() || config.is_ignored(&dir.to_string_lossy()) {
            continue;
        }
        let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canon_dir) {
            continue;
        }

        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };

        for item in read_dir.flatten() {
            let path = item.path();
            if config.is_ignored(&path.to_string_lossy()) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if meta.is_dir() {
                if name == ".git"
                    || name == ".Trash"
                    || name == "node_modules"
                    || name == ".venv"
                    || name == "venv"
                    || is_macos_package_bundle(&path)
                {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                if name == ".DS_Store" || name.starts_with("._") {
                    continue;
                }
                let logical_size = meta.len();
                if logical_size < config.duplicate_min_bytes {
                    continue;
                }
                let canon_file = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if !visited_files.insert(canon_file) {
                    continue;
                }
                entries.push(FileEntry {
                    path: path.clone(),
                    logical_size,
                    disk_size: file_disk_bytes(&meta),
                    mtime_secs: mtime_epoch_secs(&path),
                });
            }
        }
    }

    entries
}

fn compute_quick_hash(path: &Path, size: u64) -> Option<[u8; 32]> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = [0u8; QUICK_SAMPLE_BYTES];

    // Head
    let n = file.read(&mut buf).ok()?;
    hasher.update(&buf[..n]);

    // Middle
    if size > (QUICK_SAMPLE_BYTES as u64) * 2 {
        let mid = (size / 2).saturating_sub((QUICK_SAMPLE_BYTES / 2) as u64);
        if file.seek(SeekFrom::Start(mid)).is_ok()
            && let Ok(n) = file.read(&mut buf)
        {
            hasher.update(&buf[..n]);
        }
    }

    // Tail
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

fn compute_full_hash(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_HASH_BUF_BYTES];

    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

/// Lower tuple sorts earlier => preferred primary copy to KEEP.
fn primary_keep_rank(path: &Path, home_docs: Option<&Path>) -> (u8, u8, usize, usize) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();

    // 1. Prefer files without copy suffixes like ` (1)`, ` copy`, ` 副本`
    let looks_like_copy = file_name.contains(" copy")
        || file_name.contains("副本")
        || file_name.contains("-copy")
        || file_name.contains("_copy")
        || has_parenthesized_copy_number(&file_name);
    let copy_penalty = if looks_like_copy { 1 } else { 0 };

    // 2. Prefer Documents over Downloads / other scratch folders
    let location_rank = if let Some(docs) = home_docs
        && path.starts_with(docs)
    {
        0
    } else if path.to_string_lossy().contains("/Downloads/") {
        2
    } else {
        1
    };

    let depth = path.components().count();
    let name_len = file_name.len();

    (copy_penalty, location_rank, depth, name_len)
}

fn has_parenthesized_copy_number(stem: &str) -> bool {
    // Matches "... (1).dmg", "... (2).pdf", "...(1)"
    let bytes = stem.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'(' {
            let rest = &stem[i + 1..];
            if let Some(end) = rest.find(')') {
                let inner = &rest[..end];
                if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_exact_duplicates_and_keeps_primary_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let docs = tmp.path().join("Documents");
        let downloads = tmp.path().join("Downloads");
        fs::create_dir_all(&docs).unwrap();
        fs::create_dir_all(&downloads).unwrap();

        let payload = vec![0xABu8; 32_768];
        fs::write(docs.join("report.pdf"), &payload).unwrap();
        fs::write(downloads.join("report (1).pdf"), &payload).unwrap();
        fs::write(downloads.join("different.pdf"), vec![0xCDu8; 32_768]).unwrap();

        let mut cfg = CleanupConfig::default_macos();
        cfg.duplicate_min_bytes = 1024;

        let items = scan_duplicate_files(&[docs, downloads], &cfg);
        assert_eq!(items.len(), 2);

        let primary = items.iter().find(|i| i.is_group_primary).unwrap();
        let dup = items.iter().find(|i| !i.is_group_primary).unwrap();

        assert_eq!(primary.title, "report.pdf");
        assert!(!primary.recommended_selected);
        assert_eq!(dup.title, "report (1).pdf");
        assert!(dup.recommended_selected);
        assert_eq!(primary.group_id, dup.group_id);
    }
}
