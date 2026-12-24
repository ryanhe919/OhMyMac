//! 长期未修改大文件的目录遍历与清理项生成。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    days_since, file_disk_bytes, is_macos_package_bundle, mtime_epoch_secs, now_epoch_secs,
};

const MAX_LARGE_FILE_RESULTS: usize = 100; // 大文件扫描结果返回的最大条目数
const BYTES_PER_MIB: u64 = 1_048_576; // 字节与兆字节之间的换算基数

/// 封装大文件遍历过程中的去重状态与结果集合。
struct LargeFileScanState<'a> {
    config: &'a CleanupConfig,
    now: i64,
    visited_files: HashSet<PathBuf>,
    stack: Vec<PathBuf>,
    items: Vec<CleanupItem>,
}

/// 扫描指定目录中超出体积阈值且长期未修改的文件。
pub fn scan_large_old_files(directories: &[PathBuf], config: &CleanupConfig) -> Vec<CleanupItem> {
    let mut visited_dirs = HashSet::new();
    let mut state = LargeFileScanState {
        config,
        now: now_epoch_secs(),
        visited_files: HashSet::new(),
        stack: directories.to_vec(),
        items: Vec::new(),
    };

    while let Some(dir) = state.stack.pop() {
        if !dir.is_dir() || config.is_ignored(&dir.to_string_lossy()) {
            continue;
        }
        let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canon_dir) {
            continue;
        }
        scan_single_directory(&dir, &mut state);
    }

    state.items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    state.items.truncate(MAX_LARGE_FILE_RESULTS);
    state.items
}

/// 遍历单个目录并收集子目录及符合条件的大文件条目。
fn scan_single_directory(dir: &Path, state: &mut LargeFileScanState<'_>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let path_str = path.to_string_lossy().to_string();
        if state.config.is_ignored(&path_str) {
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
            if !should_skip_directory(name, &path) {
                state.stack.push(path);
            }
        } else if meta.is_file()
            && let Some(item) = build_large_old_file_item(&path, name, &meta, state)
        {
            state.items.push(item);
        }
    }
}

/// 判断目录是否属于无需深入遍历的忽略目录或应用包。
fn should_skip_directory(name: &str, path: &Path) -> bool {
    matches!(name, ".git" | ".Trash" | "node_modules" | ".venv") || is_macos_package_bundle(path)
}

/// 评估单个文件是否满足大且陈旧条件并构造对应清理项。
fn build_large_old_file_item(
    path: &Path,
    name: &str,
    meta: &fs::Metadata,
    state: &mut LargeFileScanState<'_>,
) -> Option<CleanupItem> {
    let disk_size = file_disk_bytes(meta);
    if disk_size < state.config.large_file_min_bytes {
        return None;
    }
    let mtime = mtime_epoch_secs(path)?;
    let inactive = days_since(mtime, state.now);
    if inactive < state.config.large_file_inactive_days {
        return None;
    }
    let canon_file = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !state.visited_files.insert(canon_file) {
        return None;
    }

    let path_str = path.to_string_lossy().to_string();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_else(|| "大文件".to_string());

    Some(CleanupItem {
        id: format!("large:{path_str}"),
        category: CleanupCategory::LargeOldFiles,
        subcategory: format!("陈旧大文件 ({ext})"),
        title: name.to_string(),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes: disk_size,
        last_modified_epoch_secs: Some(mtime),
        inactive_days: Some(inactive),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: format!(
            "单个文件体积超过 {} MB 且已 {inactive} 天未修改（阈值 {} 天），请按需确认是否归档或清理",
            state.config.large_file_min_bytes / BYTES_PER_MIB,
            state.config.large_file_inactive_days
        ),
        rebuild_hint: Some("移入废纸篓可随时还原；重要视频/镜像建议先备份至外置盘".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("文件格式：{ext}"),
            format!("距上次修改：{inactive} 天"),
        ],
    })
}
