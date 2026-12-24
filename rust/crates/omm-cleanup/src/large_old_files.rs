use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    days_since, file_disk_bytes, is_macos_package_bundle, mtime_epoch_secs, now_epoch_secs,
};

const MAX_LARGE_FILE_RESULTS: usize = 100;

/// Scans configured user directories for large files (>= `large_file_min_bytes`)
/// that have not been modified for at least `large_file_inactive_days`.
pub fn scan_large_old_files(directories: &[PathBuf], config: &CleanupConfig) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let mut visited_dirs = HashSet::new();
    let mut visited_files = HashSet::new();
    let mut stack: Vec<PathBuf> = directories.to_vec();
    let mut items = Vec::new();

    while let Some(dir) = stack.pop() {
        if !dir.is_dir() || config.is_ignored(&dir.to_string_lossy()) {
            continue;
        }
        let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canon_dir) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let path_str = path.to_string_lossy().to_string();
            if config.is_ignored(&path_str) {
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
                    || is_macos_package_bundle(&path)
                {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                let disk_size = file_disk_bytes(&meta);
                if disk_size < config.large_file_min_bytes {
                    continue;
                }
                let Some(mtime) = mtime_epoch_secs(&path) else {
                    continue;
                };
                let inactive = days_since(mtime, now);
                if inactive < config.large_file_inactive_days {
                    continue;
                }
                let canon_file = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if !visited_files.insert(canon_file) {
                    continue;
                }

                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| format!(".{}", e.to_lowercase()))
                    .unwrap_or_else(|| "大文件".to_string());

                items.push(CleanupItem {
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
                        config.large_file_min_bytes / 1_048_576,
                        config.large_file_inactive_days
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
                });
            }
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items.truncate(MAX_LARGE_FILE_RESULTS);
    items
}
