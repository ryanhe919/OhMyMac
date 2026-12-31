//! 长期未修改大文件的目录遍历、多维分档标注、中途取消支持与清理项生成。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    ClutterAgeBucket, ClutterFileKind, ClutterSizeBucket,
};
use omm_scanner::{
    days_since, file_disk_bytes, is_dataless_file, mtime_epoch_secs, now_epoch_secs,
};

use crate::config::is_skipped_scan_dir;

const MAX_LARGE_FILE_RESULTS: usize = 250; // 大文件扫描结果返回的最大条目数
const BYTES_PER_MB: u64 = 1_000_000; // 十进制兆字节换算基数（与 macOS Finder 对齐）

/// 封装大文件遍历过程中的阈值配置、去重状态、取消信号与结果集合。
struct LargeFileScanState<'a> {
    config: &'a CleanupConfig,
    min_bytes: u64,
    min_inactive_days: u32,
    now: i64,
    cancel: Option<&'a AtomicBool>,
    visited_files: HashSet<PathBuf>,
    stack: Vec<PathBuf>,
    items: Vec<CleanupItem>,
}

/// 按深度清理配置阈值扫描指定目录中超出体积且长期未修改的文件。
pub fn scan_large_old_files(directories: &[PathBuf], config: &CleanupConfig) -> Vec<CleanupItem> {
    scan_large_old_files_with_thresholds_and_cancel(
        directories,
        config,
        config.large_file_min_bytes,
        config.large_file_inactive_days,
        None,
    )
}

/// 按自定义体积与未活跃天数阈值扫描指定目录中的大旧文件并标注多维分类元信息。
pub fn scan_large_old_files_with_thresholds(
    directories: &[PathBuf],
    config: &CleanupConfig,
    min_bytes: u64,
    min_inactive_days: u32,
) -> Vec<CleanupItem> {
    scan_large_old_files_with_thresholds_and_cancel(
        directories,
        config,
        min_bytes,
        min_inactive_days,
        None,
    )
}

/// 支持中途取消信号的自定义阈值大旧文件扫描入口，统一基于真实磁盘占用字节计算分档。
pub fn scan_large_old_files_with_thresholds_and_cancel(
    directories: &[PathBuf],
    config: &CleanupConfig,
    min_bytes: u64,
    min_inactive_days: u32,
    cancel: Option<&AtomicBool>,
) -> Vec<CleanupItem> {
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let mut visited_dirs = HashSet::new();
    let mut state = LargeFileScanState {
        config,
        min_bytes,
        min_inactive_days,
        now: now_epoch_secs(),
        cancel,
        visited_files: HashSet::new(),
        stack: directories.to_vec(),
        items: Vec::new(),
    };

    while let Some(dir) = state.stack.pop() {
        if is_cancelled(state.cancel) {
            return Vec::new();
        }
        if !dir.is_dir() || config.is_ignored(&dir.to_string_lossy()) {
            continue;
        }
        let canon_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if config.is_ignored(&canon_dir.to_string_lossy()) || !visited_dirs.insert(canon_dir) {
            continue;
        }
        scan_single_directory(&dir, &mut state);
    }

    state.items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.inactive_days.cmp(&a.inactive_days))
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
        if is_cancelled(state.cancel) {
            return;
        }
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

/// 判断目录是否属于无需深入遍历的忽略目录、构建产物目录或应用包。
fn should_skip_directory(name: &str, path: &Path) -> bool {
    is_skipped_scan_dir(name, path)
}

/// 评估单个文件是否满足真实磁盘占用与不活跃条件并构造带多维分类标注的清理项。
fn build_large_old_file_item(
    path: &Path,
    name: &str,
    meta: &fs::Metadata,
    state: &mut LargeFileScanState<'_>,
) -> Option<CleanupItem> {
    if is_dataless_file(meta) {
        return None;
    }
    let disk_size = file_disk_bytes(meta);
    if disk_size < state.min_bytes {
        return None;
    }
    let mtime = mtime_epoch_secs(path)?;
    let inactive = days_since(mtime, state.now);
    if inactive < state.min_inactive_days {
        return None;
    }
    let canon_file = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canon_str = canon_file.to_string_lossy().to_string();
    if state.config.is_ignored(&canon_str) || !state.visited_files.insert(canon_file) {
        return None;
    }

    let file_kind = ClutterFileKind::from_path(path);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_else(|| "无扩展名".to_string());

    let mut notes = vec![
        format!("类型标识：{}", file_kind.id()),
        format!("文件格式：{ext}"),
        format!("距上次修改：{inactive} 天"),
    ];
    if let Some(size_bucket) = ClutterSizeBucket::from_bytes(disk_size) {
        notes.push(format!("体积分档：{}", format_size_bucket(size_bucket)));
    }
    if let Some(age_bucket) = ClutterAgeBucket::from_days(inactive) {
        notes.push(format!("时间分档：{}", format_age_bucket(age_bucket)));
    }

    Some(CleanupItem {
        id: format!("large:{canon_str}"),
        category: CleanupCategory::LargeOldFiles,
        subcategory: format!("{} ({ext})", file_kind.display_name()),
        title: name.to_string(),
        target_path: canon_str.clone(),
        resource_id: canon_str,
        size_bytes: disk_size,
        last_modified_epoch_secs: Some(mtime),
        inactive_days: Some(inactive),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: format!(
            "单个{}文件实际占用超过 {} MB 且已 {inactive} 天未修改（阈值 {} 天），请按需确认是否归档或移入废纸篓",
            file_kind.display_name(),
            state.min_bytes / BYTES_PER_MB,
            state.min_inactive_days
        ),
        rebuild_hint: Some("移入废纸篓可随时还原；重要视频/镜像建议先备份至外置盘".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: notes,
    })
}

/// 判断可选取消标记是否已被触发。
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// 将大旧文件体积分档格式化为简洁中文标签。
fn format_size_bucket(bucket: ClutterSizeBucket) -> &'static str {
    match bucket {
        ClutterSizeBucket::Over100MB => ">100MB",
        ClutterSizeBucket::Over500MB => ">500MB",
        ClutterSizeBucket::Over1GB => ">1GB",
    }
}

/// 将大旧文件未活跃时间分档格式化为简洁中文标签。
fn format_age_bucket(bucket: ClutterAgeBucket) -> &'static str {
    match bucket {
        ClutterAgeBucket::Over1Month => "超过 1 个月",
        ClutterAgeBucket::Over6Months => "超过 6 个月",
        ClutterAgeBucket::Over1Year => "超过 1 年",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 验证自定义体积与时间阈值扫描会正确标注文件类型且不滥用重复分组字段。
    #[test]
    fn scans_large_old_files_with_configurable_thresholds_and_file_kinds() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let old_video = root.join("footage.mov");
        let recent_video = root.join("recent.mov");
        let old_iso = root.join("linux.iso");

        fs::write(&old_video, vec![1u8; 8192])?;
        fs::write(&recent_video, vec![2u8; 8192])?;
        fs::write(&old_iso, vec![3u8; 16_384])?;

        let now = SystemTime::now();
        fs::OpenOptions::new()
            .write(true)
            .open(&old_video)?
            .set_modified(now - Duration::from_secs(200 * 86_400))?;
        fs::OpenOptions::new()
            .write(true)
            .open(&old_iso)?
            .set_modified(now - Duration::from_secs(400 * 86_400))?;

        let cfg = CleanupConfig::default_macos();
        let items = scan_large_old_files_with_thresholds(&[root], &cfg, 4096, 180);

        assert_eq!(items.len(), 2);
        let iso = items
            .iter()
            .find(|i| i.title == "linux.iso")
            .ok_or("missing old iso")?;
        assert!(iso.subcategory.contains("磁盘镜像"));
        assert!(iso.metadata_notes.iter().any(|n| n.contains("disk_image")));
        assert!(iso.group_id.is_none());
        assert!(iso.inactive_days.is_some_and(|d| d >= 365));

        let video = items
            .iter()
            .find(|i| i.title == "footage.mov")
            .ok_or("missing old video")?;
        assert!(video.subcategory.contains("视频"));
        assert!(video.metadata_notes.iter().any(|n| n.contains("video")));
        assert!(video.group_id.is_none());
        Ok(())
    }
}
