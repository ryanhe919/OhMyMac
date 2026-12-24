//! 项目源码与版本控制元数据的最新活跃时间计算。

use std::fs;
use std::path::{Path, PathBuf};

use omm_scanner::{is_macos_package_bundle, mtime_epoch_secs};

use super::rules::is_excluded_artifact_dir_name;

const GIT_ACTIVITY_SIGNALS: &[&str] = &[
    // 反映仓库提交与暂存变动的 Git 元数据相对路径
    ".git/HEAD",
    ".git/index",
    ".git/logs/HEAD",
    ".git/FETCH_HEAD",
];

const MAX_INSPECTED_FILES: usize = 3000; // 计算项目活跃度时最多检查的源码文件数
const MAX_SOURCE_DEPTH: usize = 6; // 计算项目活跃度时向下遍历源码的最大深度

/// 封装源码遍历过程中的最新修改时间与采样计数状态。
struct ActivityScanState {
    latest: Option<i64>,
    inspected_files: usize,
    stack: Vec<(PathBuf, usize)>,
}

/// 计算项目源码、清单及版本控制记录中的最新修改时间戳。
pub(super) fn compute_project_latest_activity(project_root: &Path) -> Option<i64> {
    let mut state = ActivityScanState {
        latest: latest_git_activity(project_root),
        inspected_files: 0,
        stack: vec![(project_root.to_path_buf(), 0)],
    };

    while let Some((dir, depth)) = state.stack.pop() {
        if state.inspected_files >= MAX_INSPECTED_FILES || depth > MAX_SOURCE_DEPTH {
            continue;
        }
        inspect_source_dir(&dir, depth, &mut state);
    }

    state.latest.or_else(|| mtime_epoch_secs(project_root))
}

/// 读取常见 Git 元数据文件并返回其中最新的修改时间戳。
fn latest_git_activity(project_root: &Path) -> Option<i64> {
    let mut latest = None;
    for rel in GIT_ACTIVITY_SIGNALS {
        update_latest_timestamp(&mut latest, mtime_epoch_secs(&project_root.join(rel)));
    }
    latest
}

/// 扫描单个源码目录并更新最新修改时间戳与待遍历子目录栈。
fn inspect_source_dir(dir: &Path, depth: usize, state: &mut ActivityScanState) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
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
            if name != ".git"
                && !is_excluded_artifact_dir_name(name)
                && !is_macos_package_bundle(&path)
            {
                state.stack.push((path, depth + 1));
            }
        } else if meta.is_file() {
            state.inspected_files += 1;
            update_latest_timestamp(&mut state.latest, mtime_epoch_secs(&path));
            if state.inspected_files >= MAX_INSPECTED_FILES {
                break;
            }
        }
    }
}

/// 若候选时间戳更新则刷新当前保存的最新时间戳。
fn update_latest_timestamp(slot: &mut Option<i64>, candidate: Option<i64>) {
    if let Some(ts) = candidate {
        *slot = Some(slot.map_or(ts, |cur| cur.max(ts)));
    }
}
