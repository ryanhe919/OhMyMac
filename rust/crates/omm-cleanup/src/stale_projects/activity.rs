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
const MAX_SOURCE_DEPTH: usize = 10; // 计算项目活跃度时向下遍历源码的最大深度
const MAX_GIT_ANCESTOR_ASCENT: usize = 6; // 向上追溯 Monorepo 父级 Git 仓库的最大目录层数

/// 封装源码遍历过程中的最新修改时间与采样计数状态。
struct ActivityScanState {
    latest: Option<i64>,
    inspected_files: usize,
    stack: Vec<(PathBuf, usize)>,
}

/// 计算项目源码、清单及版本控制记录中的最新修改时间戳（支持 Monorepo 父仓库与 Git worktree/submodule）。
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

/// 向上追溯项目自身或 Monorepo 父仓库的 `.git`（兼容目录与 worktree/submodule `gitdir:` 文件）返回最新活跃时间。
fn latest_git_activity(project_root: &Path) -> Option<i64> {
    let git_dir = resolve_enclosing_git_dir(project_root)?;
    let mut latest = None;
    for rel in GIT_ACTIVITY_SIGNALS {
        let stripped = rel.strip_prefix(".git/").unwrap_or(rel);
        update_latest_timestamp(&mut latest, mtime_epoch_secs(&git_dir.join(stripped)));
    }
    latest
}

/// 沿父目录链查找最近的 `.git` 目录或解析 `.git` 指针文件中的 `gitdir:` 真实路径。
fn resolve_enclosing_git_dir(start: &Path) -> Option<PathBuf> {
    let mut cursor = Some(start);
    for _ in 0..MAX_GIT_ANCESTOR_ASCENT {
        let dir = cursor?;
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() {
                return Some(dot_git);
            }
            if meta.is_file()
                && let Some(resolved) = parse_gitdir_pointer_file(dir, &dot_git)
            {
                return Some(resolved);
            }
        }
        cursor = dir.parent();
    }
    None
}

/// 解析 Git worktree 或 submodule `.git` 文本文件中的 `gitdir:` 指向目录。
fn parse_gitdir_pointer_file(base_dir: &Path, git_file: &Path) -> Option<PathBuf> {
    let content = fs::read_to_string(git_file).ok()?;
    let raw_target = content
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))?
        .trim();
    if raw_target.is_empty() {
        return None;
    }
    let target = Path::new(raw_target);
    let candidate = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_dir.join(target)
    };
    candidate.is_dir().then_some(candidate)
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
