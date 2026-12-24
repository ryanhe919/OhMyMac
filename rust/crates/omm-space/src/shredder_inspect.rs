//! 实现文件粉碎机的批量目标安全预检、免疫符号链接环的目录计费与 macOS 占用进程识别。

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "macos")]
use std::process::Stdio;
#[cfg(target_os = "macos")]
use std::time::Duration;

use omm_domain::{
    DomainError, ShredPlanReport, ShredTargetInspection, ShredTargetKind, ShredTargetSafety,
};

#[cfg(target_os = "macos")]
use tokio::io::AsyncReadExt;
#[cfg(target_os = "macos")]
use tokio::process::Command;

use crate::shredder_guard::{
    APFS_COW_PHYSICAL_NOTICE, ValidatedShredTarget, detect_immutable_flags, strip_trailing_slashes,
    validate_target_for_shred,
};

const MAX_OCCUPYING_PROCESSES: usize = 16; // 单个粉碎目标最多展示的占用进程条数上限
#[cfg(target_os = "macos")]
const LSOF_TIMEOUT_SECS: u64 = 2; // 占用进程检测子进程最大超时等待秒数
#[cfg(target_os = "macos")]
const LSOF_CANDIDATE_PATHS: &[&str] = &["/usr/sbin/lsof", "lsof"]; // macOS 占用进程检测可执行候选路径列表

/// 汇总递归扫描目录后统计的总字节数、条目数及子项不可变锁定状态。
struct DirectoryInspectionSummary {
    size_bytes: u64,
    item_count: u64,
    has_user_immutable: bool,
    has_system_immutable: bool,
}

/// 对一组候选路径执行安全护栏预检、非跟随体积统计、不可变标志与占用进程检测。
pub fn inspect_shred_targets(
    paths: &[PathBuf],
    cancel_flag: &AtomicBool,
) -> Result<ShredPlanReport, DomainError> {
    let mut targets = Vec::with_capacity(paths.len());
    let mut allowed_count: u32 = 0;
    let mut blocked_count: u32 = 0;
    let mut total_allowed_bytes: u64 = 0;

    for raw_path in paths {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(DomainError::ProviderFailure {
                provider: "shredder".to_string(),
                message: "Shredder inspection cancelled".to_string(),
            });
        }
        let item = inspect_single_target(raw_path, cancel_flag)?;
        if item.safety.is_allowed() {
            allowed_count = allowed_count.saturating_add(1);
            total_allowed_bytes = total_allowed_bytes.saturating_add(item.size_bytes);
        } else {
            blocked_count = blocked_count.saturating_add(1);
        }
        targets.push(item);
    }

    Ok(ShredPlanReport {
        targets,
        allowed_count,
        blocked_count,
        total_allowed_bytes,
        apfs_cow_notice: APFS_COW_PHYSICAL_NOTICE.to_string(),
    })
}

/// 对单个路径执行安全准入、尺寸统计、锁定标志识别及占用进程探测。
fn inspect_single_target(
    raw_path: &Path,
    cancel_flag: &AtomicBool,
) -> Result<ShredTargetInspection, DomainError> {
    let display_path = raw_path.to_string_lossy().to_string();
    let stripped = strip_trailing_slashes(raw_path);
    let name = extract_target_name(&stripped, &display_path);

    let validated = match validate_target_for_shred(raw_path) {
        Ok(target) => target,
        Err(reason) => {
            return Ok(build_blocked_inspection(
                display_path,
                name,
                raw_path,
                reason,
            ));
        }
    };

    match validated.kind {
        ShredTargetKind::Symlink => Ok(build_symlink_inspection(display_path, name, &validated)),
        ShredTargetKind::File => Ok(build_file_inspection(display_path, name, &validated)),
        ShredTargetKind::Directory => {
            build_directory_inspection(display_path, name, &validated, cancel_flag)
        }
    }
}

/// 构造被安全护栏阻断的目标预检记录并尽量补齐基础类型与不可变标志。
fn build_blocked_inspection(
    display_path: String,
    name: String,
    raw_path: &Path,
    reason: String,
) -> ShredTargetInspection {
    let stripped = strip_trailing_slashes(raw_path);
    let (kind, is_user_immutable, is_system_immutable) = match fs::symlink_metadata(&stripped) {
        Ok(meta) => {
            let kind = if meta.file_type().is_symlink() {
                ShredTargetKind::Symlink
            } else if meta.is_dir() {
                ShredTargetKind::Directory
            } else {
                ShredTargetKind::File
            };
            let (uf, sf) = detect_immutable_flags(&meta);
            (kind, uf, sf)
        }
        Err(_) => (ShredTargetKind::File, false, false),
    };
    ShredTargetInspection {
        path: display_path,
        canonical_path: None,
        name,
        kind,
        size_bytes: 0,
        item_count: 0,
        is_user_immutable,
        is_system_immutable,
        occupying_processes: Vec::new(),
        safety: ShredTargetSafety::Blocked(reason),
    }
}

/// 构造已通过安全检查的符号链接目标预检记录。
fn build_symlink_inspection(
    display_path: String,
    name: String,
    validated: &ValidatedShredTarget,
) -> ShredTargetInspection {
    let size_bytes = fs::symlink_metadata(&validated.normalized_path)
        .map(|meta| meta.len())
        .unwrap_or(0);
    ShredTargetInspection {
        path: display_path,
        canonical_path: None,
        name,
        kind: ShredTargetKind::Symlink,
        size_bytes,
        item_count: 1,
        is_user_immutable: false,
        is_system_immutable: false,
        occupying_processes: Vec::new(),
        safety: ShredTargetSafety::Allowed,
    }
}

/// 构造已通过安全检查的常规文件目标预检记录并探测占用进程。
fn build_file_inspection(
    display_path: String,
    name: String,
    validated: &ValidatedShredTarget,
) -> ShredTargetInspection {
    let size_bytes = fs::symlink_metadata(&validated.normalized_path)
        .map(|meta| meta.len())
        .unwrap_or(0);
    let occupying_processes = detect_occupying_processes(&validated.normalized_path);
    ShredTargetInspection {
        path: display_path,
        canonical_path: validated
            .canonical_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string()),
        name,
        kind: ShredTargetKind::File,
        size_bytes,
        item_count: 1,
        is_user_immutable: validated.is_user_immutable,
        is_system_immutable: validated.is_system_immutable,
        occupying_processes,
        safety: ShredTargetSafety::Allowed,
    }
}

/// 构造目录目标预检记录，迭代统计非符号链接子项体积并聚合子项不可变锁定状态。
fn build_directory_inspection(
    display_path: String,
    name: String,
    validated: &ValidatedShredTarget,
    cancel_flag: &AtomicBool,
) -> Result<ShredTargetInspection, DomainError> {
    let summary = inspect_directory_tree(&validated.normalized_path, cancel_flag)?;
    let is_user_immutable = validated.is_user_immutable || summary.has_user_immutable;
    let is_system_immutable = validated.is_system_immutable || summary.has_system_immutable;
    let safety = if is_system_immutable {
        ShredTargetSafety::Blocked(
            "directory contains a system-immutable entry (schg / SF_IMMUTABLE)".to_string(),
        )
    } else {
        ShredTargetSafety::Allowed
    };
    let occupying_processes = if safety.is_allowed() {
        detect_occupying_processes(&validated.normalized_path)
    } else {
        Vec::new()
    };

    Ok(ShredTargetInspection {
        path: display_path,
        canonical_path: validated
            .canonical_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string()),
        name,
        kind: ShredTargetKind::Directory,
        size_bytes: summary.size_bytes,
        item_count: summary.item_count,
        is_user_immutable,
        is_system_immutable,
        occupying_processes,
        safety,
    })
}

/// 迭代统计目录树总逻辑体积与条目数，免疫符号链接闭环且绝不跟随子目录符号链接。
fn inspect_directory_tree(
    root: &Path,
    cancel_flag: &AtomicBool,
) -> Result<DirectoryInspectionSummary, DomainError> {
    let root_meta = fs::symlink_metadata(root).map_err(|source| DomainError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let mut visited = HashSet::new();
    visited.insert((root_meta.dev(), root_meta.ino()));
    let mut stack = vec![root.to_path_buf()];
    let mut summary = DirectoryInspectionSummary {
        size_bytes: 0,
        item_count: 1,
        has_user_immutable: false,
        has_system_immutable: false,
    };

    while let Some(dir_path) = stack.pop() {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(DomainError::ProviderFailure {
                provider: "shredder".to_string(),
                message: "Shredder inspection cancelled".to_string(),
            });
        }
        let Ok(entries) = fs::read_dir(&dir_path) else {
            continue;
        };
        for entry in entries.flatten() {
            accumulate_dir_entry(&entry.path(), &mut visited, &mut stack, &mut summary);
        }
    }
    Ok(summary)
}

/// 统计单个目录子项的体积、计数与不可变标志并在未访问过时压入目录遍历栈。
fn accumulate_dir_entry(
    child_path: &Path,
    visited: &mut HashSet<(u64, u64)>,
    stack: &mut Vec<PathBuf>,
    summary: &mut DirectoryInspectionSummary,
) {
    let Ok(meta) = fs::symlink_metadata(child_path) else {
        return;
    };
    summary.item_count = summary.item_count.saturating_add(1);
    if meta.file_type().is_symlink() {
        summary.size_bytes = summary.size_bytes.saturating_add(meta.len());
        return;
    }
    let (uf, sf) = detect_immutable_flags(&meta);
    summary.has_user_immutable |= uf;
    summary.has_system_immutable |= sf;
    if meta.is_dir() {
        if visited.insert((meta.dev(), meta.ino())) {
            stack.push(child_path.to_path_buf());
        }
    } else if meta.is_file() {
        summary.size_bytes = summary.size_bytes.saturating_add(meta.len());
    }
}

/// 检测当前打开指定目标路径的进程列表（仅 macOS 启用，超时或不可用时安全降级为空列表）。
fn detect_occupying_processes(path: &Path) -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let target = path.to_path_buf();
        if tokio::runtime::Handle::try_current().is_ok() {
            return std::thread::scope(|scope| {
                scope
                    .spawn(move || run_lsof_in_isolated_runtime(&target))
                    .join()
                    .unwrap_or_default()
            });
        }
        run_lsof_in_isolated_runtime(&target)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Vec::new()
    }
}

/// 在独立单线程异步运行时中执行带 2 秒超时与自动终止回收的 `lsof` 进程检测。
#[cfg(target_os = "macos")]
fn run_lsof_in_isolated_runtime(path: &Path) -> Vec<String> {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return Vec::new();
    };
    rt.block_on(detect_occupying_processes_async(path))
}

/// 异步执行参数化 `lsof -n -P -F pcn -- <path>` 并在超时时强制终止并回收子进程。
#[cfg(target_os = "macos")]
async fn detect_occupying_processes_async(path: &Path) -> Vec<String> {
    let program = resolve_lsof_binary();
    let mut cmd = Command::new(program);
    cmd.args(["-n", "-P", "-F", "pcn", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    let stdout_pipe = child.stdout.take();
    let read_and_wait = async {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf).await;
        }
        let _ = child.wait().await;
        buf
    };

    match tokio::time::timeout(Duration::from_secs(LSOF_TIMEOUT_SECS), read_and_wait).await {
        Ok(bytes) => parse_lsof_pcn_output(&String::from_utf8_lossy(&bytes), std::process::id()),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Vec::new()
        }
    }
}

/// 定位当前 macOS 宿主环境中可用的 `lsof` 可执行文件路径。
#[cfg(target_os = "macos")]
fn resolve_lsof_binary() -> &'static str {
    for candidate in LSOF_CANDIDATE_PATHS {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "lsof"
}

/// 解析 `lsof -F pcn` 机器可读输出并生成去重且排除自身进程的占用进程摘要列表。
pub(crate) fn parse_lsof_pcn_output(stdout: &str, self_pid: u32) -> Vec<String> {
    let mut entries = BTreeSet::new();
    let mut current_pid: Option<u32> = None;
    let mut current_cmd: Option<String> = None;

    for raw_line in stdout.lines() {
        let mut chars = raw_line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let value = chars.as_str().trim();
        if tag == 'p' {
            flush_lsof_entry(current_pid, current_cmd.take(), self_pid, &mut entries);
            current_pid = value.parse::<u32>().ok();
        } else if tag == 'c' && !value.is_empty() {
            current_cmd = Some(value.to_string());
        }
    }
    flush_lsof_entry(current_pid, current_cmd, self_pid, &mut entries);
    entries.into_iter().take(MAX_OCCUPYING_PROCESSES).collect()
}

/// 将单条解析完成的 `lsof` 进程编号与名称格式化后写入去重集合。
fn flush_lsof_entry(
    pid: Option<u32>,
    cmd: Option<String>,
    self_pid: u32,
    entries: &mut BTreeSet<String>,
) {
    if let (Some(pid_val), Some(cmd_name)) = (pid, cmd)
        && pid_val != self_pid
    {
        entries.insert(format!("{cmd_name} (pid {pid_val})"));
    }
}

/// 提取路径末尾可读名称并在根目录或空路径时安全回退。
fn extract_target_name(stripped: &Path, fallback: &str) -> String {
    stripped
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| fallback.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 `lsof -F pcn` 解析器能够准确提取并去重外部占用进程且自动排除自身进程。
    #[test]
    fn parse_lsof_pcn_output_deduplicates_and_excludes_self() {
        let sample = "p100\ncPreview\nn/tmp/a.pdf\np200\ncQuickLook\nn/tmp/a.pdf\np100\ncPreview\nn/tmp/a.pdf\np999\ncSelfProc\nn/tmp/a.pdf\n";
        let parsed = parse_lsof_pcn_output(sample, 999);
        assert_eq!(
            parsed,
            vec![
                "Preview (pid 100)".to_string(),
                "QuickLook (pid 200)".to_string()
            ]
        );
    }
}
