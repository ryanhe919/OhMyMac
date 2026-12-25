//! 实现文件粉碎机的批量安全预检与零变更 FD 固定目录树核查逻辑。

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{
    DomainError, ShredPlanReport, ShredTargetInspection, ShredTargetKind, ShredTargetSafety,
};

use crate::shredder_fd::{
    OwnedFd, fstat_fd, fstatat_nofollow, open_subdir_at, pin_verified_dir, read_dir_names,
    stat_dev_ino, stat_immutable_flags, stat_is_dir, stat_is_lnk, stat_is_reg, stat_nlink,
    stat_size,
};
use crate::shredder_guard::{
    APFS_COW_PHYSICAL_NOTICE, ValidatedShredTarget, check_path_not_protected,
    detect_immutable_flags, is_protected_child_name, strip_trailing_slashes,
    validate_target_for_shred,
};
use crate::shredder_lsof::detect_occupying_processes;

/// 汇总零变更 FD 固定遍历目录树后得到的体积、条目数、锁定状态与阻断原因。
#[derive(Debug, Clone)]
pub(crate) struct DirectoryPreflightSummary {
    pub(crate) size_bytes: u64,
    pub(crate) item_count: u64,
    pub(crate) has_user_immutable: bool,
    pub(crate) has_system_immutable: bool,
    pub(crate) block_reason: Option<String>,
}

/// 封装固定 FD 目录树预检遍历期间的共享设备边界、循环去重集合与目录栈。
struct PreflightWalkState {
    root_dev: u64,
    visited: HashSet<(u64, u64)>,
    stack: Vec<(
        Option<OwnedFd>,
        libc::c_int,
        PathBuf,
        Vec<std::ffi::CString>,
    )>,
    summary: DirectoryPreflightSummary,
}

/// 对一组候选路径执行安全护栏预检、FD 固定目录树核查、不可变标志与占用进程检测。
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
            return Err(inspect_cancelled_error());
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

/// 在不修改任何磁盘标志或权限位的前提下，基于固定 FD 递归校验整个目录树安全性。
pub(crate) fn preflight_directory_tree_fd(
    root_fd: libc::c_int,
    root_stat: &libc::stat,
    canonical_root: &Path,
    cancel_flag: &AtomicBool,
) -> Result<DirectoryPreflightSummary, DomainError> {
    let (root_dev, root_ino) = stat_dev_ino(root_stat);
    let (root_uf, root_sf) = stat_immutable_flags(root_stat);
    let mut visited = HashSet::new();
    visited.insert((root_dev, root_ino));

    let initial_summary = DirectoryPreflightSummary {
        size_bytes: 0,
        item_count: 1,
        has_user_immutable: root_uf,
        has_system_immutable: root_sf,
        block_reason: if root_sf {
            Some("directory has system-immutable flag (schg / SF_IMMUTABLE)".to_string())
        } else {
            None
        },
    };
    if initial_summary.block_reason.is_some() {
        return Ok(initial_summary);
    }

    let root_names = read_dir_names(root_fd).map_err(|source| DomainError::Io {
        path: canonical_root.to_path_buf(),
        source,
    })?;
    let mut state = PreflightWalkState {
        root_dev,
        visited,
        stack: vec![(None, root_fd, canonical_root.to_path_buf(), root_names)],
        summary: initial_summary,
    };

    while let Some((_, dir_fd, dir_path, names)) = state.stack.last_mut() {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(inspect_cancelled_error());
        }
        let Some(name) = names.pop() else {
            let _ = state.stack.pop();
            continue;
        };
        let parent_fd = *dir_fd;
        let child_path = dir_path.join(OsStr::from_bytes(name.to_bytes()));
        inspect_preflight_child(parent_fd, &name, &child_path, &mut state)?;
        if state.summary.block_reason.is_some() {
            return Ok(state.summary);
        }
    }
    Ok(state.summary)
}

/// 校验固定父目录中的单个子项，拦截硬链接、特殊文件、系统锁定、跨挂载点与 `.git` 目录。
fn inspect_preflight_child(
    parent_fd: libc::c_int,
    name: &std::ffi::CStr,
    child_path: &Path,
    state: &mut PreflightWalkState,
) -> Result<(), DomainError> {
    if is_protected_child_name(name) {
        state.summary.block_reason = Some(format!(
            "directory contains protected git metadata ({})",
            child_path.display()
        ));
        return Ok(());
    }
    let stat = fstatat_nofollow(parent_fd, name).map_err(|source| DomainError::Io {
        path: child_path.to_path_buf(),
        source,
    })?;
    state.summary.item_count = state.summary.item_count.saturating_add(1);
    let (uf, sf) = stat_immutable_flags(&stat);
    state.summary.has_user_immutable |= uf;
    state.summary.has_system_immutable |= sf;
    if sf {
        state.summary.block_reason = Some(format!(
            "directory contains a system-immutable entry (schg / SF_IMMUTABLE): {}",
            child_path.display()
        ));
        return Ok(());
    }
    if stat_is_lnk(&stat) {
        state.summary.size_bytes = state.summary.size_bytes.saturating_add(stat_size(&stat));
        return Ok(());
    }
    if stat_is_reg(&stat) {
        if stat_nlink(&stat) > 1 {
            state.summary.block_reason = Some(format!(
                "directory contains a hardlinked file (nlink > 1): {}",
                child_path.display()
            ));
            return Ok(());
        }
        state.summary.size_bytes = state.summary.size_bytes.saturating_add(stat_size(&stat));
        return Ok(());
    }
    if stat_is_dir(&stat) {
        descend_preflight_subdir(parent_fd, name, child_path, state)
    } else {
        state.summary.block_reason = Some(format!(
            "directory contains unsupported special filesystem entry (FIFO, socket, or device): {}",
            child_path.display()
        ));
        Ok(())
    }
}

/// 核验同卷设备边界与循环去重后以 `openat(O_DIRECTORY | O_NOFOLLOW)` 下钻目录子项。
fn descend_preflight_subdir(
    parent_fd: libc::c_int,
    name: &std::ffi::CStr,
    child_path: &Path,
    state: &mut PreflightWalkState,
) -> Result<(), DomainError> {
    if let Err(reason) = check_path_not_protected(child_path) {
        state.summary.block_reason = Some(reason);
        return Ok(());
    }
    let sub_fd = open_subdir_at(parent_fd, name).map_err(|source| DomainError::Io {
        path: child_path.to_path_buf(),
        source,
    })?;
    let sub_stat = fstat_fd(sub_fd.raw()).map_err(|source| DomainError::Io {
        path: child_path.to_path_buf(),
        source,
    })?;
    let (sub_dev, sub_ino) = stat_dev_ino(&sub_stat);
    if sub_dev != state.root_dev {
        state.summary.block_reason = Some(format!(
            "directory crosses filesystem mount boundary at {}",
            child_path.display()
        ));
        return Ok(());
    }
    if state.visited.insert((sub_dev, sub_ino)) {
        let sub_raw = sub_fd.raw();
        let names = read_dir_names(sub_raw).map_err(|source| DomainError::Io {
            path: child_path.to_path_buf(),
            source,
        })?;
        state
            .stack
            .push((Some(sub_fd), sub_raw, child_path.to_path_buf(), names));
    }
    Ok(())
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
        ShredTargetKind::File => Ok(build_file_inspection(
            display_path,
            name,
            &validated,
            cancel_flag,
        )),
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
        is_user_immutable: validated.is_user_immutable,
        is_system_immutable: validated.is_system_immutable,
        occupying_processes: Vec::new(),
        safety: ShredTargetSafety::Allowed,
    }
}

/// 构造已通过安全检查的常规文件目标预检记录并探测占用进程。
fn build_file_inspection(
    display_path: String,
    name: String,
    validated: &ValidatedShredTarget,
    cancel_flag: &AtomicBool,
) -> ShredTargetInspection {
    let size_bytes = fs::symlink_metadata(&validated.normalized_path)
        .map(|meta| meta.len())
        .unwrap_or(0);
    let occupying_processes =
        detect_occupying_processes(&validated.normalized_path, false, cancel_flag);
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

/// 构造目录目标预检记录，执行零变更 FD 固定全树安全核查并检测目录内打开文件进程。
fn build_directory_inspection(
    display_path: String,
    name: String,
    validated: &ValidatedShredTarget,
    cancel_flag: &AtomicBool,
) -> Result<ShredTargetInspection, DomainError> {
    let canonical_root = validated
        .canonical_path
        .as_ref()
        .ok_or_else(|| DomainError::InvalidArgument("directory missing canonical path".into()))?;
    let root_fd = match pin_verified_dir(canonical_root) {
        Ok(fd) => fd,
        Err(reason) => {
            return Ok(build_blocked_inspection(
                display_path,
                name,
                &validated.normalized_path,
                reason,
            ));
        }
    };
    let root_stat = fstat_fd(root_fd.raw()).map_err(|source| DomainError::Io {
        path: canonical_root.clone(),
        source,
    })?;
    let summary =
        preflight_directory_tree_fd(root_fd.raw(), &root_stat, canonical_root, cancel_flag)?;
    let is_user_immutable = validated.is_user_immutable || summary.has_user_immutable;
    let is_system_immutable = validated.is_system_immutable || summary.has_system_immutable;
    let safety = match summary.block_reason {
        Some(reason) => ShredTargetSafety::Blocked(reason),
        None => ShredTargetSafety::Allowed,
    };
    let occupying_processes = if safety.is_allowed() {
        detect_occupying_processes(canonical_root, true, cancel_flag)
    } else {
        Vec::new()
    };

    Ok(ShredTargetInspection {
        path: display_path,
        canonical_path: Some(canonical_root.to_string_lossy().to_string()),
        name,
        kind: ShredTargetKind::Directory,
        size_bytes: if safety.is_allowed() {
            summary.size_bytes
        } else {
            0
        },
        item_count: if safety.is_allowed() {
            summary.item_count
        } else {
            0
        },
        is_user_immutable,
        is_system_immutable,
        occupying_processes,
        safety,
    })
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

/// 构造粉碎预检被主动取消时返回的领域错误。
fn inspect_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "shredder".to_string(),
        message: "Shredder inspection cancelled".to_string(),
    }
}
