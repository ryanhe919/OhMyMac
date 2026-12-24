//! 实现基于固定 FD 栈的目录树自底向上粉碎与 dry-run 一致性目录预检逻辑。

use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{DomainError, ShredItemOutcome, ShredOverwriteMode, ShredTargetKind};

use crate::shredder::{
    failed_outcome, shred_cancelled_error, shred_regular_file_at, shred_symlink_at,
};
use crate::shredder_fd::{
    OwnedFd, clear_user_immutable_on_fd, ensure_owner_writable_fd, fstat_fd, fstatat_nofollow,
    open_subdir_at, read_dir_names, stat_dev_ino, stat_is_dir, stat_is_lnk, stat_is_reg, unlink_at,
    verify_fd_matches_canonical,
};
use crate::shredder_guard::ValidatedShredTarget;
use crate::shredder_inspect::preflight_directory_tree_fd;

/// 封装单个已固定目录在自底向上粉碎迭代中的栈帧状态。
struct PinnedShredFrame {
    fd: OwnedFd,
    display_path: PathBuf,
    pending_names: Vec<CString>,
    own_name_in_parent: Option<CString>,
}

/// 在 dry-run 模式下复用相同的 FD 固定全树零变更预检，确保与 `inspect_shred_targets` 严格一致。
pub(crate) fn dry_run_validate_pinned(
    parent_fd: libc::c_int,
    leaf_c: &CStr,
    validated: &ValidatedShredTarget,
    cancel_flag: &AtomicBool,
) -> Result<ShredItemOutcome, DomainError> {
    let display_path = validated.normalized_path.to_string_lossy().to_string();
    if validated.kind == ShredTargetKind::Directory {
        let Some(canonical_root) = validated.canonical_path.as_ref() else {
            return Ok(failed_outcome(
                display_path,
                "directory missing canonical path".to_string(),
            ));
        };
        let root_fd = match open_subdir_at(parent_fd, leaf_c) {
            Ok(fd) => fd,
            Err(err) => return Ok(failed_outcome(display_path, err.to_string())),
        };
        if let Err(reason) = verify_fd_matches_canonical(&root_fd, canonical_root) {
            return Ok(failed_outcome(display_path, reason));
        }
        let root_stat = match fstat_fd(root_fd.raw()) {
            Ok(s) => s,
            Err(err) => return Ok(failed_outcome(display_path, err.to_string())),
        };
        let preflight =
            preflight_directory_tree_fd(root_fd.raw(), &root_stat, canonical_root, cancel_flag)?;
        if let Some(reason) = preflight.block_reason {
            return Ok(failed_outcome(display_path, reason));
        }
    }
    Ok(ShredItemOutcome {
        path: display_path,
        succeeded: true,
        bytes_shredded: 0,
        unlocked_immutable: false,
        error: None,
    })
}

/// 先零变更全树预检，再通过固定 FD 栈自底向上解锁、粉碎子项并 `unlinkat(..., AT_REMOVEDIR)`。
pub(crate) fn shred_directory_at(
    parent_fd: libc::c_int,
    name: &CStr,
    validated: &ValidatedShredTarget,
    mode: ShredOverwriteMode,
    cancel_flag: &AtomicBool,
) -> Result<(u64, bool), DomainError> {
    let canonical_root = validated
        .canonical_path
        .as_ref()
        .ok_or_else(|| DomainError::InvalidArgument("directory missing canonical path".into()))?;
    let root_fd = open_subdir_at(parent_fd, name).map_err(|source| DomainError::Io {
        path: canonical_root.clone(),
        source,
    })?;
    verify_fd_matches_canonical(&root_fd, canonical_root).map_err(|reason| {
        DomainError::ProtectedPath {
            path: canonical_root.clone(),
            reason,
        }
    })?;
    let root_stat = fstat_fd(root_fd.raw()).map_err(|source| DomainError::Io {
        path: canonical_root.clone(),
        source,
    })?;
    if !stat_is_dir(&root_stat) || stat_dev_ino(&root_stat) != validated.expected_dev_ino {
        return Err(DomainError::ProtectedPath {
            path: canonical_root.clone(),
            reason: "directory identity changed before shred".to_string(),
        });
    }

    let preflight =
        preflight_directory_tree_fd(root_fd.raw(), &root_stat, canonical_root, cancel_flag)?;
    if let Some(reason) = preflight.block_reason {
        return Err(DomainError::ProtectedPath {
            path: canonical_root.clone(),
            reason,
        });
    }

    let (root_dev, root_ino) = stat_dev_ino(&root_stat);
    let mut unlocked_any = clear_user_immutable_on_fd(root_fd.raw(), canonical_root)?;
    ensure_owner_writable_fd(root_fd.raw(), true, canonical_root)?;
    let root_names = read_dir_names(root_fd.raw()).map_err(|source| DomainError::Io {
        path: canonical_root.clone(),
        source,
    })?;

    let mut visited = HashSet::new();
    visited.insert((root_dev, root_ino));
    let mut stack = vec![PinnedShredFrame {
        fd: root_fd,
        display_path: canonical_root.clone(),
        pending_names: root_names,
        own_name_in_parent: None,
    }];
    let mut total_bytes: u64 = 0;

    while let Some(next_name) = stack.last_mut().and_then(|f| f.pending_names.pop()) {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        let (written, unlocked) = process_pinned_dir_entry(
            &mut stack,
            next_name,
            root_dev,
            &mut visited,
            mode,
            cancel_flag,
        )?;
        total_bytes = total_bytes.saturating_add(written);
        unlocked_any |= unlocked;
        unwind_completed_shred_frames(&mut stack)?;
    }
    unwind_completed_shred_frames(&mut stack)?;
    stack.clear();

    unlink_at(parent_fd, name, libc::AT_REMOVEDIR, canonical_root)?;
    Ok((total_bytes, unlocked_any))
}

/// 在当前已固定目录栈顶处理单个直接子项（下钻子目录、粉碎文件或解除符号链接）。
fn process_pinned_dir_entry(
    stack: &mut Vec<PinnedShredFrame>,
    name: CString,
    root_dev: u64,
    visited: &mut HashSet<(u64, u64)>,
    mode: ShredOverwriteMode,
    cancel_flag: &AtomicBool,
) -> Result<(u64, bool), DomainError> {
    let Some(frame) = stack.last() else {
        return Ok((0, false));
    };
    let parent_fd = frame.fd.raw();
    let child_path = frame.display_path.join(OsStr::from_bytes(name.to_bytes()));
    let stat = fstatat_nofollow(parent_fd, &name).map_err(|source| DomainError::Io {
        path: child_path.clone(),
        source,
    })?;
    let dev_ino = stat_dev_ino(&stat);

    if stat_is_lnk(&stat) {
        return shred_symlink_at(parent_fd, &name, &child_path, dev_ino);
    }
    if stat_is_reg(&stat) {
        return shred_regular_file_at(parent_fd, &name, &child_path, dev_ino, mode, cancel_flag);
    }
    if !stat_is_dir(&stat) {
        return Err(DomainError::ProtectedPath {
            path: child_path,
            reason: "unsupported special filesystem entry (FIFO, socket, or device)".to_string(),
        });
    }
    if dev_ino.0 != root_dev {
        return Err(DomainError::ProtectedPath {
            path: child_path,
            reason: "child directory crosses filesystem mount boundary".to_string(),
        });
    }
    if !visited.insert(dev_ino) {
        return Ok((0, false));
    }

    let sub_fd = open_subdir_at(parent_fd, &name).map_err(|source| DomainError::Io {
        path: child_path.clone(),
        source,
    })?;
    let sub_stat = fstat_fd(sub_fd.raw()).map_err(|source| DomainError::Io {
        path: child_path.clone(),
        source,
    })?;
    if !stat_is_dir(&sub_stat) || stat_dev_ino(&sub_stat) != dev_ino {
        return Err(DomainError::ProtectedPath {
            path: child_path,
            reason: "subdirectory identity changed during traversal".to_string(),
        });
    }
    let unlocked = clear_user_immutable_on_fd(sub_fd.raw(), &child_path)?;
    ensure_owner_writable_fd(sub_fd.raw(), true, &child_path)?;
    let pending_names = read_dir_names(sub_fd.raw()).map_err(|source| DomainError::Io {
        path: child_path.clone(),
        source,
    })?;
    stack.push(PinnedShredFrame {
        fd: sub_fd,
        display_path: child_path,
        pending_names,
        own_name_in_parent: Some(name),
    });
    Ok((0, unlocked))
}

/// 弹出所有子项已清空的目录帧并在其固定父目录上调用 `unlinkat(..., AT_REMOVEDIR)`。
fn unwind_completed_shred_frames(stack: &mut Vec<PinnedShredFrame>) -> Result<(), DomainError> {
    while stack
        .last()
        .is_some_and(|frame| frame.pending_names.is_empty() && frame.own_name_in_parent.is_some())
    {
        let Some(finished) = stack.pop() else {
            break;
        };
        let Some(own_name) = finished.own_name_in_parent else {
            break;
        };
        let display = finished.display_path;
        drop(finished.fd);
        if let Some(parent) = stack.last() {
            unlink_at(parent.fd.raw(), &own_name, libc::AT_REMOVEDIR, &display)?;
        }
    }
    Ok(())
}
