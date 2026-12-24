//! 实现受硬确认门控保护的文件粉碎执行引擎：自动解锁 `uchg`、多轮随机覆写、截断并解除链接。

use std::collections::HashSet;
use std::fs;
#[cfg(not(target_os = "macos"))]
use std::io::Read;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use omm_domain::{
    DomainError, ScanProgressEvent, ShredExecutionReport, ShredItemOutcome, ShredOverwriteMode,
    ShredTargetKind,
};

use crate::shredder_guard::{
    ValidatedShredTarget, clear_user_immutable_flag, detect_immutable_flags,
    validate_target_for_shred,
};

const OVERWRITE_CHUNK_BYTES: usize = 65_536; // 文件随机覆写缓冲区块字节大小 (64 KiB)
const DRY_RUN_NOTICE: &str =
    "Dry-run mode: no files were overwritten or deleted. Explicit confirmation is required."; // 预演模式未发生磁盘变更的提示文案

/// 标识单轮文件覆写使用的字节填充策略。
#[derive(Debug, Clone, Copy)]
enum OverwritePassKind {
    Random,
    Zero,
}

/// 汇总目录安全粉碎前收集的常规文件、符号链接及待自底向上删除的目录列表。
struct DirectoryShredPlan {
    files: Vec<(PathBuf, fs::Metadata)>,
    symlinks: Vec<PathBuf>,
    dirs_preorder: Vec<PathBuf>,
    unlocked_any: bool,
}

/// 执行受硬确认门控保护的文件粉碎任务（支持无修改预演与逐项容错覆写解除链接）。
pub fn execute_shred<F>(
    paths: &[PathBuf],
    mode: ShredOverwriteMode,
    dry_run: bool,
    confirmed_irreversible: bool,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<ShredExecutionReport, DomainError>
where
    F: Fn(ScanProgressEvent) + Send + Sync,
{
    if !dry_run && !confirmed_irreversible {
        return Err(DomainError::InvalidArgument(
            "explicit irreversible confirmation required before shredding files".to_string(),
        ));
    }
    if paths.is_empty() {
        return Err(DomainError::InvalidArgument(
            "at least one target path is required".to_string(),
        ));
    }

    let started = Instant::now();
    let total_steps = paths.len().min(u32::MAX as usize) as u32;
    let mut outcomes = Vec::with_capacity(paths.len());
    let mut warnings = Vec::new();
    let mut shredded_count: u32 = 0;
    let mut failed_count: u32 = 0;
    let mut total_shredded_bytes: u64 = 0;

    if dry_run {
        warnings.push(DRY_RUN_NOTICE.to_string());
    }

    for (idx, raw_path) in paths.iter().enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        on_progress(ScanProgressEvent {
            stage: if dry_run { "dry_run" } else { "shredding" }.to_string(),
            message: format!("正在处理 {}", raw_path.display()),
            completed_steps: idx as u32,
            total_steps,
            discovered_count: shredded_count,
        });

        let outcome = process_single_shred_target(raw_path, mode, dry_run, cancel_flag)?;
        if !outcome.succeeded {
            failed_count = failed_count.saturating_add(1);
            if let Some(ref err) = outcome.error {
                warnings.push(format!("{}: {err}", outcome.path));
            }
        } else if !dry_run {
            shredded_count = shredded_count.saturating_add(1);
            total_shredded_bytes = total_shredded_bytes.saturating_add(outcome.bytes_shredded);
        }
        outcomes.push(outcome);
    }

    on_progress(ScanProgressEvent {
        stage: "completed".to_string(),
        message: if dry_run {
            format!("预演校验完成：共 {} 项", outcomes.len())
        } else {
            format!("已完成粉碎：成功 {shredded_count} 项，失败 {failed_count} 项")
        },
        completed_steps: total_steps,
        total_steps,
        discovered_count: shredded_count,
    });

    Ok(ShredExecutionReport {
        dry_run,
        mode,
        outcomes,
        shredded_count,
        failed_count,
        total_shredded_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        warnings,
    })
}

/// 对单个路径执行操作前二次安全复验（防 TOCTOU）并按类别调度覆写与解除链接。
fn process_single_shred_target(
    raw_path: &Path,
    mode: ShredOverwriteMode,
    dry_run: bool,
    cancel_flag: &AtomicBool,
) -> Result<ShredItemOutcome, DomainError> {
    let display_path = raw_path.to_string_lossy().to_string();
    let validated = match validate_target_for_shred(raw_path) {
        Ok(target) => target,
        Err(reason) => {
            return Ok(ShredItemOutcome {
                path: display_path,
                succeeded: false,
                bytes_shredded: 0,
                unlocked_immutable: false,
                error: Some(reason),
            });
        }
    };

    if dry_run {
        return Ok(ShredItemOutcome {
            path: display_path,
            succeeded: true,
            bytes_shredded: 0,
            unlocked_immutable: false,
            error: None,
        });
    }

    let result = match validated.kind {
        ShredTargetKind::Symlink => shred_symlink_only(&validated.normalized_path),
        ShredTargetKind::File => shred_regular_file(&validated.normalized_path, mode, cancel_flag),
        ShredTargetKind::Directory => shred_directory_recursive(&validated, mode, cancel_flag),
    };

    match result {
        Ok((bytes_shredded, unlocked_immutable)) => Ok(ShredItemOutcome {
            path: display_path,
            succeeded: true,
            bytes_shredded,
            unlocked_immutable,
            error: None,
        }),
        Err(err) if is_cancelled_error(&err) => Err(err),
        Err(err) => Ok(ShredItemOutcome {
            path: display_path,
            succeeded: false,
            bytes_shredded: 0,
            unlocked_immutable: false,
            error: Some(err.to_string()),
        }),
    }
}

/// 仅解除符号链接自身节点而绝不读取、覆写或删除其指向目标。
fn shred_symlink_only(path: &Path) -> Result<(u64, bool), DomainError> {
    let meta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "target changed from symlink before unlink".to_string(),
        });
    }
    fs::remove_file(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok((0, false))
}

/// 解锁常规文件 `uchg` 标志、以 `O_NOFOLLOW` 打开复验后按模式多轮覆写截断并解除链接。
fn shred_regular_file(
    path: &Path,
    mode: ShredOverwriteMode,
    cancel_flag: &AtomicBool,
) -> Result<(u64, bool), DomainError> {
    let expected_meta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if expected_meta.file_type().is_symlink() || !expected_meta.is_file() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "target is no longer a regular file".to_string(),
        });
    }
    let (_, is_system_immutable) = detect_immutable_flags(&expected_meta);
    if is_system_immutable {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "file has system-immutable flag (schg / SF_IMMUTABLE)".to_string(),
        });
    }

    let unlocked = clear_user_immutable_flag(path, &expected_meta)?;
    let mut file = open_regular_file_no_follow(path, &expected_meta)?;
    let file_len = file
        .metadata()
        .map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();

    overwrite_file_passes(&mut file, path, file_len, mode, cancel_flag)?;
    file.set_len(0).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_data().map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    drop(file);

    fs::remove_file(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok((file_len, unlocked))
}

/// 以 `O_WRONLY | O_NOFOLLOW` 打开目标常规文件并校验 `fstat` 身份与设备 inode 一致性。
fn open_regular_file_no_follow(
    path: &Path,
    expected_meta: &fs::Metadata,
) -> Result<fs::File, DomainError> {
    let file = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let opened_meta = file.metadata().map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !opened_meta.is_file()
        || opened_meta.dev() != expected_meta.dev()
        || opened_meta.ino() != expected_meta.ino()
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "file identity changed between validation and open".to_string(),
        });
    }
    Ok(file)
}

/// 按所选覆写模式顺序执行一轮或三轮全长块覆写并在每轮后强制同步刷盘。
fn overwrite_file_passes(
    file: &mut fs::File,
    path: &Path,
    file_len: u64,
    mode: ShredOverwriteMode,
    cancel_flag: &AtomicBool,
) -> Result<(), DomainError> {
    let passes: &[OverwritePassKind] = match mode {
        ShredOverwriteMode::SinglePassRandom => &[OverwritePassKind::Random],
        ShredOverwriteMode::ThreePassRandom => &[
            OverwritePassKind::Random,
            OverwritePassKind::Zero,
            OverwritePassKind::Random,
        ],
    };
    let mut buffer = vec![0u8; OVERWRITE_CHUNK_BYTES];

    for &pass_kind in passes {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|source| DomainError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        write_single_pass(file, path, file_len, pass_kind, &mut buffer, cancel_flag)?;
        file.sync_data().map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// 以 64 KiB 分块循环完成单轮全长覆写并在分块间响应取消令牌。
fn write_single_pass(
    file: &mut fs::File,
    path: &Path,
    file_len: u64,
    pass_kind: OverwritePassKind,
    buffer: &mut [u8],
    cancel_flag: &AtomicBool,
) -> Result<(), DomainError> {
    let mut remaining = file_len;
    while remaining > 0 {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        let chunk_len = remaining.min(buffer.len() as u64) as usize;
        let slice = &mut buffer[..chunk_len];
        fill_pass_buffer(slice, pass_kind).map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        file.write_all(slice).map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        remaining = remaining.saturating_sub(chunk_len as u64);
    }
    Ok(())
}

/// 按当前覆写轮次类型向缓冲区填充加密级随机字节或全零字节。
fn fill_pass_buffer(slice: &mut [u8], pass_kind: OverwritePassKind) -> Result<(), std::io::Error> {
    match pass_kind {
        OverwritePassKind::Zero => {
            slice.fill(0);
            Ok(())
        }
        OverwritePassKind::Random => fill_random_bytes(slice),
    }
}

/// 使用平台原生密码学随机源填充覆写缓冲区（macOS 使用 `arc4random_buf`，其他 Unix 读取 `/dev/urandom`）。
fn fill_random_bytes(slice: &mut [u8]) -> Result<(), std::io::Error> {
    #[cfg(target_os = "macos")]
    {
        unsafe {
            libc::arc4random_buf(slice.as_mut_ptr().cast(), slice.len());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut urandom = fs::File::open("/dev/urandom")?;
        urandom.read_exact(slice)
    }
}

/// 迭代收集并安全粉碎目录树内全部常规文件、仅解除子符号链接并自底向上移除目录。
fn shred_directory_recursive(
    validated: &ValidatedShredTarget,
    mode: ShredOverwriteMode,
    cancel_flag: &AtomicBool,
) -> Result<(u64, bool), DomainError> {
    let canonical_root = validated
        .canonical_path
        .as_ref()
        .ok_or_else(|| DomainError::InvalidArgument("directory missing canonical path".into()))?;
    let plan = collect_directory_shred_plan(canonical_root, cancel_flag)?;
    let mut total_bytes: u64 = 0;
    let mut unlocked_any = plan.unlocked_any;

    for (file_path, _) in &plan.files {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        verify_parent_inside_root(file_path, canonical_root)?;
        let (written, unlocked) = shred_regular_file(file_path, mode, cancel_flag)?;
        total_bytes = total_bytes.saturating_add(written);
        unlocked_any |= unlocked;
    }

    for link_path in &plan.symlinks {
        verify_parent_inside_root(link_path, canonical_root)?;
        let _ = shred_symlink_only(link_path)?;
    }

    for dir_path in plan.dirs_preorder.into_iter().rev() {
        fs::remove_dir(&dir_path).map_err(|source| DomainError::Io {
            path: dir_path,
            source,
        })?;
    }
    Ok((total_bytes, unlocked_any))
}

/// 使用显式栈迭代遍历待粉碎目录、自顶向下解除目录 `uchg` 锁并拦截符号链接闭环与越界逃逸。
fn collect_directory_shred_plan(
    canonical_root: &Path,
    cancel_flag: &AtomicBool,
) -> Result<DirectoryShredPlan, DomainError> {
    let root_meta = fs::symlink_metadata(canonical_root).map_err(|source| DomainError::Io {
        path: canonical_root.to_path_buf(),
        source,
    })?;
    let unlocked_root = clear_user_immutable_flag(canonical_root, &root_meta)?;
    let mut visited = HashSet::new();
    visited.insert((root_meta.dev(), root_meta.ino()));

    let mut stack = vec![canonical_root.to_path_buf()];
    let mut plan = DirectoryShredPlan {
        files: Vec::new(),
        symlinks: Vec::new(),
        dirs_preorder: vec![canonical_root.to_path_buf()],
        unlocked_any: unlocked_root,
    };

    while let Some(dir_path) = stack.pop() {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        let entries = fs::read_dir(&dir_path).map_err(|source| DomainError::Io {
            path: dir_path.clone(),
            source,
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|source| DomainError::Io {
                path: dir_path.clone(),
                source,
            })?;
            classify_shred_child(
                &entry.path(),
                canonical_root,
                &mut visited,
                &mut stack,
                &mut plan,
            )?;
        }
    }
    Ok(plan)
}

/// 校验单个目录子项归属目标根目录、拒绝系统不可变标志并按类型加入粉碎计划。
fn classify_shred_child(
    child_path: &Path,
    canonical_root: &Path,
    visited: &mut HashSet<(u64, u64)>,
    stack: &mut Vec<PathBuf>,
    plan: &mut DirectoryShredPlan,
) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(child_path).map_err(|source| DomainError::Io {
        path: child_path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        plan.symlinks.push(child_path.to_path_buf());
        return Ok(());
    }
    let (_, is_system_immutable) = detect_immutable_flags(&meta);
    if is_system_immutable {
        return Err(DomainError::ProtectedPath {
            path: child_path.to_path_buf(),
            reason: "child entry has system-immutable flag (schg / SF_IMMUTABLE)".to_string(),
        });
    }
    if meta.is_dir() {
        let canon_child = fs::canonicalize(child_path).map_err(|source| DomainError::Io {
            path: child_path.to_path_buf(),
            source,
        })?;
        if !canon_child.starts_with(canonical_root) {
            return Err(DomainError::ProtectedPath {
                path: child_path.to_path_buf(),
                reason: "child directory escapes canonical shred root".to_string(),
            });
        }
        if visited.insert((meta.dev(), meta.ino())) {
            plan.unlocked_any |= clear_user_immutable_flag(&canon_child, &meta)?;
            plan.dirs_preorder.push(canon_child.clone());
            stack.push(canon_child);
        }
    } else if meta.is_file() {
        plan.files.push((child_path.to_path_buf(), meta));
    }
    Ok(())
}

/// 复核子项所在父目录的规范路径仍严格处于待粉碎根目录边界内。
fn verify_parent_inside_root(child_path: &Path, canonical_root: &Path) -> Result<(), DomainError> {
    let parent = child_path
        .parent()
        .ok_or_else(|| DomainError::InvalidArgument("child path missing parent".to_string()))?;
    let canon_parent = fs::canonicalize(parent).map_err(|source| DomainError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if !canon_parent.starts_with(canonical_root) {
        return Err(DomainError::ProtectedPath {
            path: child_path.to_path_buf(),
            reason: "child parent escaped canonical shred root".to_string(),
        });
    }
    Ok(())
}

/// 构造粉碎操作被用户主动取消时返回的领域错误。
fn shred_cancelled_error() -> DomainError {
    DomainError::ProviderFailure {
        provider: "shredder".to_string(),
        message: "Shredder operation cancelled".to_string(),
    }
}

/// 判断领域错误是否源自粉碎操作的主动取消信号。
fn is_cancelled_error(err: &DomainError) -> bool {
    matches!(
        err,
        DomainError::ProviderFailure { provider, message }
            if provider == "shredder" && message.contains("cancelled")
    )
}
