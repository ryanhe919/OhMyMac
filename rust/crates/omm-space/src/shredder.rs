//! 实现基于固定 FD 与硬确认门控的文件粉碎执行引擎：fchflags/fchmod 解锁、多轮随机覆写并 unlinkat。

use std::ffi::CStr;
#[cfg(not(target_os = "macos"))]
use std::fs::File;
#[cfg(not(target_os = "macos"))]
use std::io::Read;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use omm_domain::{
    DomainError, ScanProgressEvent, ShredExecutionReport, ShredItemOutcome, ShredOverwriteMode,
    ShredTargetKind,
};

use crate::shredder_dir::{dry_run_validate_pinned, shred_directory_at};
#[cfg(target_os = "macos")]
use crate::shredder_fd::open_symlink_itself_at;
use crate::shredder_fd::{
    clear_user_immutable_on_fd, ensure_owner_writable_fd, fstat_fd, fstatat_nofollow,
    name_to_cstring, open_entry_readonly_nofollow, open_file_write_nofollow, pin_verified_dir,
    stat_dev_ino, stat_immutable_flags, stat_is_dataless, stat_is_lnk, stat_is_reg, stat_nlink,
    stat_size, unlink_at,
};
use crate::shredder_guard::validate_target_for_shred;

const OVERWRITE_CHUNK_BYTES: usize = 65_536; // 文件随机覆写缓冲区块字节大小 (64 KiB)
const DRY_RUN_NOTICE: &str =
    "Dry-run mode: no files were overwritten or deleted. Explicit confirmation is required."; // 预演模式未发生磁盘变更的提示文案

/// 供引擎层在取消中途同步读取已实际粉碎统计与路径列表的原子计数器。
#[derive(Debug, Default)]
pub struct ShredLiveCounters {
    /// 截至当前已成功粉碎并解除链接的目标数量。
    pub shredded_count: AtomicU32,
    /// 截至当前执行失败或被安全拦截的目标数量。
    pub failed_count: AtomicU32,
    /// 截至当前累计实际覆写并抹除的字节总数。
    pub total_shredded_bytes: AtomicU64,
    /// 截至当前已实际粉碎销毁的路径列表，供中断取消后同步跨模块缓存对账。
    shredded_paths: Mutex<Vec<String>>,
}

impl ShredLiveCounters {
    /// 记录单条已实际粉碎销毁的路径。
    pub(crate) fn record_shredded_path(&self, path: String) {
        if let Ok(mut guard) = self.shredded_paths.lock() {
            guard.push(path);
        }
    }

    /// 返回截至当前已实际粉碎销毁的路径列表快照。
    pub fn shredded_paths_snapshot(&self) -> Vec<String> {
        self.shredded_paths
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

/// 封装批量粉碎执行的配置参数，保持追踪执行入口签名简洁。
#[derive(Debug, Clone, Copy)]
pub struct ShredBatchConfig {
    /// 采用的随机字节覆写轮数模式。
    pub mode: ShredOverwriteMode,
    /// 是否仅执行零变更预演。
    pub dry_run: bool,
    /// 调用方是否已完成显式不可逆确认。
    pub confirmed_irreversible: bool,
}

/// 标识单轮文件覆写使用的字节填充策略。
#[derive(Debug, Clone, Copy)]
enum OverwritePassKind {
    Random,
    Zero,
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
    let counters = ShredLiveCounters::default();
    execute_shred_with_counters(
        paths,
        ShredBatchConfig {
            mode,
            dry_run,
            confirmed_irreversible,
        },
        cancel_flag,
        &counters,
        on_progress,
    )
}

/// 携带实时原子计数器执行文件粉碎，便于上层在取消后落盘部分已毁坏条目的审计记录。
pub fn execute_shred_with_counters<F>(
    paths: &[PathBuf],
    config: ShredBatchConfig,
    cancel_flag: &AtomicBool,
    counters: &ShredLiveCounters,
    on_progress: F,
) -> Result<ShredExecutionReport, DomainError>
where
    F: Fn(ScanProgressEvent) + Send + Sync,
{
    if !config.dry_run && !config.confirmed_irreversible {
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

    if config.dry_run {
        warnings.push(DRY_RUN_NOTICE.to_string());
    }

    for (idx, raw_path) in paths.iter().enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(shred_cancelled_error());
        }
        on_progress(ScanProgressEvent {
            stage: if config.dry_run {
                "dry_run"
            } else {
                "shredding"
            }
            .to_string(),
            message: format!("正在处理 {}", raw_path.display()),
            completed_steps: idx as u32,
            total_steps,
            discovered_count: shredded_count,
        });

        let outcome =
            process_single_shred_target(raw_path, config.mode, config.dry_run, cancel_flag)?;
        if !outcome.succeeded {
            failed_count = failed_count.saturating_add(1);
            counters.failed_count.store(failed_count, Ordering::Relaxed);
            if let Some(ref err) = outcome.error {
                warnings.push(format!("{}: {err}", outcome.path));
            }
        } else if !config.dry_run {
            shredded_count = shredded_count.saturating_add(1);
            total_shredded_bytes = total_shredded_bytes.saturating_add(outcome.bytes_shredded);
            counters
                .shredded_count
                .store(shredded_count, Ordering::Relaxed);
            counters
                .total_shredded_bytes
                .store(total_shredded_bytes, Ordering::Relaxed);
            counters.record_shredded_path(outcome.path.clone());
        }
        outcomes.push(outcome);
    }

    on_progress(ScanProgressEvent {
        stage: "completed".to_string(),
        message: if config.dry_run {
            format!("预演校验完成：共 {} 项", outcomes.len())
        } else {
            format!("已完成粉碎：成功 {shredded_count} 项，失败 {failed_count} 项")
        },
        completed_steps: total_steps,
        total_steps,
        discovered_count: shredded_count,
    });

    Ok(ShredExecutionReport {
        dry_run: config.dry_run,
        mode: config.mode,
        outcomes,
        shredded_count,
        failed_count,
        total_shredded_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        warnings,
    })
}

/// 对单个目标执行操作前二次安全校验、固定父目录 FD 并按类型执行预演或不可逆粉碎。
fn process_single_shred_target(
    raw_path: &Path,
    mode: ShredOverwriteMode,
    dry_run: bool,
    cancel_flag: &AtomicBool,
) -> Result<ShredItemOutcome, DomainError> {
    let display_path = raw_path.to_string_lossy().to_string();
    let validated = match validate_target_for_shred(raw_path) {
        Ok(target) => target,
        Err(reason) => return Ok(failed_outcome(display_path, reason)),
    };
    let parent_fd = match pin_verified_dir(&validated.canonical_parent) {
        Ok(fd) => fd,
        Err(reason) => return Ok(failed_outcome(display_path, reason)),
    };
    let leaf_c = match name_to_cstring(&validated.leaf_name, &validated.normalized_path) {
        Ok(c) => c,
        Err(err) => return Ok(failed_outcome(display_path, err.to_string())),
    };

    if dry_run {
        return dry_run_validate_pinned(parent_fd.raw(), &leaf_c, &validated, cancel_flag);
    }

    let result = match validated.kind {
        ShredTargetKind::Symlink => shred_symlink_at(
            parent_fd.raw(),
            &leaf_c,
            &validated.normalized_path,
            validated.expected_dev_ino,
        ),
        ShredTargetKind::File => shred_regular_file_at(
            parent_fd.raw(),
            &leaf_c,
            &validated.normalized_path,
            validated.expected_dev_ino,
            mode,
            cancel_flag,
        ),
        ShredTargetKind::Directory => {
            shred_directory_at(parent_fd.raw(), &leaf_c, &validated, mode, cancel_flag)
        }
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
        Err(err) => Ok(failed_outcome(display_path, err.to_string())),
    }
}

/// 相对于固定父目录原子核验并仅解除符号链接自身节点，绝不跟随或触碰其指向目标。
pub(crate) fn shred_symlink_at(
    parent_fd: libc::c_int,
    name: &CStr,
    display_path: &Path,
    expected_dev_ino: (u64, u64),
) -> Result<(u64, bool), DomainError> {
    let stat = fstatat_nofollow(parent_fd, name).map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    if !stat_is_lnk(&stat) || stat_dev_ino(&stat) != expected_dev_ino {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "symlink identity changed before unlink".to_string(),
        });
    }
    let (is_uf, is_sf) = stat_immutable_flags(&stat);
    if is_sf {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "symlink has system-immutable flag (schg / SF_IMMUTABLE)".to_string(),
        });
    }
    let unlocked =
        unlock_symlink_if_needed(parent_fd, name, display_path, expected_dev_ino, is_uf)?;
    unlink_at(parent_fd, name, 0, display_path)?;
    Ok((0, unlocked))
}

/// 在 macOS 上通过 `O_SYMLINK` 句柄复验身份后调用 `fchflags` 解除带 `uchg` 锁的符号链接。
fn unlock_symlink_if_needed(
    parent_fd: libc::c_int,
    name: &CStr,
    display_path: &Path,
    expected_dev_ino: (u64, u64),
    is_user_immutable: bool,
) -> Result<bool, DomainError> {
    if !is_user_immutable {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    {
        let sym_fd = open_symlink_itself_at(parent_fd, name).map_err(|source| DomainError::Io {
            path: display_path.to_path_buf(),
            source,
        })?;
        let sym_stat = fstat_fd(sym_fd.raw()).map_err(|source| DomainError::Io {
            path: display_path.to_path_buf(),
            source,
        })?;
        if !stat_is_lnk(&sym_stat) || stat_dev_ino(&sym_stat) != expected_dev_ino {
            return Err(DomainError::ProtectedPath {
                path: display_path.to_path_buf(),
                reason: "symlink identity changed before unlock".to_string(),
            });
        }
        clear_user_immutable_on_fd(sym_fd.raw(), display_path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (parent_fd, name, display_path, expected_dev_ino);
        Ok(false)
    }
}

/// 通过固定父目录 FD 执行防 TOCTOU 解锁、只读修复、`O_WRONLY|O_NOFOLLOW|O_NONBLOCK` 覆写并 `unlinkat`。
pub(crate) fn shred_regular_file_at(
    parent_fd: libc::c_int,
    name: &CStr,
    display_path: &Path,
    expected_dev_ino: (u64, u64),
    mode: ShredOverwriteMode,
    cancel_flag: &AtomicBool,
) -> Result<(u64, bool), DomainError> {
    let pre_stat = fstatat_nofollow(parent_fd, name).map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    verify_regular_file_stat(&pre_stat, expected_dev_ino, display_path)?;

    let (is_uf, _) = stat_immutable_flags(&pre_stat);
    let needs_unlock_or_chmod = is_uf || (pre_stat.st_mode & 0o200) == 0;
    let mut unlocked = false;
    if needs_unlock_or_chmod {
        let ro_fd =
            open_entry_readonly_nofollow(parent_fd, name).map_err(|source| DomainError::Io {
                path: display_path.to_path_buf(),
                source,
            })?;
        let ro_stat = fstat_fd(ro_fd.raw()).map_err(|source| DomainError::Io {
            path: display_path.to_path_buf(),
            source,
        })?;
        verify_regular_file_stat(&ro_stat, expected_dev_ino, display_path)?;
        unlocked = clear_user_immutable_on_fd(ro_fd.raw(), display_path)?;
        ensure_owner_writable_fd(ro_fd.raw(), false, display_path)?;
    }

    let wr_fd = open_file_write_nofollow(parent_fd, name).map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    let opened_stat = fstat_fd(wr_fd.raw()).map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    verify_regular_file_stat(&opened_stat, expected_dev_ino, display_path)?;

    let file_len = stat_size(&opened_stat);
    let mut file = wr_fd.into_file();
    overwrite_file_passes(&mut file, display_path, file_len, mode, cancel_flag)?;
    file.set_len(0).map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| DomainError::Io {
        path: display_path.to_path_buf(),
        source,
    })?;
    drop(file);

    unlink_at(parent_fd, name, 0, display_path)?;
    Ok((file_len, unlocked))
}

/// 严格校验常规文件内核元数据：类型、`(dev, ino)` 身份、`nlink == 1` 且无 `SF_IMMUTABLE`。
fn verify_regular_file_stat(
    stat: &libc::stat,
    expected_dev_ino: (u64, u64),
    display_path: &Path,
) -> Result<(), DomainError> {
    if !stat_is_reg(stat) || stat_dev_ino(stat) != expected_dev_ino {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "file identity changed between validation and open".to_string(),
        });
    }
    if stat_nlink(stat) > 1 {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "hardlinked file (nlink > 1) refused before overwrite".to_string(),
        });
    }
    if stat_is_dataless(stat) {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "cloud-only dataless placeholder (SF_DATALESS) refused before overwrite"
                .to_string(),
        });
    }
    let (_, is_sf) = stat_immutable_flags(stat);
    if is_sf {
        return Err(DomainError::ProtectedPath {
            path: display_path.to_path_buf(),
            reason: "file has system-immutable flag (schg / SF_IMMUTABLE)".to_string(),
        });
    }
    Ok(())
}

/// 按所选覆写模式顺序执行一轮或三轮全长块覆写并在每轮后强制调用 `sync_all()` 刷盘。
fn overwrite_file_passes(
    file: &mut std::fs::File,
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
        file.sync_all().map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// 以 64 KiB 分块循环完成单轮全长覆写并在分块间响应取消令牌。
fn write_single_pass(
    file: &mut std::fs::File,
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
        let mut urandom = File::open("/dev/urandom")?;
        urandom.read_exact(slice)
    }
}

/// 构造单条失败或被安全阻断的粉碎执行明细项。
pub(crate) fn failed_outcome(path: String, error: String) -> ShredItemOutcome {
    ShredItemOutcome {
        path,
        succeeded: false,
        bytes_shredded: 0,
        unlocked_immutable: false,
        error: Some(error),
    }
}

/// 构造粉碎操作被用户主动取消时返回的领域错误。
pub(crate) fn shred_cancelled_error() -> DomainError {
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

#[cfg(test)]
#[path = "shredder_tests.rs"]
mod tests;
