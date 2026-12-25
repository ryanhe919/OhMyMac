//! 提供安全隔离区底层无 TOCTOU 的 openat/fstatat/unlinkat 读写、0600 独占落盘、getentropy 密钥派生与零覆盖销毁原语。

#[cfg(unix)]
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use omm_domain::{DomainError, MacOsSafetyGuard, SafetyGuard};

use crate::malware_crypto::sha256_bytes;
use crate::malware_fs::os_random_bytes;
#[cfg(unix)]
use crate::malware_fs::{
    fchmod_file, open_dir_chain_nofollow, openat_create_exclusive_nofollow,
    openat_readonly_nofollow, path_component_to_cstring, unlinkat_best_effort,
    unlinkat_verified_inode,
};

const VAULT_FILE_MODE: u32 = 0o600; // 隔离载荷与索引文件严格去执行权限位
pub(crate) const MAX_QUARANTINE_FILE_BYTES: u64 = 256 * 1024 * 1024; // 单文件允许移入隔离区的最大字节上限（256 MiB）
pub(crate) const MAX_VAULT_INDEX_BYTES: u64 = 16 * 1024 * 1024; // 隔离区索引文件的最大读取字节上限（16 MiB）
pub(crate) const RESTORE_SAFE_MODE_MASK: u32 = 0o0777; // 还原时用于剥离 SUID/SGID/Sticky 特殊权限的掩码

/// 持有已通过父目录链与 `openat(O_NOFOLLOW)` 校验的隔离目标文件句柄，支持按 `(st_dev, st_ino)` 原子解除链接。
pub(crate) struct VerifiedQuarantineTarget {
    /// 目标文件已完整读取并通过上限检查的明文字节内容。
    pub plaintext: Vec<u8>,
    /// 目标文件被隔离前的原始 POSIX 权限位（含低 12 位）。
    pub original_mode: u32,
    /// 逐级无符号链接解析得到的规范绝对路径。
    pub resolved_path: PathBuf,
    #[cfg(unix)]
    parent_dir: File,
    #[cfg(unix)]
    leaf_cstr: CString,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl VerifiedQuarantineTarget {
    /// 在完成载荷与索引落盘后，通过 `fstatat` 复核 `(st_dev, st_ino)` 未被掉包再执行 `unlinkat`。
    pub(crate) fn unlink_verified(&self) -> Result<(), DomainError> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            unlinkat_verified_inode(
                self.parent_dir.as_raw_fd(),
                &self.leaf_cstr,
                self.dev,
                self.ino,
                &self.resolved_path,
            )
        }
        #[cfg(not(unix))]
        {
            fs::remove_file(&self.resolved_path).map_err(|source| DomainError::Io {
                path: self.resolved_path.clone(),
                source,
            })
        }
    }
}

/// 逐级 `O_DIRECTORY|O_NOFOLLOW` 打开父目录并以 `openat(O_NOFOLLOW)` 严格读取常规文件，拦截符号链接与超体积截断。
pub(crate) fn read_target_regular_file_strict(
    path: &Path,
) -> Result<VerifiedQuarantineTarget, DomainError> {
    MacOsSafetyGuard.validate_removable(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let (parent, leaf_os) = split_absolute_parent_and_leaf(path)?;
        let (parent_dir, resolved_parent) = open_dir_chain_nofollow(parent, true)?;
        let leaf_cstr = path_component_to_cstring(leaf_os, path)?;
        let resolved_path = resolved_parent.join(leaf_os);
        MacOsSafetyGuard.validate_removable(&resolved_path)?;

        let file = openat_readonly_nofollow(parent_dir.as_raw_fd(), &leaf_cstr, &resolved_path)?;
        let meta = file.metadata().map_err(|source| DomainError::Io {
            path: resolved_path.clone(),
            source,
        })?;
        if !meta.is_file() {
            return Err(DomainError::InvalidArgument(format!(
                "quarantine only accepts regular files (refused non-regular target): {}",
                resolved_path.display()
            )));
        }
        if meta.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err(DomainError::InvalidArgument(format!(
                "file exceeds maximum quarantine size ({MAX_QUARANTINE_FILE_BYTES} bytes)"
            )));
        }

        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_QUARANTINE_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|source| DomainError::Io {
                path: resolved_path.clone(),
                source,
            })?;
        if (data.len() as u64) > MAX_QUARANTINE_FILE_BYTES {
            return Err(DomainError::InvalidArgument(format!(
                "file grew past maximum quarantine size ({MAX_QUARANTINE_FILE_BYTES} bytes)"
            )));
        }

        Ok(VerifiedQuarantineTarget {
            plaintext: data,
            original_mode: meta.permissions().mode() & 0o7777,
            resolved_path,
            parent_dir,
            leaf_cstr,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let canonical = fs::canonicalize(path).map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        MacOsSafetyGuard.validate_removable(&canonical)?;
        let file = File::open(&canonical).map_err(|source| DomainError::Io {
            path: canonical.clone(),
            source,
        })?;
        let meta = file.metadata().map_err(|source| DomainError::Io {
            path: canonical.clone(),
            source,
        })?;
        if !meta.is_file() || meta.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err(DomainError::InvalidArgument(
                "quarantine target is not a bounded regular file".to_string(),
            ));
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_QUARANTINE_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|source| DomainError::Io {
                path: canonical.clone(),
                source,
            })?;
        if (data.len() as u64) > MAX_QUARANTINE_FILE_BYTES {
            return Err(DomainError::InvalidArgument(format!(
                "file exceeds maximum quarantine size ({MAX_QUARANTINE_FILE_BYTES} bytes)"
            )));
        }
        Ok(VerifiedQuarantineTarget {
            plaintext: data,
            original_mode: 0o600,
            resolved_path: canonical,
        })
    }
}

/// 逐级校验祖先目录无符号链接，以 `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` 独占还原并经 `fchmod` 剥离 SUID/SGID/Sticky 位。
pub(crate) fn write_restored_file_exclusive(
    destination: &Path,
    plaintext: &[u8],
    safe_mode: u32,
) -> Result<(), DomainError> {
    validate_restore_path_lexical(destination)?;
    MacOsSafetyGuard.validate_removable(destination)?;

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;

        let (parent, leaf_os) = split_absolute_parent_and_leaf(destination)?;
        let (parent_dir, resolved_parent) = open_dir_chain_nofollow(parent, false)?;
        let resolved_dest = resolved_parent.join(leaf_os);
        MacOsSafetyGuard.validate_removable(&resolved_dest)?;
        let leaf_cstr = path_component_to_cstring(leaf_os, destination)?;

        let mut file = openat_create_exclusive_nofollow(
            parent_dir.as_raw_fd(),
            &leaf_cstr,
            safe_mode & RESTORE_SAFE_MODE_MASK,
            destination,
        )
        .map_err(|err| map_restore_exists_error(err, destination))?;

        if let Err(source) = file.write_all(plaintext).and_then(|()| file.sync_all()) {
            drop(file);
            unlinkat_best_effort(parent_dir.as_raw_fd(), &leaf_cstr);
            return Err(DomainError::Io {
                path: destination.to_path_buf(),
                source,
            });
        }
        fchmod_file(&file, safe_mode & RESTORE_SAFE_MODE_MASK, destination)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = safe_mode;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .map_err(|source| DomainError::Io {
                path: destination.to_path_buf(),
                source,
            })?;
        if let Err(source) = file.write_all(plaintext).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(destination);
            return Err(DomainError::Io {
                path: destination.to_path_buf(),
                source,
            });
        }
        Ok(())
    }
}

/// 以 `0600` 无执行权限、`O_CREAT|O_EXCL|O_NOFOLLOW` 与 `sync_all` 独占写入隔离载荷或索引文件。
pub(crate) fn write_exclusive_0600_file(path: &Path, data: &[u8]) -> Result<(), DomainError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options
            .mode(VAULT_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    {
        let _ = VAULT_FILE_MODE;
    }
    let mut file = options.open(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if let Err(source) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(DomainError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// 以 `O_NOFOLLOW`、常规文件检查与严格字节上限读取隔离载荷或索引文件内容。
pub(crate) fn read_blob_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, DomainError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "quarantine vault object is not a regular file".to_string(),
        });
    }
    if meta.len() > max_bytes {
        return Err(DomainError::InvalidArgument(format!(
            "quarantine vault object exceeds max allowed size ({max_bytes} bytes)"
        )));
    }
    let mut out = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if (out.len() as u64) > max_bytes {
        return Err(DomainError::InvalidArgument(format!(
            "quarantine vault object grew past max allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(out)
}

/// 以零字节覆盖隔离载荷文件后执行刷盘与删除，严格传播非 `NotFound` 权限或 I/O 错误。
pub(crate) fn overwrite_and_unlink(path: &Path) -> Result<(), DomainError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(DomainError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "refusing to destroy symlink inside quarantine vault".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "refusing to destroy non-regular object inside quarantine vault".to_string(),
        });
    }

    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(DomainError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let len = meta.len() as usize;
    let zeros = vec![0u8; len.min(65_536)];
    file.seek(SeekFrom::Start(0))
        .map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(zeros.len());
        file.write_all(&zeros[..chunk])
            .map_err(|source| DomainError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        remaining -= chunk;
    }
    file.sync_all().map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    drop(file);

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(DomainError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// 基于操作系统 `getentropy` 失败闭环生成单条隔离载荷独立的 32 字节密钥与 16 字节随机初始化向量。
pub(crate) fn derive_per_entry_key_and_nonce(
    entry_id: &str,
    sha256_hex_val: &str,
    path: &Path,
) -> Result<([u8; 32], [u8; 16]), DomainError> {
    let os_rand: [u8; 32] = os_random_bytes()?;
    let mut entropy = Vec::with_capacity(128);
    entropy.extend_from_slice(entry_id.as_bytes());
    entropy.extend_from_slice(sha256_hex_val.as_bytes());
    entropy.extend_from_slice(path.to_string_lossy().as_bytes());
    entropy.extend_from_slice(&std::process::id().to_be_bytes());
    entropy.extend_from_slice(&os_rand);
    let key = sha256_bytes(&entropy);
    entropy.extend_from_slice(b":nonce");
    let nonce_full = sha256_bytes(&entropy);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_full[..16]);
    Ok((key, nonce))
}

/// 校验还原目标路径为无 `.` / `..` 穿越段的绝对路径。
fn validate_restore_path_lexical(destination: &Path) -> Result<(), DomainError> {
    if !destination.is_absolute()
        || destination
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::ProtectedPath {
            path: destination.to_path_buf(),
            reason: "invalid or non-absolute restore destination path".to_string(),
        });
    }
    Ok(())
}

/// 将绝对文件路径拆分为非空父目录与合法叶文件名。
#[cfg(unix)]
fn split_absolute_parent_and_leaf(path: &Path) -> Result<(&Path, &std::ffi::OsStr), DomainError> {
    let parent = path.parent().ok_or_else(|| {
        DomainError::InvalidArgument(format!("path has no parent directory: {}", path.display()))
    })?;
    let leaf = path.file_name().ok_or_else(|| {
        DomainError::InvalidArgument(format!("path has no leaf file name: {}", path.display()))
    })?;
    Ok((parent, leaf))
}

/// 将还原目标已存在导致的 `AlreadyExists` 映射为明确的防覆盖受保护路径错误。
#[cfg(unix)]
fn map_restore_exists_error(err: DomainError, destination: &Path) -> DomainError {
    if let DomainError::Io { ref source, .. } = err
        && source.kind() == ErrorKind::AlreadyExists
    {
        return DomainError::ProtectedPath {
            path: destination.to_path_buf(),
            reason: "restore destination already exists; refusing to overwrite".to_string(),
        };
    }
    err
}
