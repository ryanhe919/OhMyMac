//! 提供安全隔离区底层 0700 目录收敛、0600 独占写入、反符号链接读写与零覆盖销毁原语。

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use omm_domain::{DomainError, MacOsSafetyGuard, SafetyGuard};

use crate::malware_crypto::sha256_bytes;

const VAULT_DIR_MODE: u32 = 0o700; // 安全隔离区根目录与载荷子目录权限位
const VAULT_FILE_MODE: u32 = 0o600; // 隔离载荷与索引文件严格去执行权限位
const MAX_QUARANTINE_FILE_BYTES: u64 = 256 * 1024 * 1024; // 单文件允许移入隔离区的最大字节上限（256 MiB）
pub(crate) const RESTORE_SAFE_MODE_MASK: u32 = 0o0777; // 还原时用于剥离 SUID/SGID/Sticky 特殊权限的掩码

/// 严格以 `O_NOFOLLOW` 打开目标常规文件并读取明文字节与原始权限，拒绝符号链接和目录。
pub(crate) fn read_target_regular_file_strict(
    path: &Path,
) -> Result<(Vec<u8>, u32, PathBuf), DomainError> {
    let lmeta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "refusing to quarantine symlink target".to_string(),
        });
    }
    if !lmeta.is_file() {
        return Err(DomainError::InvalidArgument(format!(
            "quarantine only accepts regular files (refused non-regular target): {}",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    MacOsSafetyGuard.validate_removable(&canonical)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&canonical).map_err(|source| DomainError::Io {
        path: canonical.clone(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| DomainError::Io {
        path: canonical.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(DomainError::InvalidArgument(format!(
            "target is no longer a regular file: {}",
            canonical.display()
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
            path: canonical.clone(),
            source,
        })?;
    #[cfg(unix)]
    let original_mode = {
        use std::os::unix::fs::PermissionsExt;

        meta.permissions().mode() & 0o7777
    };
    #[cfg(not(unix))]
    let original_mode = 0o600;
    Ok((data, original_mode, canonical))
}

/// 校验还原目标路径合法、父目录存在且非符号链接，同时目标路径本身不存在或不是符号链接。
pub(crate) fn validate_restore_destination_safe(destination: &Path) -> Result<(), DomainError> {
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
    MacOsSafetyGuard.validate_removable(destination)?;
    let parent = destination.parent().ok_or_else(|| {
        DomainError::InvalidArgument(format!(
            "restore destination has no parent directory: {}",
            destination.display()
        ))
    })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|source| DomainError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(DomainError::ProtectedPath {
            path: parent.to_path_buf(),
            reason: "refusing to restore into symlink or non-directory parent".to_string(),
        });
    }
    if fs::symlink_metadata(destination).is_ok() {
        return Err(DomainError::ProtectedPath {
            path: destination.to_path_buf(),
            reason: "restore destination already exists; refusing to overwrite".to_string(),
        });
    }
    Ok(())
}

/// 以 `O_CREAT|O_EXCL|O_NOFOLLOW` 独占还原文件并应用剥离 SUID/SGID/Sticky 后的安全权限位。
pub(crate) fn write_restored_file_exclusive(
    destination: &Path,
    plaintext: &[u8],
    safe_mode: u32,
) -> Result<(), DomainError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options
            .mode(safe_mode & RESTORE_SAFE_MODE_MASK)
            .custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let sanitized = safe_mode & RESTORE_SAFE_MODE_MASK;
        file.set_permissions(fs::Permissions::from_mode(sanitized))
            .map_err(|source| DomainError::Io {
                path: destination.to_path_buf(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        let _ = safe_mode;
    }
    Ok(())
}

/// 以 `0600` 无执行权限、`O_CREAT|O_EXCL|O_NOFOLLOW` 与 `sync_all` 独占写入隔离载荷文件。
pub(crate) fn write_exclusive_0600_file(path: &Path, data: &[u8]) -> Result<(), DomainError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(VAULT_FILE_MODE).custom_flags(libc::O_NOFOLLOW);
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

/// 以 `O_NOFOLLOW` 读取隔离载荷或索引文件字节内容。
pub(crate) fn read_blob_nofollow(path: &Path) -> Result<Vec<u8>, DomainError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut out = Vec::new();
    file.read_to_end(&mut out)
        .map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(out)
}

/// 以零字节覆盖隔离载荷文件后执行刷盘与删除，彻底清除磁盘残留。
pub(crate) fn overwrite_and_unlink(path: &Path) -> Result<(), DomainError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "refusing to destroy symlink inside quarantine vault".to_string(),
        });
    }
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut file) = options.open(path) {
        let len = meta.len() as usize;
        let zeros = vec![0u8; len.min(65_536)];
        let _ = file.seek(SeekFrom::Start(0));
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
        let _ = file.sync_all();
    }
    fs::remove_file(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// 创建并验证指定目录为非符号链接、归属当前用户且权限收敛为 `0700`。
pub(crate) fn ensure_dir_0700_owned(dir: &Path) -> Result<(), DomainError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| DomainError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    verify_existing_dir_0700_owned(dir)
}

/// 验证既有隔离区目录非符号链接、归属当前有效 UID 且自动收敛权限为 `0700`。
pub(crate) fn verify_existing_dir_0700_owned(dir: &Path) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| DomainError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "quarantine directory is a symlink or non-directory".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return Err(DomainError::ProtectedPath {
                path: dir.to_path_buf(),
                reason: "quarantine directory is not owned by current user".to_string(),
            });
        }
        if (meta.mode() & 0o777) != VAULT_DIR_MODE {
            fs::set_permissions(dir, fs::Permissions::from_mode(VAULT_DIR_MODE)).map_err(
                |source| DomainError::Io {
                    path: dir.to_path_buf(),
                    source,
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = VAULT_DIR_MODE;
    }
    Ok(())
}

/// 为单条隔离载荷派生独立的 32 字节密钥与 16 字节随机初始化向量。
pub(crate) fn derive_per_entry_key_and_nonce(
    entry_id: &str,
    sha256_hex_val: &str,
    path: &Path,
) -> ([u8; 32], [u8; 16]) {
    let mut entropy = Vec::with_capacity(128);
    entropy.extend_from_slice(entry_id.as_bytes());
    entropy.extend_from_slice(sha256_hex_val.as_bytes());
    entropy.extend_from_slice(path.to_string_lossy().as_bytes());
    entropy.extend_from_slice(&std::process::id().to_be_bytes());
    let mut os_rand = [0u8; 32];
    if let Ok(mut urandom) = fs::File::open("/dev/urandom") {
        let _ = urandom.read_exact(&mut os_rand);
    }
    entropy.extend_from_slice(&os_rand);
    let key = sha256_bytes(&entropy);
    entropy.extend_from_slice(b":nonce");
    let nonce_full = sha256_bytes(&entropy);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_full[..16]);
    (key, nonce)
}
