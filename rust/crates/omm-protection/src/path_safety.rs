//! 提供全链路反符号链接校验、0700 原子备份与失败保底回滚、0600 原子落盘及真实主目录判定能力。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{DomainError, MacOsSafetyGuard, SafetyGuard};

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1); // 进程内临时备份目录序号计数器
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1); // 进程内原子暂存文件序号计数器
const BACKUP_DIR_MODE: u32 = 0o700; // 同目录原子备份目录的独占权限位
const SENSITIVE_FILE_MODE: u32 = 0o600; // 敏感隐私文件原子重写后的独占权限位
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5; // FNV-1a 32 位哈希初始偏置常量
const FNV_PRIME: u32 = 0x0100_0193; // FNV-1a 32 位哈希乘法素数常量
pub const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"]; // 需协同校验备份的 SQLite 附带文件后缀集合

/// 描述备份目录内单个原始文件与备份副本路径映射的具名结构体。
#[derive(Debug, Clone)]
pub struct BackupEntry {
    /// 目标原始文件规范路径。
    pub original: PathBuf,
    /// 同目录备份子目录中的副本路径。
    pub backup_copy: PathBuf,
}

/// 校验目标文件从主目录经允许根目录至末端的每一级均不含符号链接且通过安全护栏。
pub fn ensure_safe_regular_file(
    home_dir: &Path,
    expected_root: &Path,
    path: &Path,
) -> Result<PathBuf, DomainError> {
    validate_path_containment(home_dir, expected_root, path, false)
}

/// 校验目标目录从主目录经允许根目录至末端的每一级均不含符号链接且通过安全护栏。
pub fn ensure_safe_directory(
    home_dir: &Path,
    expected_root: &Path,
    path: &Path,
) -> Result<PathBuf, DomainError> {
    validate_path_containment(home_dir, expected_root, path, true)
}

/// 校验现有 SQLite 附带文件（`-wal`/`-shm`/`-journal`）均为非符号链接的常规文件。
pub fn validate_sqlite_sidecars_no_symlink(primary: &Path) -> Result<(), DomainError> {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = append_filename_suffix(primary, suffix);
        let Ok(meta) = fs::symlink_metadata(&sidecar) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(DomainError::ProtectedPath {
                path: sidecar,
                reason: format!("SQLite sidecar ({suffix}) is a symlink or non-regular file"),
            });
        }
    }
    Ok(())
}

/// 计算主数据库文件及其所有存在的非符号链接 SQLite 附带文件总逻辑字节大小。
pub fn sqlite_total_size_bytes(primary: &Path) -> u64 {
    let mut total = fs::symlink_metadata(primary)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = append_filename_suffix(primary, suffix);
        if let Ok(meta) = fs::symlink_metadata(&sidecar)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// 校验路径通过安全护栏、从主目录至目标末端全链无符号链接且规范化后被约束在根目录内。
fn validate_path_containment(
    home_dir: &Path,
    expected_root: &Path,
    path: &Path,
    expect_dir: bool,
) -> Result<PathBuf, DomainError> {
    MacOsSafetyGuard.validate_removable(path)?;
    let canonical_home = fs::canonicalize(home_dir).map_err(|source| DomainError::Io {
        path: home_dir.to_path_buf(),
        source,
    })?;
    verify_relative_chain_no_symlinks(&canonical_home, home_dir, expected_root)?;
    let canonical_root = fs::canonicalize(expected_root).map_err(|source| DomainError::Io {
        path: expected_root.to_path_buf(),
        source,
    })?;
    if !canonical_root.starts_with(&canonical_home) {
        return Err(DomainError::ProtectedPath {
            path: expected_root.to_path_buf(),
            reason: "privacy root directory resolves outside user home".to_string(),
        });
    }
    verify_relative_chain_no_symlinks(&canonical_home, home_dir, path)?;
    let meta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "symlink targets are strictly rejected during privacy cleanup".to_string(),
        });
    }
    if expect_dir && !meta.is_dir() {
        return Err(DomainError::InvalidArgument(format!(
            "expected directory target: {}",
            path.display()
        )));
    }
    if !expect_dir && !meta.is_file() {
        return Err(DomainError::InvalidArgument(format!(
            "expected regular file target: {}",
            path.display()
        )));
    }
    let canonical_target = fs::canonicalize(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "target resolves outside allowed privacy root directory".to_string(),
        });
    }
    Ok(canonical_target)
}

/// 从主目录起始逐级检查至目标路径的每一个路径分量，拦截任意中间或末端符号链接。
fn verify_relative_chain_no_symlinks(
    canonical_home: &Path,
    raw_home: &Path,
    target: &Path,
) -> Result<(), DomainError> {
    let rel = target
        .strip_prefix(raw_home)
        .or_else(|_| target.strip_prefix(canonical_home))
        .map_err(|_| DomainError::ProtectedPath {
            path: target.to_path_buf(),
            reason: "target path is outside configured user home directory".to_string(),
        })?;
    let mut cursor = canonical_home.to_path_buf();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => {
                cursor.push(seg);
                let meta = fs::symlink_metadata(&cursor).map_err(|source| DomainError::Io {
                    path: cursor.clone(),
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    return Err(DomainError::ProtectedPath {
                        path: target.to_path_buf(),
                        reason: format!(
                            "path component '{}' is a symlink and is strictly rejected",
                            cursor.display()
                        ),
                    });
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(DomainError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "illegal path traversal component".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// 在不跟随任何符号链接的前提下安全移除经过全链路校验的目标文件或目录内容。
pub fn remove_safe_target(
    home_dir: &Path,
    expected_root: &Path,
    path: &Path,
) -> Result<(u64, u64), DomainError> {
    MacOsSafetyGuard.validate_removable(path)?;
    let meta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "refusing to delete symlink privacy target".to_string(),
        });
    }
    if meta.is_dir() {
        let canonical = ensure_safe_directory(home_dir, expected_root, path)?;
        remove_directory_contents_safely(&canonical)
    } else {
        let canonical = ensure_safe_regular_file(home_dir, expected_root, path)?;
        let size = omm_scanner::calculate_path_size_bytes(&canonical);
        fs::remove_file(&canonical).map_err(|source| DomainError::Io {
            path: canonical,
            source,
        })?;
        Ok((1, size))
    }
}

/// 递归清理目录内常规子项并跳过符号链接，返回移除项数与回收字节数。
fn remove_directory_contents_safely(dir: &Path) -> Result<(u64, u64), DomainError> {
    let entries = fs::read_dir(dir).map_err(|source| DomainError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut removed_items = 0u64;
    let mut reclaimed_bytes = 0u64;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| DomainError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let child = entry.path();
        let meta = fs::symlink_metadata(&child).map_err(|source| DomainError::Io {
            path: child.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let (sub_items, sub_bytes) = remove_directory_contents_safely(&child)?;
            removed_items = removed_items.saturating_add(sub_items);
            reclaimed_bytes = reclaimed_bytes.saturating_add(sub_bytes);
            let _ = fs::remove_dir(&child);
        } else {
            let bytes = omm_scanner::file_disk_bytes(&meta);
            fs::remove_file(&child).map_err(|source| DomainError::Io {
                path: child,
                source,
            })?;
            removed_items = removed_items.saturating_add(1);
            reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
        }
    }
    Ok((removed_items, reclaimed_bytes))
}

/// 使用 0700 备份、0600 `O_EXCL|O_NOFOLLOW` 暂存文件落盘与原子重命名替换单个敏感文件。
pub fn atomic_replace_with_backup(
    home_dir: &Path,
    expected_root: &Path,
    target: &Path,
    payload: &[u8],
) -> Result<u64, DomainError> {
    let canonical = ensure_safe_regular_file(home_dir, expected_root, target)?;
    let size_before = fs::symlink_metadata(&canonical)
        .map(|m| m.len())
        .unwrap_or(0);
    let parent = canonical.parent().ok_or_else(|| {
        DomainError::InvalidArgument(format!("invalid file path: {}", canonical.display()))
    })?;
    let backup = AtomicFileBackup::create(&canonical, false)?;
    let temp = match write_secure_temp_file(parent, ".omm-privacy-tmp", payload) {
        Ok(path) => path,
        Err(err) => return Err(backup.rollback_with_primary_error(err)),
    };
    if let Err(source) = fs::rename(&temp, &canonical) {
        let _ = fs::remove_file(&temp);
        let primary_err = DomainError::Io {
            path: canonical,
            source,
        };
        return Err(backup.rollback_with_primary_error(primary_err));
    }
    backup.cleanup();
    Ok(size_before.saturating_sub(payload.len() as u64))
}

/// 以 0600 权限、`O_EXCL|O_NOFOLLOW` 与显式 `sync_all` 在同目录创建独占暂存文件。
fn write_secure_temp_file(
    parent: &Path,
    prefix: &str,
    payload: &[u8],
) -> Result<PathBuf, DomainError> {
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!("{prefix}-{}-{seq}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options
            .mode(SENSITIVE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(&temp_path).map_err(|source| DomainError::Io {
        path: temp_path.clone(),
        source,
    })?;
    if let Err(source) = file.write_all(payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(DomainError::Io {
            path: temp_path,
            source,
        });
    }
    Ok(temp_path)
}

/// 管理单次原地数据库或配置文件修改前的同目录 0700 原子备份与失败保底保留。
pub struct AtomicFileBackup {
    backup_dir: PathBuf,
    entries: Vec<BackupEntry>,
    sidecars: Vec<PathBuf>,
    preserve_on_drop: bool,
}

impl AtomicFileBackup {
    /// 在目标文件同目录下创建 0700 备份目录并复制主文件及合法 SQLite 附带文件；中途失败自动清理残留目录。
    pub fn create(primary: &Path, include_sqlite_sidecars: bool) -> Result<Self, DomainError> {
        if include_sqlite_sidecars {
            validate_sqlite_sidecars_no_symlink(primary)?;
        }
        let parent = primary.parent().ok_or_else(|| {
            DomainError::InvalidArgument(format!(
                "backup target has no parent directory: {}",
                primary.display()
            ))
        })?;
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let backup_dir = parent.join(format!(".omm-privacy-backup-{}-{seq}", std::process::id()));
        create_restricted_dir(&backup_dir)?;

        match populate_backup_entries(primary, &backup_dir, include_sqlite_sidecars) {
            Ok((entries, sidecars)) => Ok(Self {
                backup_dir,
                entries,
                sidecars,
                preserve_on_drop: false,
            }),
            Err(err) => {
                let _ = fs::remove_dir_all(&backup_dir);
                Err(err)
            }
        }
    }

    /// 返回同目录备份目录路径以便测试或失败错误消息引用。
    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// 以非符号链接校验和同目录原子 `rename` 恢复全部备份文件；失败时保留备份目录并返回错误。
    pub fn restore(&mut self) -> Result<(), DomainError> {
        for sidecar in &self.sidecars {
            if self.entries.iter().any(|entry| &entry.original == sidecar) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(sidecar) {
                if meta.file_type().is_symlink() {
                    self.preserve_on_drop = true;
                    return Err(DomainError::ProtectedPath {
                        path: sidecar.clone(),
                        reason: "refusing to remove symlink sidecar during rollback".to_string(),
                    });
                }
                if let Err(source) = fs::remove_file(sidecar) {
                    self.preserve_on_drop = true;
                    return Err(DomainError::Io {
                        path: sidecar.clone(),
                        source,
                    });
                }
            }
        }
        for entry in &self.entries {
            if let Ok(meta) = fs::symlink_metadata(&entry.original)
                && meta.file_type().is_symlink()
            {
                self.preserve_on_drop = true;
                return Err(DomainError::ProtectedPath {
                    path: entry.original.clone(),
                    reason: "refusing to overwrite symlink during atomic backup restore"
                        .to_string(),
                });
            }
            if let Err(source) = fs::rename(&entry.backup_copy, &entry.original) {
                self.preserve_on_drop = true;
                return Err(DomainError::Io {
                    path: entry.original.clone(),
                    source,
                });
            }
        }
        Ok(())
    }

    /// 尝试原子回滚；回滚成功时清理备份目录并返回原始错误，回滚失败时保留备份目录并在错误中报告路径。
    pub fn rollback_with_primary_error(mut self, primary_err: DomainError) -> DomainError {
        match self.restore() {
            Ok(()) => {
                self.cleanup();
                primary_err
            }
            Err(restore_err) => {
                self.preserve_on_drop = true;
                DomainError::ProviderFailure {
                    provider: "protection".to_string(),
                    message: format!(
                        "primary error: {primary_err}; rollback failed: {restore_err}; backup preserved at {}",
                        self.backup_dir.display()
                    ),
                }
            }
        }
    }

    /// 在主操作或回滚确认成功后显式解除保护并删除临时备份目录。
    pub fn cleanup(mut self) {
        self.preserve_on_drop = false;
        let _ = fs::remove_dir_all(&self.backup_dir);
    }
}

impl Drop for AtomicFileBackup {
    /// 仅在未标记失败保底保留时移除临时备份目录，防止回滚失败后销毁用户唯一备份。
    fn drop(&mut self) {
        if !self.preserve_on_drop && self.backup_dir.exists() {
            let _ = fs::remove_dir_all(&self.backup_dir);
        }
    }
}

#[cfg(unix)]
const PASSWD_BUF_INITIAL_LEN: usize = 4096; // getpwuid_r 线程安全缓冲区初始字节长度
#[cfg(unix)]
const PASSWD_BUF_MAX_LEN: usize = 65_536; // getpwuid_r 遭遇 ERANGE 扩容时的最大字节上限

/// 判断给定目录是否与当前有效 Unix 用户的真实登录主目录一致，用于保护沙盒测试不向宿主发信号。
pub fn is_real_login_home(home_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(canon_given) = fs::canonicalize(home_dir) else {
            return false;
        };
        let Some(login_path) = lookup_unix_login_home() else {
            return false;
        };
        let Ok(canon_login) = fs::canonicalize(login_path) else {
            return false;
        };
        canon_given == canon_login
    }
    #[cfg(not(unix))]
    {
        let _ = home_dir;
        false
    }
}

/// 通过线程安全的 POSIX `getpwuid_r` 查询当前有效用户的登录主目录路径。
#[cfg(unix)]
fn lookup_unix_login_home() -> Option<PathBuf> {
    use std::ffi::{CStr, OsString};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStringExt;

    let uid = unsafe { libc::geteuid() };
    let mut buf_len = PASSWD_BUF_INITIAL_LEN;
    while buf_len <= PASSWD_BUF_MAX_LEN {
        let mut pwd = MaybeUninit::<libc::passwd>::zeroed();
        let mut buf: Vec<libc::c_char> = vec![0; buf_len];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            buf_len = buf_len.saturating_mul(2);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let pwd = unsafe { pwd.assume_init() };
        if pwd.pw_dir.is_null() {
            return None;
        }
        let bytes = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes().to_vec();
        return Some(PathBuf::from(OsString::from_vec(bytes)));
    }
    None
}

/// 计算任意原始标识字符串的确定性 8 位十六进制短哈希后缀以消除规范化后命名冲突。
pub fn stable_short_hash(raw: &str) -> String {
    let mut hash = FNV_OFFSET_BASIS;
    for byte in raw.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{hash:08x}")
}

/// 为给定路径文件名末尾追加指定后缀。
pub fn append_filename_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// 复制主文件与全部非符号链接 SQLite 附带文件到备份目录并返回登记列表。
fn populate_backup_entries(
    primary: &Path,
    backup_dir: &Path,
    include_sqlite_sidecars: bool,
) -> Result<(Vec<BackupEntry>, Vec<PathBuf>), DomainError> {
    let mut entries = Vec::new();
    let mut sidecars = Vec::new();
    copy_into_backup(primary, backup_dir, "primary", &mut entries)?;

    if include_sqlite_sidecars {
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            let sidecar = append_filename_suffix(primary, suffix);
            sidecars.push(sidecar.clone());
            let Ok(meta) = fs::symlink_metadata(&sidecar) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DomainError::ProtectedPath {
                    path: sidecar,
                    reason: format!("SQLite sidecar ({suffix}) is not a safe regular file"),
                });
            }
            let backup_name = format!("sidecar{suffix}");
            copy_into_backup(&sidecar, backup_dir, &backup_name, &mut entries)?;
        }
    }
    Ok((entries, sidecars))
}

/// 将单个常规源文件复制到备份目录并登记具名映射记录。
fn copy_into_backup(
    source: &Path,
    backup_dir: &Path,
    backup_name: &str,
    entries: &mut Vec<BackupEntry>,
) -> Result<(), DomainError> {
    let destination = backup_dir.join(backup_name);
    fs::copy(source, &destination).map_err(|err| DomainError::Io {
        path: source.to_path_buf(),
        source: err,
    })?;
    entries.push(BackupEntry {
        original: source.to_path_buf(),
        backup_copy: destination,
    });
    Ok(())
}

/// 创建权限收敛为 0700 的独占临时备份目录。
fn create_restricted_dir(dir: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let mut builder = fs::DirBuilder::new();
        builder.mode(BACKUP_DIR_MODE);
        builder.create(dir).map_err(|source| DomainError::Io {
            path: dir.to_path_buf(),
            source,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (BACKUP_DIR_MODE, SENSITIVE_FILE_MODE);
        fs::create_dir(dir).map_err(|source| DomainError::Io {
            path: dir.to_path_buf(),
            source,
        })
    }
}
