//! 提供隐私清理专用的路径边界校验、反符号链接逃逸检查与同目录 0700 原子备份回滚封装。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{DomainError, MacOsSafetyGuard, SafetyGuard};

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1); // 进程内临时备份目录序号计数器
const BACKUP_DIR_MODE: u32 = 0o700; // 同目录原子备份目录的独占权限位

/// 校验目标路径不含符号链接逃逸、通过系统安全护栏且位于允许根目录内的常规文件。
pub fn ensure_safe_regular_file(path: &Path, expected_root: &Path) -> Result<PathBuf, DomainError> {
    validate_path_containment(path, expected_root, false)
}

/// 校验目标路径不含符号链接逃逸、通过系统安全护栏且严格位于允许根目录内的子目录。
pub fn ensure_safe_directory(path: &Path, expected_root: &Path) -> Result<PathBuf, DomainError> {
    validate_path_containment(path, expected_root, true)
}

/// 校验路径通过安全护栏、不存在符号链接且规范化后被严格约束在允许根目录内。
fn validate_path_containment(
    path: &Path,
    expected_root: &Path,
    expect_dir: bool,
) -> Result<PathBuf, DomainError> {
    MacOsSafetyGuard.validate_removable(path)?;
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
    let canonical_root = fs::canonicalize(expected_root).map_err(|source| DomainError::Io {
        path: expected_root.to_path_buf(),
        source,
    })?;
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
    verify_no_intermediate_symlinks(&canonical_root, path)?;
    Ok(canonical_target)
}

/// 逐级核查根目录至目标路径之间是否存在符号链接组件。
fn verify_no_intermediate_symlinks(
    canonical_root: &Path,
    target: &Path,
) -> Result<(), DomainError> {
    let mut cursor = target.parent();
    while let Some(dir) = cursor {
        if let Ok(canon_dir) = fs::canonicalize(dir)
            && canon_dir == canonical_root
        {
            break;
        }
        let meta = fs::symlink_metadata(dir).map_err(|source| DomainError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(DomainError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "parent component is a symlink".to_string(),
            });
        }
        cursor = dir.parent();
    }
    Ok(())
}

/// 在不跟随任何符号链接的前提下安全移除经过校验的目标文件或目录内容。
pub fn remove_safe_target(path: &Path, expected_root: &Path) -> Result<(u64, u64), DomainError> {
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
        let canonical = ensure_safe_directory(path, expected_root)?;
        remove_directory_contents_safely(&canonical)
    } else {
        let canonical = ensure_safe_regular_file(path, expected_root)?;
        let size = omm_scanner::calculate_path_size_bytes(&canonical);
        fs::remove_file(&canonical).map_err(|source| DomainError::Io {
            path: canonical,
            source,
        })?;
        Ok((1, size))
    }
}

/// 递归清理目录内所有常规子项并跳过符号链接，返回移除项数与回收字节数。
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

/// 管理单次原地数据库或配置文件修改前的同目录 0700 原子备份与失败回滚。
pub struct AtomicFileBackup {
    backup_dir: PathBuf,
    originals: Vec<(PathBuf, PathBuf)>,
    sidecars: Vec<PathBuf>,
}

impl AtomicFileBackup {
    /// 在目标文件同目录下创建 0700 备份目录并复制主文件及可选 SQLite 日志附带文件。
    pub fn create(primary: &Path, include_sqlite_sidecars: bool) -> Result<Self, DomainError> {
        let parent = primary.parent().ok_or_else(|| {
            DomainError::InvalidArgument(format!(
                "backup target has no parent directory: {}",
                primary.display()
            ))
        })?;
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let backup_dir = parent.join(format!(".omm-privacy-backup-{}-{seq}", std::process::id()));
        create_restricted_dir(&backup_dir)?;

        let mut originals = Vec::new();
        let mut sidecars = Vec::new();
        copy_into_backup(primary, &backup_dir, "primary", &mut originals)?;

        if include_sqlite_sidecars {
            for suffix in ["-wal", "-shm"] {
                let sidecar = append_filename_suffix(primary, suffix);
                sidecars.push(sidecar.clone());
                if sidecar.exists() {
                    let backup_name = format!("sidecar{suffix}");
                    copy_into_backup(&sidecar, &backup_dir, &backup_name, &mut originals)?;
                }
            }
        }

        Ok(Self {
            backup_dir,
            originals,
            sidecars,
        })
    }

    /// 发生写入错误时从备份目录恢复原始文件并清理临时产生的附带文件。
    pub fn restore(&self) -> Result<(), DomainError> {
        for sidecar in &self.sidecars {
            if !self.originals.iter().any(|(orig, _)| orig == sidecar) && sidecar.exists() {
                let _ = fs::remove_file(sidecar);
            }
        }
        for (original, backup_copy) in &self.originals {
            fs::copy(backup_copy, original).map_err(|source| DomainError::Io {
                path: original.clone(),
                source,
            })?;
        }
        Ok(())
    }

    /// 清理并移除本次修改产生的临时备份目录。
    pub fn cleanup(self) {
        let _ = fs::remove_dir_all(&self.backup_dir);
    }
}

impl Drop for AtomicFileBackup {
    /// 在作用域异常退出时兜底移除临时备份目录。
    fn drop(&mut self) {
        if self.backup_dir.exists() {
            let _ = fs::remove_dir_all(&self.backup_dir);
        }
    }
}

/// 为给定路径文件名末尾追加指定后缀。
pub fn append_filename_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// 将单个源文件复制到备份目录并登记原始映射关系。
fn copy_into_backup(
    source: &Path,
    backup_dir: &Path,
    backup_name: &str,
    originals: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), DomainError> {
    let destination = backup_dir.join(backup_name);
    fs::copy(source, &destination).map_err(|err| DomainError::Io {
        path: source.to_path_buf(),
        source: err,
    })?;
    originals.push((source.to_path_buf(), destination));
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
        let _ = BACKUP_DIR_MODE;
        fs::create_dir(dir).map_err(|source| DomainError::Io {
            path: dir.to_path_buf(),
            source,
        })
    }
}
