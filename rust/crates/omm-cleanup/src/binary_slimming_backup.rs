//! 应用瘦身事务的整包 APFS CoW 快照备份、保留符号链接递归复制、原子回滚与安全落盘替换原语。

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::fs;
use std::io;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BACKUP_DIR_MODE: u32 = 0o700; // 临时同卷备份目录的私有权限掩码
#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW: u32 = 0x0001; // macOS clonefile 不跟随符号链接标志位
static STAGING_SEQ: AtomicU64 = AtomicU64::new(1); // 防碰撞临时文件单调递增序号

#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// 调用 macOS APFS clonefile(2) 原子克隆整个目录树并保留二进制、扩展属性与符号链接。
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
}

/// 托管单个瘦身事务的完整应用包快照备份与不可吞错原子回滚状态。
pub(crate) struct SlimmingBackupSession {
    pub(crate) backup_root: PathBuf,
    snapshot_app: PathBuf,
}

impl SlimmingBackupSession {
    /// 优先使用同卷 APFS clonefile 克隆整座应用包，回退时保留全部符号链接递归复制。
    pub(crate) fn create(canonical_app: &Path) -> Result<Self, String> {
        let dir_name = unique_hidden_name(".ohmymac-slimming-backup");
        let backup_root = create_private_backup_dir(canonical_app, &dir_name)?;
        let snapshot_app = backup_root.join("app_snapshot.app");

        if let Err(err) = snapshot_app_bundle(canonical_app, &snapshot_app) {
            let _ = fs::remove_dir_all(&backup_root);
            return Err(format!("无法创建应用整包事务备份：{err}"));
        }

        Ok(Self {
            backup_root,
            snapshot_app,
        })
    }

    /// 完整原子回滚整座应用包（含所有可执行文件、内嵌框架与签名）；失败时绝不删除备份目录。
    pub(crate) fn restore_full_bundle(&self, canonical_app: &Path) -> Result<(), String> {
        if !self.snapshot_app.is_dir() {
            return Err(format!(
                "整包快照不存在，备份目录保留于 {}",
                self.backup_root.display()
            ));
        }

        let parent_swap =
            try_atomic_parent_swap(canonical_app, &self.snapshot_app, &self.backup_root);
        if parent_swap.is_ok() {
            return Ok(());
        }

        if let Err(contents_err) = restore_contents_in_place(canonical_app, &self.snapshot_app) {
            let parent_err = parent_swap.err().unwrap_or_default();
            return Err(format!(
                "同卷替换失败（{parent_err}），包内 Contents 回滚亦失败（{contents_err}）；原始完整备份已保留于 {}",
                self.backup_root.display()
            ));
        }
        Ok(())
    }

    /// 仅在主流程成功或完整回滚确认成功后清理临时备份目录。
    pub(crate) fn cleanup(self) -> Result<(), String> {
        fs::remove_dir_all(&self.backup_root).map_err(|err| {
            format!(
                "清理临时备份目录 {} 失败：{err}",
                self.backup_root.display()
            )
        })
    }
}

/// 优先经由受 O_NOFOLLOW 与 O_EXCL 保护的同目录临时文件原子替换目标二进制。
pub(crate) fn atomic_replace_file(
    src: &Path,
    dst: &Path,
    perms: &fs::Permissions,
) -> io::Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory"))?;
    let staging = parent.join(unique_hidden_name(".ohmymac-thin-staging"));
    let mut src_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)?;
    let mut dst_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staging)?;

    if let Err(err) = copy_and_sync_file(&mut src_file, &mut dst_file, perms) {
        drop(dst_file);
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    drop(dst_file);

    if let Err(err) = fs::rename(&staging, dst) {
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    let _ = fs::remove_file(src);
    Ok(())
}

/// 将源文件内容流式写入已打开的目标句柄、设置权限并落盘同步。
fn copy_and_sync_file(
    src_file: &mut fs::File,
    dst_file: &mut fs::File,
    perms: &fs::Permissions,
) -> io::Result<()> {
    io::copy(src_file, dst_file)?;
    dst_file.set_permissions(perms.clone())?;
    dst_file.sync_all()
}

/// 在应用同级父目录上执行两步原子重命名将整座应用包切换回备份快照。
fn try_atomic_parent_swap(
    canonical_app: &Path,
    snapshot_app: &Path,
    backup_root: &Path,
) -> Result<(), String> {
    let damaged = backup_root.join(unique_hidden_name("damaged_app"));
    fs::rename(canonical_app, &damaged).map_err(|err| format!("无法移出已变更应用包：{err}"))?;

    if let Err(err) = fs::rename(snapshot_app, canonical_app) {
        if let Err(revert_err) = fs::rename(&damaged, canonical_app) {
            tracing::warn!(error = %revert_err, "failed to revert damaged app bundle");
        }
        return Err(format!("无法将备份快照切换回原应用路径：{err}"));
    }
    Ok(())
}

/// 当父目录不可写或跨卷时，在可写应用包内原子替换整个 Contents 目录完成完整回滚。
fn restore_contents_in_place(canonical_app: &Path, snapshot_app: &Path) -> Result<(), String> {
    let snap_contents = snapshot_app.join("Contents");
    if !snap_contents.is_dir() {
        return Err("备份快照缺少 Contents 目录".to_string());
    }
    let live_contents = canonical_app.join("Contents");
    let staged_contents = canonical_app.join(unique_hidden_name(".ohmymac-restore-contents"));
    let damaged_contents = canonical_app.join(unique_hidden_name(".ohmymac-damaged-contents"));

    snapshot_app_bundle(&snap_contents, &staged_contents)
        .map_err(|err| format!("无法暂存回滚 Contents 目录：{err}"))?;

    if let Err(err) = fs::rename(&live_contents, &damaged_contents) {
        let _ = fs::remove_dir_all(&staged_contents);
        return Err(format!("无法移出变更后的 Contents 目录：{err}"));
    }
    if let Err(err) = fs::rename(&staged_contents, &live_contents) {
        if let Err(revert_err) = fs::rename(&damaged_contents, &live_contents) {
            tracing::warn!(error = %revert_err, "failed to revert damaged Contents dir");
        }
        if let Err(rm_err) = fs::remove_dir_all(&staged_contents) {
            tracing::warn!(error = %rm_err, "failed to remove staged Contents dir");
        }
        return Err(format!("无法切回完整备份 Contents 目录：{err}"));
    }
    if let Err(rm_err) = fs::remove_dir_all(&damaged_contents) {
        tracing::warn!(error = %rm_err, "failed to remove damaged Contents backup");
    }
    Ok(())
}

/// 优先调用 APFS clonefile(2) 克隆目录树，不支持或跨卷时使用保留符号链接的递归复制。
fn snapshot_app_bundle(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        if try_macos_clonefile(src, dst).is_ok() {
            return Ok(());
        }
    }
    copy_dir_recursive_preserving_symlinks(src, dst)
}

/// 调用 macOS clonefile(2) 在不跟随符号链接的前提下瞬时克隆文件或目录树。
#[cfg(target_os = "macos")]
fn try_macos_clonefile(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "src path contains nul"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dst path contains nul"))?;
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 递归复制整个目录树、文件权限以及全部内部相对或绝对符号链接且不跟随目标。
pub(crate) fn copy_dir_recursive_preserving_symlinks(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    let src_meta = fs::symlink_metadata(src)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let child_src = entry.path();
        let child_dst = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&child_src)?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&child_src)?;
            std::os::unix::fs::symlink(link_target, &child_dst)?;
        } else if meta.is_dir() {
            copy_dir_recursive_preserving_symlinks(&child_src, &child_dst)?;
        } else if meta.is_file() {
            fs::copy(&child_src, &child_dst)?;
            fs::set_permissions(&child_dst, meta.permissions())?;
        }
    }
    fs::set_permissions(dst, src_meta.permissions())?;
    Ok(())
}

/// 优先在应用同卷父目录创建 0700 私有临时备份目录，不可写时回退至系统临时目录。
fn create_private_backup_dir(canonical_app: &Path, dir_name: &str) -> Result<PathBuf, String> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(BACKUP_DIR_MODE);
    if let Some(parent) = canonical_app.parent() {
        let sibling = parent.join(dir_name);
        if builder.create(&sibling).is_ok() {
            return Ok(sibling);
        }
    }
    let fallback = std::env::temp_dir().join(dir_name);
    builder
        .create(&fallback)
        .map_err(|err| format!("无法创建临时备份目录：{err}"))?;
    Ok(fallback)
}

/// 生成包含进程号、纳秒时间戳与递增序号的防碰撞隐藏文件或目录名。
pub(crate) fn unique_hidden_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
}
