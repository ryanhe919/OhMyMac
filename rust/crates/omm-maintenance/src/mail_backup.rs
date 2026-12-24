//! 托管 Apple Mail 索引优化的 0700 私有同卷备份、O_NOFOLLOW 安全复制与不可吞错原子回滚。

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const ENVELOPE_INDEX_NAME: &str = "Envelope Index"; // Apple Mail SQLite 索引主文件名
const BACKUP_DIR_MODE: u32 = 0o700; // 私有同卷备份目录权限掩码
static MAIL_BACKUP_SEQ: AtomicU64 = AtomicU64::new(1); // 防碰撞备份目录单调序号

pub(crate) const MAIL_SIDECAR_SUFFIXES: &[&str] = &[
    // SQLite WAL 模式下需一并备份与回滚的附属文件后缀列表
    "-wal", "-shm",
];

/// 托管单次 Apple Mail 索引优化事务的 0700 私有同卷备份目录与原始文件状态。
#[derive(Debug)]
pub struct MailBackupSession {
    /// 私有 0700 备份目录绝对路径。
    pub backup_dir: PathBuf,
    had_wal: bool,
    had_shm: bool,
}

impl MailBackupSession {
    /// 在目标索引同卷父目录下创建 0700 私有目录并完整备份主库与 WAL/SHM 附属文件。
    pub fn create(index_path: &Path) -> Result<Self, String> {
        let parent = index_path
            .parent()
            .ok_or_else(|| "Envelope Index 缺少父目录".to_string())?;
        let backup_dir = parent.join(unique_backup_name(".ohmymac-mail-backup"));
        create_private_dir(&backup_dir)
            .map_err(|err| format!("创建 0700 私有备份目录失败：{err}"))?;

        let main_dst = backup_dir.join(ENVELOPE_INDEX_NAME);
        if let Err(err) = copy_regular_file_nofollow(index_path, &main_dst) {
            let _ = fs::remove_dir_all(&backup_dir);
            return Err(format!("备份 Envelope Index 主文件失败：{err}"));
        }

        let (had_wal, had_shm) = match backup_sidecars(index_path, &backup_dir) {
            Ok(flags) => flags,
            Err(err) => {
                let _ = fs::remove_dir_all(&backup_dir);
                return Err(err);
            }
        };

        Ok(Self {
            backup_dir,
            had_wal,
            had_shm,
        })
    }

    /// 原子恢复主索引库与 WAL/SHM 附属文件；任何恢复错误均显式上报且绝不删除备份目录。
    pub fn restore(&self, index_path: &Path) -> Result<(), String> {
        let backup_main = self.backup_dir.join(ENVELOPE_INDEX_NAME);
        atomic_restore_file(&backup_main, index_path).map_err(|err| {
            format!(
                "恢复 Envelope Index 失败（{err}）；原始备份已保留于 {}",
                self.backup_dir.display()
            )
        })?;

        restore_or_remove_sidecar(&self.backup_dir, index_path, "-wal", self.had_wal)?;
        restore_or_remove_sidecar(&self.backup_dir, index_path, "-shm", self.had_shm)?;
        Ok(())
    }

    /// 仅在主流程成功或回滚确认完整成功后清理临时 0700 备份目录。
    pub fn cleanup(self) -> Result<(), String> {
        fs::remove_dir_all(&self.backup_dir)
            .map_err(|err| format!("清理临时备份目录 {} 失败：{err}", self.backup_dir.display()))
    }
}

/// 汇总 Envelope Index 及其 -wal / -shm 附属文件的总字节大小。
pub(crate) fn total_index_group_bytes(index_path: &Path) -> u64 {
    let mut total = fs::symlink_metadata(index_path)
        .map(|meta| meta.len())
        .unwrap_or(0);
    for suffix in MAIL_SIDECAR_SUFFIXES {
        let path = sidecar_path(index_path, suffix);
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// 复制主库旁可能存在的 WAL 与 SHM 附属常规文件至 0700 备份目录。
fn backup_sidecars(index_path: &Path, backup_dir: &Path) -> Result<(bool, bool), String> {
    let mut had_wal = false;
    let mut had_shm = false;
    for suffix in MAIL_SIDECAR_SUFFIXES {
        let src = sidecar_path(index_path, suffix);
        match fs::symlink_metadata(&src) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "安全护栏拦截：检测到符号链接附属文件 {}",
                    src.display()
                ));
            }
            Ok(meta) if meta.is_file() => {
                let dst = backup_dir.join(format!("{ENVELOPE_INDEX_NAME}{suffix}"));
                copy_regular_file_nofollow(&src, &dst)
                    .map_err(|err| format!("备份附属文件 {suffix} 失败：{err}"))?;
                if *suffix == "-wal" {
                    had_wal = true;
                } else {
                    had_shm = true;
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(format!("检查附属文件 {suffix} 状态失败：{err}")),
        }
    }
    Ok((had_wal, had_shm))
}

/// 恢复备份中存在的附属文件，或清理原不存在但运行过程中新生成的残余附属文件。
fn restore_or_remove_sidecar(
    backup_dir: &Path,
    index_path: &Path,
    suffix: &str,
    existed_before: bool,
) -> Result<(), String> {
    let live = sidecar_path(index_path, suffix);
    if existed_before {
        let backed = backup_dir.join(format!("{ENVELOPE_INDEX_NAME}{suffix}"));
        atomic_restore_file(&backed, &live).map_err(|err| {
            format!(
                "恢复附属文件 {suffix} 失败（{err}）；原始备份已保留于 {}",
                backup_dir.display()
            )
        })?;
    } else if live.exists() {
        fs::remove_file(&live).map_err(|err| {
            format!(
                "清理临时附属文件 {suffix} 失败（{err}）；原始备份已保留于 {}",
                backup_dir.display()
            )
        })?;
    }
    Ok(())
}

/// 使用 O_NOFOLLOW 与同目录原子重命名从备份文件恢复目标文件。
fn atomic_restore_file(src: &Path, dst: &Path) -> io::Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing destination parent"))?;
    let staging = parent.join(unique_backup_name(".ohmymac-mail-restore"));
    if let Err(err) = copy_regular_file_nofollow(src, &staging) {
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    if let Err(err) = fs::rename(&staging, dst) {
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    Ok(())
}

/// 以 O_NOFOLLOW 打开源与目标常规文件完成流式复制与落盘同步。
fn copy_regular_file_nofollow(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = open_read_nofollow(src)?;
    let mut writer = open_create_new_nofollow(dst)?;
    io::copy(&mut reader, &mut writer)?;
    writer.sync_all()
}

/// 以 O_NOFOLLOW 标志只读打开常规文件。
fn open_read_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    opts.open(path)
}

/// 以 O_NOFOLLOW 与排他创建标志新建私有目标文件。
fn open_create_new_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    opts.open(path)
}

/// 创建权限严格为 0700 的私有备份目录。
fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(BACKUP_DIR_MODE);
    builder.create(path)
}

/// 构造 Envelope Index 同级目录下的 -wal 或 -shm 附属文件路径。
fn sidecar_path(index_path: &Path, suffix: &str) -> PathBuf {
    let mut os = index_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// 生成包含进程号、纳秒时间戳与单调序号的防碰撞隐藏名称。
fn unique_backup_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = MAIL_BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
}
