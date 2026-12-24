//! 托管 Apple Mail 索引优化的 0700 私有同卷备份、O_NOFOLLOW 安全复制与不可吞错原子回滚。

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use omm_scanner::run_command_output_sync;

pub(crate) const ENVELOPE_INDEX_NAME: &str = "Envelope Index"; // Apple Mail SQLite 索引主文件名
const PS_BIN: &str = "/bin/ps"; // 查询当前运行进程的绝对路径
const PS_TIMEOUT: Duration = Duration::from_secs(5); // 进程探测超时时间
const MAIL_ROOT_REL: &str = "Library/Mail"; // Apple Mail 本地数据根目录相对路径
const BACKUP_DIR_MODE: u32 = 0o700; // 私有同卷备份目录权限掩码
static MAIL_BACKUP_SEQ: AtomicU64 = AtomicU64::new(1); // 防碰撞备份目录单调序号

/// 表示定位 Apple Mail Envelope Index 时的检测结果分类。
#[derive(Debug, PartialEq, Eq)]
pub enum MailIndexLookup {
    /// 成功定位到受控且非符号链接的 Envelope Index 规范路径。
    Found(PathBuf),
    /// 未检测到本地 Apple Mail 索引文件。
    NotFound,
    /// 访问 ~/Library/Mail 遇到系统隐私或完全磁盘访问权限受限。
    PermissionDenied(String),
    /// 索引文件或父目录存在符号链接逃逸等安全异常。
    Unsafe(String),
}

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
        return Ok(());
    }
    match fs::symlink_metadata(&live) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "安全护栏拦截：回滚清理时检测到符号链接附属文件 {}；原始备份已保留于 {}",
            live.display(),
            backup_dir.display()
        )),
        Ok(meta) if meta.is_file() => fs::remove_file(&live).map_err(|err| {
            format!(
                "清理临时附属文件 {suffix} 失败（{err}）；原始备份已保留于 {}",
                backup_dir.display()
            )
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "检查残余附属文件 {suffix} 失败（{err}）；原始备份已保留于 {}",
            backup_dir.display()
        )),
    }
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

/// 检测当前系统是否存在正在运行的 Apple Mail 进程。
pub fn is_apple_mail_running() -> Result<bool, String> {
    let output = run_command_output_sync(Path::new(PS_BIN), &["-axo", "comm="], PS_TIMEOUT)?;
    if !output.status.success() {
        return Err(format!(
            "检测 Apple Mail 运行状态失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_ps_for_apple_mail(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// 解析 ps -axo comm= 输出以准确识别 Apple Mail 进程（避免误判其他含 mail 字样进程）。
pub fn parse_ps_for_apple_mail(stdout: &str) -> bool {
    stdout.lines().any(|raw_line| {
        let trimmed = raw_line.trim();
        trimmed == "Mail" || trimmed.ends_with("/Mail.app/Contents/MacOS/Mail")
    })
}

/// 在指定用户主目录下定位最新版本的非符号链接 Envelope Index 数据库文件。
pub fn find_mail_envelope_index(home: &Path) -> MailIndexLookup {
    let mail_root = home.join(MAIL_ROOT_REL);
    let root_meta = match fs::symlink_metadata(&mail_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return MailIndexLookup::NotFound,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return MailIndexLookup::PermissionDenied(format!(
                "访问 {} 权限不足（需要完全磁盘访问权限 FDA）",
                mail_root.display()
            ));
        }
        Err(err) => return MailIndexLookup::Unsafe(format!("无法访问 Mail 目录：{err}")),
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return MailIndexLookup::Unsafe(
            "安全护栏拦截：~/Library/Mail 为符号链接或非目录".to_string(),
        );
    }
    let canon_root = match fs::canonicalize(&mail_root) {
        Ok(path) => path,
        Err(err) => return MailIndexLookup::Unsafe(format!("无法规范化 Mail 目录：{err}")),
    };

    let entries = match fs::read_dir(&canon_root) {
        Ok(iter) => iter,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return MailIndexLookup::PermissionDenied(format!(
                "读取 {} 权限不足（需要完全磁盘访问权限 FDA）",
                canon_root.display()
            ));
        }
        Err(err) => return MailIndexLookup::Unsafe(format!("无法列举 Mail 版本目录：{err}")),
    };

    let mut version_dirs: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(version) = parse_mail_version_number(&path) {
            version_dirs.push((version, path));
        }
    }
    version_dirs.sort_by_key(|entry| std::cmp::Reverse(entry.0));

    for (_, version_dir) in version_dirs {
        match inspect_version_envelope_index(&canon_root, &version_dir) {
            MailIndexLookup::NotFound => continue,
            other => return other,
        }
    }
    MailIndexLookup::NotFound
}

/// 校验单个 V* 版本目录下的 MailData/Envelope Index 合法性与规范路径归属。
fn inspect_version_envelope_index(canon_root: &Path, version_dir: &Path) -> MailIndexLookup {
    let Ok(vmeta) = fs::symlink_metadata(version_dir) else {
        return MailIndexLookup::NotFound;
    };
    if vmeta.file_type().is_symlink() || !vmeta.is_dir() {
        return MailIndexLookup::NotFound;
    }
    let index_path = version_dir.join("MailData").join(ENVELOPE_INDEX_NAME);
    match fs::symlink_metadata(&index_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            MailIndexLookup::Unsafe(format!("安全护栏拦截：{} 为符号链接", index_path.display()))
        }
        Ok(meta) if meta.is_file() => match fs::canonicalize(&index_path) {
            Ok(canon) if canon.starts_with(canon_root) => MailIndexLookup::Found(canon),
            Ok(canon) => MailIndexLookup::Unsafe(format!(
                "安全护栏拦截：索引规范路径逃逸出 Mail 目录（{}）",
                canon.display()
            )),
            Err(err) => MailIndexLookup::Unsafe(format!("无法规范化索引路径：{err}")),
        },
        Ok(_) => MailIndexLookup::NotFound,
        Err(err) if err.kind() == ErrorKind::NotFound => MailIndexLookup::NotFound,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            MailIndexLookup::PermissionDenied(format!(
                "读取 {} 权限不足（需要完全磁盘访问权限 FDA）",
                index_path.display()
            ))
        }
        Err(err) => MailIndexLookup::Unsafe(format!("读取索引元数据失败：{err}")),
    }
}

/// 解析形如 V10、V11 的 Apple Mail 版本目录号。
fn parse_mail_version_number(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix('V')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}
