//! 提供基于固定目录文件描述符的防 TOCTOU 文件粉碎原语，涵盖 openat、fstat、fchflags、fchmod 与 unlinkat。

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::Path;

use omm_domain::DomainError;

#[cfg(target_os = "macos")]
const MAX_GETPATH_BUF_LEN: usize = 4096; // 查询文件描述符内核规范路径的缓冲区字节长度
#[cfg(target_os = "macos")]
pub(crate) const UF_IMMUTABLE_FLAG: u32 = 0x0000_0002; // macOS 用户不可变锁定标志位 (uchg)
#[cfg(target_os = "macos")]
pub(crate) const SF_IMMUTABLE_FLAG: u32 = 0x0002_0000; // macOS 系统不可变锁定标志位 (schg)
#[cfg(target_os = "macos")]
pub(crate) const SF_DATALESS_FLAG: u32 = 0x4000_0000; // macOS iCloud 仅云端无本地块文件标志位

/// 持有受托管的 Unix 文件描述符并在离开作用域时自动关闭。
pub(crate) struct OwnedFd(libc::c_int);

impl OwnedFd {
    /// 返回底层只读文件描述符整数值。
    pub(crate) fn raw(&self) -> libc::c_int {
        self.0
    }

    /// 转移所有权并将受管文件描述符封装为标准库文件对象。
    pub(crate) fn into_file(self) -> File {
        let fd = self.0;
        std::mem::forget(self);
        unsafe { File::from_raw_fd(fd) }
    }
}

impl Drop for OwnedFd {
    /// 自动关闭持有的底层文件描述符以避免句柄泄漏。
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

/// 持有通过 fdopendir 打开的目录遍历流并在销毁时自动关闭。
struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    /// 自动关闭目录遍历流并释放底层重复目录描述符。
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

/// 将文件系统名称安全编码为无内部空字节的 C 字符串。
pub(crate) fn name_to_cstring(name: &OsStr, path: &Path) -> Result<CString, DomainError> {
    CString::new(name.as_bytes()).map_err(|_| {
        DomainError::InvalidArgument(format!(
            "target path component contains interior NUL byte: {}",
            path.display()
        ))
    })
}

/// 以禁止跟随符号链接与目录限定标志打开目标目录并核验其内核真实规范路径一致。
pub(crate) fn pin_verified_dir(expected_canon: &Path) -> Result<OwnedFd, String> {
    let fd = open_dir_nofollow(expected_canon)
        .map_err(|err| format!("failed to pin directory without following symlinks: {err}"))?;
    verify_fd_matches_canonical(&fd, expected_canon)?;
    Ok(fd)
}

/// 以只读、目录限定、禁止跟随符号链接与 close-on-exec 标志打开指定绝对目录。
pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 相对于已固定父目录文件描述符原子打开禁止跟随符号链接的子目录。
pub(crate) fn open_subdir_at(parent_fd: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 相对于已固定父目录以只读、无跟随且非阻塞模式打开目标文件用于安全复验与解锁。
pub(crate) fn open_entry_readonly_nofollow(
    parent_fd: libc::c_int,
    name: &CStr,
) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 相对于已固定父目录以只写、无跟随且非阻塞模式打开常规文件准备覆写。
pub(crate) fn open_file_write_nofollow(parent_fd: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 在 macOS 上使用 `O_SYMLINK` 原子打开符号链接自身句柄以支持对其执行 `fchflags` 解锁。
#[cfg(target_os = "macos")]
pub(crate) fn open_symlink_itself_at(parent_fd: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_SYMLINK | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 通过 `fstat` 读取已打开文件描述符的当前内核元数据。
pub(crate) fn fstat_fd(fd: libc::c_int) -> io::Result<libc::stat> {
    let mut stat_buf = MaybeUninit::<libc::stat>::zeroed();
    let rc = unsafe { libc::fstat(fd, stat_buf.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat_buf.assume_init() })
}

/// 相对于已固定父目录查询不跟随符号链接的子项内核元数据。
pub(crate) fn fstatat_nofollow(parent_fd: libc::c_int, name: &CStr) -> io::Result<libc::stat> {
    let mut stat_buf = MaybeUninit::<libc::stat>::zeroed();
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            name.as_ptr(),
            stat_buf.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat_buf.assume_init() })
}

/// 提取 `libc::stat` 中的 `(dev, ino)` 跨平台无符号 64 位身份对。
#[cfg(target_os = "macos")]
pub(crate) fn stat_dev_ino(stat: &libc::stat) -> (u64, u64) {
    (u64::try_from(stat.st_dev).unwrap_or(0), stat.st_ino)
}

/// 在非 macOS 平台上提取 `libc::stat` 中的 `(dev, ino)` 无符号 64 位身份对。
#[cfg(not(target_os = "macos"))]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn stat_dev_ino(stat: &libc::stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// 提取 `libc::stat` 中的硬链接计数。
#[cfg(target_os = "macos")]
pub(crate) fn stat_nlink(stat: &libc::stat) -> u64 {
    u64::from(stat.st_nlink)
}

/// 在非 macOS 平台上提取 `libc::stat` 中的硬链接计数。
#[cfg(not(target_os = "macos"))]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn stat_nlink(stat: &libc::stat) -> u64 {
    stat.st_nlink as u64
}

/// 提取 `libc::stat` 中的逻辑文件字节长度。
pub(crate) fn stat_size(stat: &libc::stat) -> u64 {
    u64::try_from(stat.st_size).unwrap_or(0)
}

/// 判断 `libc::stat` 是否表示常规文件。
pub(crate) fn stat_is_reg(stat: &libc::stat) -> bool {
    (stat.st_mode & libc::S_IFMT) == libc::S_IFREG
}

/// 判断 `libc::stat` 是否表示目录。
pub(crate) fn stat_is_dir(stat: &libc::stat) -> bool {
    (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

/// 判断 `libc::stat` 是否表示符号链接。
pub(crate) fn stat_is_lnk(stat: &libc::stat) -> bool {
    (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

/// 提取 `libc::stat` 上的 macOS 用户不可变 (`uchg`) 与系统不可变 (`schg`) 锁定标志。
pub(crate) fn stat_immutable_flags(stat: &libc::stat) -> (bool, bool) {
    #[cfg(target_os = "macos")]
    {
        (
            (stat.st_flags & UF_IMMUTABLE_FLAG) != 0,
            (stat.st_flags & SF_IMMUTABLE_FLAG) != 0,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stat;
        (false, false)
    }
}

/// 判断 `libc::stat` 是否带有 macOS 仅云端无本地块占位标志位 (`SF_DATALESS`)。
pub(crate) fn stat_is_dataless(stat: &libc::stat) -> bool {
    #[cfg(target_os = "macos")]
    {
        (stat.st_flags & SF_DATALESS_FLAG) != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stat;
        false
    }
}

/// 通过已核验文件描述符调用 `fchflags` 清除 macOS 用户不可变锁定标志 (`uchg`)。
pub(crate) fn clear_user_immutable_on_fd(
    fd: libc::c_int,
    path: &Path,
) -> Result<bool, DomainError> {
    #[cfg(target_os = "macos")]
    {
        let fresh = fstat_fd(fd).map_err(|source| DomainError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if (fresh.st_flags & UF_IMMUTABLE_FLAG) == 0 {
            return Ok(false);
        }
        let next_flags = fresh.st_flags & !UF_IMMUTABLE_FLAG;
        let rc = unsafe { libc::fchflags(fd, next_flags) };
        if rc != 0 {
            return Err(DomainError::Io {
                path: path.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(true)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (fd, path);
        Ok(false)
    }
}

/// 对当前用户拥有的只读文件 (`0444`/`0400`) 或只读目录 (`0555`) 通过 `fchmod` 补齐写权限位。
pub(crate) fn ensure_owner_writable_fd(
    fd: libc::c_int,
    is_dir: bool,
    path: &Path,
) -> Result<(), DomainError> {
    let fresh = fstat_fd(fd).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let euid = unsafe { libc::geteuid() };
    if fresh.st_uid != euid {
        return Ok(());
    }
    let required: libc::mode_t = if is_dir { 0o700 } else { 0o200 };
    if (fresh.st_mode & required) == required {
        return Ok(());
    }
    let next_mode: libc::mode_t = (fresh.st_mode & 0o7777) | required;
    let rc = unsafe { libc::fchmod(fd, next_mode) };
    if rc != 0 {
        return Err(DomainError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// 相对于已固定父目录调用 `unlinkat` 原子移除文件、符号链接或空目录。
pub(crate) fn unlink_at(
    parent_fd: libc::c_int,
    name: &CStr,
    flags: libc::c_int,
    path: &Path,
) -> Result<(), DomainError> {
    let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), flags) };
    if rc != 0 {
        return Err(DomainError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// 核验已打开目录文件描述符在 macOS 内核中的真实规范路径与预期完全一致。
#[cfg(target_os = "macos")]
pub(crate) fn verify_fd_matches_canonical(
    fd: &OwnedFd,
    expected_canon: &Path,
) -> Result<(), String> {
    let mut buf = vec![0u8; MAX_GETPATH_BUF_LEN];
    let rc = unsafe { libc::fcntl(fd.raw(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(format!("failed to verify directory descriptor path: {err}"));
    }
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let actual = Path::new(OsStr::from_bytes(&buf[..nul_pos]));
    if actual != expected_canon {
        return Err(format!(
            "directory changed path during pin verification ({})",
            actual.display()
        ));
    }
    Ok(())
}

/// 核验已打开目录文件描述符在 Linux 进程描述符表中的规范路径与预期完全一致。
#[cfg(target_os = "linux")]
pub(crate) fn verify_fd_matches_canonical(
    fd: &OwnedFd,
    expected_canon: &Path,
) -> Result<(), String> {
    let proc_link = format!("/proc/self/fd/{}", fd.raw());
    let actual = std::fs::read_link(proc_link)
        .map_err(|err| format!("failed to verify directory descriptor path: {err}"))?;
    if actual != expected_canon {
        return Err(format!(
            "directory changed path during pin verification ({})",
            actual.display()
        ));
    }
    Ok(())
}

/// 在其他 Unix 平台上通过设备与 inode 一致性核验目录文件描述符未发生替换。
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn verify_fd_matches_canonical(
    fd: &OwnedFd,
    expected_canon: &Path,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let fd_stat = fstat_fd(fd.raw())
        .map_err(|err| format!("failed to stat pinned directory descriptor: {err}"))?;
    let expected_meta = std::fs::symlink_metadata(expected_canon)
        .map_err(|err| format!("failed to inspect expected canonical directory: {err}"))?;
    let (fd_dev, fd_ino) = stat_dev_ino(&fd_stat);
    if fd_dev != expected_meta.dev() || fd_ino != expected_meta.ino() {
        return Err(format!(
            "directory identity changed during pin verification ({})",
            expected_canon.display()
        ));
    }
    Ok(())
}

/// 通过复制目录文件描述符与 `fdopendir` 读取当前固定目录的全部直接子项名称。
pub(crate) fn read_dir_names(dir_fd: libc::c_int) -> io::Result<Vec<CString>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }
    let stream = DirStream(dir_ptr);
    unsafe {
        libc::rewinddir(stream.0);
    }
    collect_dir_stream_entries(&stream)
}

/// 逐条读取已打开目录流中的子项名称并过滤 `.` 与 `..` 特殊目录项。
fn collect_dir_stream_entries(stream: &DirStream) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();
    loop {
        clear_errno();
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let err_code = read_errno();
            if err_code != 0 {
                return Err(io::Error::from_raw_os_error(err_code));
            }
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = c_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(c_name.to_owned());
    }
    Ok(names)
}

/// 在调用 `readdir` 前将当前线程的 macOS 错误码清零。
#[cfg(target_os = "macos")]
fn clear_errno() {
    unsafe {
        *libc::__error() = 0;
    }
}

/// 在调用 `readdir` 前将当前线程的 Linux 错误码清零。
#[cfg(target_os = "linux")]
fn clear_errno() {
    unsafe {
        *libc::__errno_location() = 0;
    }
}

/// 在其他 Unix 平台上提供空实现的线程错误码清零函数。
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn clear_errno() {}

/// 读取当前线程的 macOS 错误码数值。
#[cfg(target_os = "macos")]
fn read_errno() -> i32 {
    unsafe { *libc::__error() }
}

/// 读取当前线程的 Linux 错误码数值。
#[cfg(target_os = "linux")]
fn read_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

/// 在其他 Unix 平台上返回目录读取结束的默认无错误码。
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_errno() -> i32 {
    0
}

#[cfg(test)]
#[path = "shredder_fd_tests.rs"]
mod tests;
