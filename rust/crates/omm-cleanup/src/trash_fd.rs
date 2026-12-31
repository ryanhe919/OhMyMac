//! 基于打开目录文件描述符的防符号链接调包安全清倒原语。

use std::ffi::{CStr, CString};
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::trash_bins::EmptyTrashResult;

const APFS_BLOCK_BYTES: u64 = 512; // 磁盘块统计单位字节数
const MAX_DELETE_DEPTH: usize = 128; // 清倒废纸篓目录树允许的最大嵌套深度
#[cfg(target_os = "macos")]
const MAX_GETPATH_BUF_LEN: usize = 4096; // 查询文件描述符规范路径的缓冲区字节长度
#[cfg(target_os = "macos")]
const SF_DATALESS_FLAG: u32 = 0x4000_0000; // macOS iCloud 仅云端占位文件标志位
#[cfg(target_os = "macos")]
const UF_COMPRESSED_FLAG: u32 = 0x0000_0020; // macOS APFS 内联压缩文件标志位
#[cfg(target_os = "macos")]
const INLINE_COMPRESSED_MAX_BYTES: u64 = 4_096; // 内联压缩小文件保留逻辑长度上限

/// 持有受托管的 Unix 文件描述符并在离开作用域时自动关闭。
struct OwnedFd(libc::c_int);

impl OwnedFd {
    /// 返回底层只读文件描述符整数值。
    fn raw(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    /// 自动关闭持有的底层文件描述符以避免资源泄漏。
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

/// 持有通过 fdopendir 打开的目录流并在销毁时自动关闭。
struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    /// 自动关闭目录遍历流并释放底层重复文件描述符。
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

/// 持有已通过内核规范路径核验的只读目录文件描述符，防止目录调包竞态。
pub(crate) struct PinnedDirectory {
    fd: OwnedFd,
}

impl PinnedDirectory {
    /// 相对于已固定父目录句柄核验指定子项为非符号链接的真实目录。
    pub(crate) fn fstatat_is_real_dir(&self, name: &str) -> Result<bool, String> {
        let c_name = CString::new(name.as_bytes())
            .map_err(|_| "安全护栏拦截：目录子项名包含非法空字节".to_string())?;
        let stat = fstatat_nofollow(self.fd.raw(), &c_name)
            .map_err(|err| format!("安全护栏拦截：无法读取固定目录子项 {name} 元数据（{err}）"))?;
        Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFDIR)
    }

    /// 相对于已固定父目录句柄核验指定子项为非符号链接的常规文件。
    pub(crate) fn fstatat_is_real_file(&self, name: &str) -> Result<bool, String> {
        let c_name = CString::new(name.as_bytes())
            .map_err(|_| "安全护栏拦截：文件名包含非法空字节".to_string())?;
        let stat = fstatat_nofollow(self.fd.raw(), &c_name)
            .map_err(|err| format!("安全护栏拦截：无法读取固定目录子项 {name} 元数据（{err}）"))?;
        Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFREG)
    }
}

/// 以禁止符号链接跟随标志打开目标目录并核验内核真实规范路径一致。
pub(crate) fn pin_verified_dir(expected_canon: &Path) -> Result<PinnedDirectory, String> {
    let fd = open_dir_nofollow(expected_canon)
        .map_err(|err| format!("安全护栏拦截：无法以 O_NOFOLLOW 固定打开目录（{err}）"))?;
    verify_fd_matches_canonical(&fd, expected_canon)?;
    Ok(PinnedDirectory { fd })
}

/// 表示深度优先清倒过程中的单个已固定父目录栈帧。
struct PinnedDirFrame {
    fd: OwnedFd,
    display_path: PathBuf,
    pending_names: Vec<CString>,
    own_name_in_parent: Option<CString>,
}

/// 在不跟随符号链接的前提下固定打开目标废纸篓目录并安全清空其全部子项。
pub(crate) fn empty_pinned_dir_contents(canon_target: &Path) -> Result<EmptyTrashResult, String> {
    let root_fd = open_dir_nofollow(canon_target)
        .map_err(|err| format!("无法安全打开废纸篓目录（拒绝跟随符号链接）：{err}"))?;
    verify_fd_matches_canonical(&root_fd, canon_target)?;
    let root_names =
        read_dir_names(root_fd.raw()).map_err(|err| format!("无法读取废纸篓目录内容：{err}"))?;

    let mut report = EmptyTrashResult::default();
    let mut stack = vec![PinnedDirFrame {
        fd: root_fd,
        display_path: canon_target.to_path_buf(),
        pending_names: root_names,
        own_name_in_parent: None,
    }];

    while let Some(next_name) = stack.last_mut().and_then(|f| f.pending_names.pop()) {
        process_pinned_entry(&mut stack, next_name, &mut report);
        unwind_completed_frames(&mut stack, &mut report);
    }
    unwind_completed_frames(&mut stack, &mut report);

    Ok(report)
}

/// 在已固定父目录中检查单个子项并决定下钻子目录或执行原子解除链接。
fn process_pinned_entry(
    stack: &mut Vec<PinnedDirFrame>,
    name: CString,
    report: &mut EmptyTrashResult,
) {
    let Some(frame) = stack.last() else {
        return;
    };
    let parent_fd = frame.fd.raw();
    let child_display = frame.display_path.join(name.to_string_lossy().as_ref());
    let depth = stack.len();

    let stat = match fstatat_nofollow(parent_fd, &name) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => {
            report
                .failed_entries
                .push(format!("{}: {err}", child_display.display()));
            return;
        }
    };

    let mode_kind: libc::mode_t = stat.st_mode & libc::S_IFMT;
    if mode_kind == libc::S_IFDIR {
        descend_into_pinned_subdir(stack, parent_fd, name, child_display, depth, report);
        return;
    }

    let bytes = if mode_kind == libc::S_IFLNK {
        0
    } else {
        stat_disk_bytes(&stat)
    };
    unlink_child_at(parent_fd, &name, 0, bytes, &child_display, report);
}

/// 以无符号链接跟随标志原子打开子目录并将其压入活动遍历栈。
fn descend_into_pinned_subdir(
    stack: &mut Vec<PinnedDirFrame>,
    parent_fd: libc::c_int,
    name: CString,
    child_display: PathBuf,
    depth: usize,
    report: &mut EmptyTrashResult,
) {
    if depth >= MAX_DELETE_DEPTH {
        report
            .failed_entries
            .push(format!("{}: 目录层级超过安全上限", child_display.display()));
        return;
    }
    let sub_fd = match open_subdir_at(parent_fd, &name) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => {
            report
                .failed_entries
                .push(format!("{}: {err}", child_display.display()));
            return;
        }
    };
    match read_dir_names(sub_fd.raw()) {
        Ok(pending_names) => stack.push(PinnedDirFrame {
            fd: sub_fd,
            display_path: child_display,
            pending_names,
            own_name_in_parent: Some(name),
        }),
        Err(err) => report
            .failed_entries
            .push(format!("{}: {err}", child_display.display())),
    }
}

/// 弹出所有已处理完毕的子目录栈帧并在父目录句柄上移除空子目录。
fn unwind_completed_frames(stack: &mut Vec<PinnedDirFrame>, report: &mut EmptyTrashResult) {
    while stack
        .last()
        .is_some_and(|frame| frame.pending_names.is_empty())
    {
        let Some(finished) = stack.pop() else {
            break;
        };
        let Some(own_name) = finished.own_name_in_parent else {
            break;
        };
        let display = finished.display_path;
        drop(finished.fd);
        if let Some(parent) = stack.last() {
            unlink_child_at(
                parent.fd.raw(),
                &own_name,
                libc::AT_REMOVEDIR,
                0,
                &display,
                report,
            );
        }
    }
}

/// 通过 unlinkat 原子删除已固定父目录下的文件、符号链接或空目录并累计结果。
fn unlink_child_at(
    parent_fd: libc::c_int,
    name: &CStr,
    flags: libc::c_int,
    reclaimed_bytes: u64,
    display_path: &Path,
    report: &mut EmptyTrashResult,
) {
    let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), flags) };
    if rc == 0 {
        report.removed_count = report.removed_count.saturating_add(1);
        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(reclaimed_bytes);
    } else {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            report
                .failed_entries
                .push(format!("{}: {err}", display_path.display()));
        }
    }
}

/// 使用只读、目录及禁止符号链接跟随标志打开顶层废纸篓目录。
fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "路径包含非法空字节"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 相对于已固定父目录文件描述符原子打开禁止符号链接跟随的子目录。
fn open_subdir_at(parent_fd: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd(fd))
}

/// 相对于已固定父目录文件描述符查询不跟随符号链接的条目元数据。
fn fstatat_nofollow(parent_fd: libc::c_int, name: &CStr) -> io::Result<libc::stat> {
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

/// 核验已打开的目录文件描述符在 macOS 内核中的真实规范路径仍与允许目标一致。
#[cfg(target_os = "macos")]
fn verify_fd_matches_canonical(fd: &OwnedFd, expected_canon: &Path) -> Result<(), String> {
    let mut buf = vec![0u8; MAX_GETPATH_BUF_LEN];
    let rc = unsafe { libc::fcntl(fd.raw(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(format!("无法核验已打开废纸篓目录的内核路径：{err}"));
    }
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let actual = Path::new(std::ffi::OsStr::from_bytes(&buf[..nul_pos]));
    if actual != expected_canon {
        return Err(format!(
            "安全护栏拦截：废纸篓目录在打开瞬间发生路径变更（{}）",
            actual.display()
        ));
    }
    Ok(())
}

/// 核验已打开的目录文件描述符在 Linux 进程描述符表中的规范路径仍与允许目标一致。
#[cfg(target_os = "linux")]
fn verify_fd_matches_canonical(fd: &OwnedFd, expected_canon: &Path) -> Result<(), String> {
    let proc_link = format!("/proc/self/fd/{}", fd.raw());
    let actual = std::fs::read_link(proc_link)
        .map_err(|err| format!("无法核验已打开废纸篓目录的内核路径：{err}"))?;
    if actual != expected_canon {
        return Err(format!(
            "安全护栏拦截：废纸篓目录在打开瞬间发生路径变更（{}）",
            actual.display()
        ));
    }
    Ok(())
}

/// 在其他 Unix 平台上通过设备号与索引节点号核验已打开目录句柄与预期规范路径一致。
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn verify_fd_matches_canonical(fd: &OwnedFd, expected_canon: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let mut stat_buf = MaybeUninit::<libc::stat>::zeroed();
    let rc = unsafe { libc::fstat(fd.raw(), stat_buf.as_mut_ptr()) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(format!("无法核验已打开废纸篓目录的节点信息：{err}"));
    }
    let fd_stat = unsafe { stat_buf.assume_init() };
    let expected_meta = std::fs::symlink_metadata(expected_canon)
        .map_err(|err| format!("无法读取目标废纸篓目录元数据：{err}"))?;
    let fd_dev = u64::try_from(fd_stat.st_dev).unwrap_or(0);
    let fd_ino = u64::try_from(fd_stat.st_ino).unwrap_or(0);
    if fd_dev != expected_meta.dev() || fd_ino != expected_meta.ino() {
        return Err(format!(
            "安全护栏拦截：废纸篓目录在打开瞬间发生节点变更（{}）",
            expected_canon.display()
        ));
    }
    Ok(())
}

/// 通过复制目录文件描述符与 fdopendir 读取当前目录的全部直接子项名称。
fn read_dir_names(dir_fd: libc::c_int) -> io::Result<Vec<CString>> {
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
    collect_dir_stream_entries(&stream)
}

/// 逐条读取已打开目录流中的子项名称并过滤当前与上级目录点号项。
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

/// 在调用 readdir 前将当前线程的 macOS 错误码清零以区分正常结束与读取失败。
#[cfg(target_os = "macos")]
fn clear_errno() {
    unsafe {
        *libc::__error() = 0;
    }
}

/// 在调用 readdir 前将当前线程的 Linux 错误码清零以区分正常结束与读取失败。
#[cfg(target_os = "linux")]
fn clear_errno() {
    unsafe {
        *libc::__errno_location() = 0;
    }
}

/// 在其他 Unix 平台上提供空实现的线程错误码清零占位函数。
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

/// 在其他 Unix 平台上返回目录流结束时的默认无错误码。
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_errno() -> i32 {
    0
}

/// 根据 POSIX stat 结构计算单个常规文件占用的真实物理磁盘字节数（排除仅云端与稀疏空洞）。
fn stat_disk_bytes(stat: &libc::stat) -> u64 {
    #[cfg(target_os = "macos")]
    {
        if (stat.st_flags & SF_DATALESS_FLAG) != 0 {
            return 0;
        }
    }
    let allocated = u64::try_from(stat.st_blocks)
        .unwrap_or(0)
        .saturating_mul(APFS_BLOCK_BYTES);
    if allocated > 0 {
        return allocated;
    }
    #[cfg(target_os = "macos")]
    {
        let logical = u64::try_from(stat.st_size).unwrap_or(0);
        if (stat.st_flags & UF_COMPRESSED_FLAG) != 0 && logical <= INLINE_COMPRESSED_MAX_BYTES {
            return logical;
        }
    }
    0
}
