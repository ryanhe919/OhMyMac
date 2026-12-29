//! 实现浏览器管家（Browser Care）本地 Unix 域套接字多配置文件槽位分配、非阻塞真实存活探测与死实例回收。

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};

use omm_domain::{ChromiumBrowserKind, DomainError};

const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96; // macOS sun_path 安全字节长度上限（预留边界余量）
const MAX_INSTANCE_ID_LEN: usize = 32; // 多配置文件实例标识允许的最大 ASCII 字符长度
const MAX_SAME_PID_SLOT_ATTEMPTS: u32 = 32; // 同进程并发绑定多宿主槽位的最大递增重试次数

/// 描述本地 Unix 域套接字的实时监听存活探测状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketLiveness {
    /// 存在同属主套接字且当前有进程监听响应。
    Live,
    /// 套接字文件残留但无监听进程（ConnectionRefused），应立即清理。
    Dead,
    /// 套接字文件不存在或不是合法同属主常规套接字。
    Missing,
}

/// 封装原子分配成功的浏览器本地 Unix 域套接字监听句柄及文件身份元数据。
pub(crate) struct ClaimedBrowserSocket {
    /// 已绑定并置为非阻塞的同步 Unix 域套接字监听器。
    pub listener: StdUnixListener,
    /// 套接字在私有桥接目录中的绝对路径。
    pub sock_path: PathBuf,
    /// 分配的多配置文件实例后缀（主槽位为 None，附加配置文件为 Some(pid)）。
    pub instance_id: Option<String>,
    /// 绑定后套接字文件的设备号。
    pub dev: u64,
    /// 绑定后套接字文件的 inode 编号。
    pub ino: u64,
}

/// 持有私有桥接目录的进程间排他文件锁，在离开作用域时自动释放。
struct BridgeDirLock {
    file: File,
}

impl Drop for BridgeDirLock {
    /// 释放私有桥接目录的排他 flock 锁。
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// 返回指定浏览器与可选实例标识在桥接目录中的 Unix 域套接字路径。
pub(crate) fn socket_path_for_instance(
    bridge_dir: &Path,
    browser: ChromiumBrowserKind,
    instance_id: Option<&str>,
) -> PathBuf {
    match instance_id {
        Some(id) => bridge_dir.join(format!("bc_{}_{id}.sock", browser.id())),
        None => bridge_dir.join(format!("bc_{}.sock", browser.id())),
    }
}

/// 返回指定浏览器与可选实例标识在桥接目录中的遥测快照 JSON 路径。
pub(crate) fn snapshot_path_for_instance(
    bridge_dir: &Path,
    browser: ChromiumBrowserKind,
    instance_id: Option<&str>,
) -> PathBuf {
    match instance_id {
        Some(id) => bridge_dir.join(format!("snapshot_{}_{id}.json", browser.id())),
        None => bridge_dir.join(format!("snapshot_{}.json", browser.id())),
    }
}

/// 解析形如 `{prefix}{browser}[_{instance_id}]{suffix}` 的桥接目录文件名。
pub(crate) fn parse_instance_filename(
    file_name: &str,
    prefix: &str,
    suffix: &str,
) -> Option<(ChromiumBrowserKind, Option<String>)> {
    let stem = file_name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    for browser in ChromiumBrowserKind::all() {
        let id = browser.id();
        if stem == id {
            return Some((browser, None));
        }
        if let Some(rest) = stem.strip_prefix(id).and_then(|s| s.strip_prefix('_'))
            && is_valid_instance_id(rest)
        {
            return Some((browser, Some(rest.to_string())));
        }
    }
    None
}

/// 以非阻塞方式真实探测本地 Unix 域套接字是否存在活跃同属主监听进程。
pub(crate) fn probe_unix_socket_liveness(path: &Path) -> SocketLiveness {
    let expected_uid = current_effective_uid();
    let Ok(meta) = fs::symlink_metadata(path) else {
        return SocketLiveness::Missing;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() || meta.uid() != expected_uid
    {
        return SocketLiveness::Missing;
    }
    let raw_bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if raw_bytes.is_empty() || raw_bytes.len() >= addr.sun_path.len() || raw_bytes.contains(&0) {
        return SocketLiveness::Missing;
    }
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = std::mem::size_of::<libc::sockaddr_un>() as u8;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(raw_bytes) {
        *dst = src as libc::c_char;
    }
    connect_nonblocking_unix_probe(&addr)
}

/// 发现指定浏览器在桥接目录中全部非符号链接同属主候选域套接字（包含主槽位与多配置文件实例）。
pub(crate) fn discover_browser_sockets(
    bridge_dir: &Path,
    browser: ChromiumBrowserKind,
) -> Vec<PathBuf> {
    let expected_uid = current_effective_uid();
    let Ok(entries) = fs::read_dir(bridge_dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Some((parsed_browser, _)) = parse_instance_filename(name_str, "bc_", ".sock") else {
            continue;
        };
        if parsed_browser != browser {
            continue;
        }
        let path = entry.path();
        if is_owned_regular_socket(&path, expected_uid) {
            paths.push(path);
        }
    }
    paths.sort();
    paths
}

/// 在目录锁保护下为浏览器宿主原子分配不冲突的本地 Unix 套接字槽位，绝不删除其它活跃实例套接字。
pub(crate) fn claim_browser_socket_listener(
    bridge_dir: &Path,
    browser: ChromiumBrowserKind,
) -> Result<ClaimedBrowserSocket, DomainError> {
    let _lock = lock_bridge_dir(bridge_dir)?;
    if let Some(claimed) = try_claim_socket_slot(bridge_dir, browser, None)? {
        return Ok(claimed);
    }

    let pid = std::process::id();
    let pid_only = pid.to_string();
    if let Some(claimed) = try_claim_socket_slot(bridge_dir, browser, Some(&pid_only))? {
        return Ok(claimed);
    }
    for seq in 1..=MAX_SAME_PID_SLOT_ATTEMPTS {
        let candidate = format!("{pid}_{seq}");
        if let Some(claimed) = try_claim_socket_slot(bridge_dir, browser, Some(&candidate))? {
            return Ok(claimed);
        }
    }
    Err(DomainError::ProviderFailure {
        provider: "browser_care".to_string(),
        message: format!(
            "unable to allocate available Browser Care socket slot for {}",
            browser.display_name()
        ),
    })
}

/// 安全回收已确认无监听进程的死套接字，并在其为 PID 实例槽位时同步清理对应死快照文件。
pub(crate) fn reap_dead_socket_and_snapshot(sock_path: &Path) {
    reap_regular_socket_file(sock_path);
    let Some(name_str) = sock_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Some((browser, Some(instance_id))) = parse_instance_filename(name_str, "bc_", ".sock")
    else {
        return;
    };
    if let Some(bridge_dir) = sock_path.parent() {
        let snap_path = snapshot_path_for_instance(bridge_dir, browser, Some(&instance_id));
        reap_regular_snapshot_file(&snap_path);
    }
}

/// 仅当目标路径为当前用户属主且非符号链接的常规 Unix 域套接字时安全移除。
pub(crate) fn reap_regular_socket_file(path: &Path) {
    if is_owned_regular_socket(path, current_effective_uid()) {
        let _ = fs::remove_file(path);
    }
}

/// 仅当目标路径为当前用户属主且非符号链接的常规文件时将其安全移除。
pub(crate) fn reap_regular_snapshot_file(path: &Path) {
    let expected_uid = current_effective_uid();
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
        && meta.uid() == expected_uid
    {
        let _ = fs::remove_file(path);
    }
}

/// 获取当前进程的有效 Unix 用户标识（geteuid）。
pub(crate) fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 创建非阻塞且带 FD_CLOEXEC 的 Unix 域套接字执行单次即时连接存活探测。
fn connect_nonblocking_unix_probe(addr: &libc::sockaddr_un) -> SocketLiveness {
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return SocketLiveness::Missing;
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    unsafe {
        let _ = libc::fcntl(owned_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let flags = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe {
            libc::fcntl(
                owned_fd.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        } < 0
    {
        return SocketLiveness::Missing;
    }
    let addr_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let rc = unsafe {
        libc::connect(
            owned_fd.as_raw_fd(),
            (addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc == 0 {
        return SocketLiveness::Live;
    }
    let err = std::io::Error::last_os_error();
    match err.kind() {
        ErrorKind::ConnectionRefused => SocketLiveness::Dead,
        ErrorKind::WouldBlock => SocketLiveness::Live,
        _ if err.raw_os_error() == Some(libc::EINPROGRESS) => SocketLiveness::Live,
        _ => SocketLiveness::Missing,
    }
}

/// 判断给定路径是否为存在、非符号链接且归属指定 UID 的常规 Unix 域套接字。
fn is_owned_regular_socket(path: &Path, expected_uid: u32) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| {
            !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
                && meta.uid() == expected_uid
        })
        .unwrap_or(false)
}

/// 获取桥接目录的进程间排他文件锁以串行化并发多配置文件的套接字槽位争抢。
fn lock_bridge_dir(bridge_dir: &Path) -> Result<BridgeDirLock, DomainError> {
    let file = File::open(bridge_dir).map_err(|source| DomainError::Io {
        path: bridge_dir.to_path_buf(),
        source,
    })?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(DomainError::Io {
            path: bridge_dir.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(BridgeDirLock { file })
}

/// 校验本地 Unix 域套接字路径长度未超出 macOS/POSIX sun_path 安全字节上限。
fn validate_socket_path_len(sock_path: &Path) -> Result<(), DomainError> {
    let byte_len = sock_path.as_os_str().as_bytes().len();
    if byte_len > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(DomainError::InvalidArgument(format!(
            "unix socket path length {byte_len} exceeds safe limit {MAX_UNIX_SOCKET_PATH_BYTES}: {}",
            sock_path.display()
        )));
    }
    Ok(())
}

/// 尝试占用单个浏览器套接字槽位；若槽位已有活跃宿主返回 Ok(None)，若为死套接字则安全替换。
fn try_claim_socket_slot(
    bridge_dir: &Path,
    browser: ChromiumBrowserKind,
    instance_id: Option<&str>,
) -> Result<Option<ClaimedBrowserSocket>, DomainError> {
    let sock_path = socket_path_for_instance(bridge_dir, browser, instance_id);
    validate_socket_path_len(&sock_path)?;
    if let Ok(meta) = fs::symlink_metadata(&sock_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(DomainError::ProtectedPath {
                path: sock_path,
                reason: "refusing to overwrite non-socket or symlink socket path".to_string(),
            });
        }
        if probe_unix_socket_liveness(&sock_path) == SocketLiveness::Live {
            return Ok(None);
        }
        fs::remove_file(&sock_path).map_err(|source| DomainError::Io {
            path: sock_path.clone(),
            source,
        })?;
    }
    bind_new_unix_socket(sock_path, instance_id.map(str::to_string)).map(Some)
}

/// 绑定新的 0600 非阻塞 Unix 域套接字并提取其 dev/ino 身份信息。
fn bind_new_unix_socket(
    sock_path: PathBuf,
    instance_id: Option<String>,
) -> Result<ClaimedBrowserSocket, DomainError> {
    let listener = StdUnixListener::bind(&sock_path).map_err(|source| DomainError::Io {
        path: sock_path.clone(),
        source,
    })?;
    if let Err(source) = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&sock_path);
        return Err(DomainError::Io {
            path: sock_path,
            source,
        });
    }
    if let Err(source) = listener.set_nonblocking(true) {
        let _ = fs::remove_file(&sock_path);
        return Err(DomainError::Io {
            path: sock_path,
            source,
        });
    }
    let meta = fs::symlink_metadata(&sock_path).map_err(|source| DomainError::Io {
        path: sock_path.clone(),
        source,
    })?;
    Ok(ClaimedBrowserSocket {
        listener,
        sock_path,
        instance_id,
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

/// 校验多配置文件实例后缀仅含受控 ASCII 字母数字、下划线或连字符。
fn is_valid_instance_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_INSTANCE_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_care_store::ensure_secure_bridge_dir;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    /// 等待同进程并行测试的 fork+exec 子进程释放临时继承的 FD_CLOEXEC 监听句柄后再断言死套接字状态。
    fn wait_for_socket_dead(path: &Path, timeout: Duration) -> SocketLiveness {
        let deadline = Instant::now() + timeout;
        loop {
            let state = probe_unix_socket_liveness(path);
            if state == SocketLiveness::Dead || Instant::now() >= deadline {
                return state;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 验证多配置文件并发声明套接字时绝不覆盖活跃主槽位，而死套接字会被自动探测并安全替换。
    #[test]
    fn claim_browser_socket_isolates_live_profiles_and_replaces_dead_primary()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let bridge_dir = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;

        let first = claim_browser_socket_listener(&bridge_dir, ChromiumBrowserKind::Chrome)?;
        assert!(first.instance_id.is_none());
        assert_eq!(
            probe_unix_socket_liveness(&first.sock_path),
            SocketLiveness::Live
        );

        let second = claim_browser_socket_listener(&bridge_dir, ChromiumBrowserKind::Chrome)?;
        assert!(second.instance_id.is_some());
        assert_ne!(first.sock_path, second.sock_path);
        assert_eq!(
            probe_unix_socket_liveness(&first.sock_path),
            SocketLiveness::Live
        );
        assert_eq!(
            probe_unix_socket_liveness(&second.sock_path),
            SocketLiveness::Live
        );

        let first_meta = fs::symlink_metadata(&first.sock_path)?;
        assert_eq!(first_meta.dev(), first.dev);
        assert_eq!(first_meta.ino(), first.ino);

        let third = claim_browser_socket_listener(&bridge_dir, ChromiumBrowserKind::Chrome)?;
        assert!(third.instance_id.is_some());
        assert_ne!(third.sock_path, first.sock_path);
        assert_ne!(third.sock_path, second.sock_path);

        let discovered = discover_browser_sockets(&bridge_dir, ChromiumBrowserKind::Chrome);
        assert_eq!(discovered.len(), 3);

        let first_path = first.sock_path.clone();
        drop(first);
        assert!(first_path.exists());
        assert_eq!(
            wait_for_socket_dead(&first_path, Duration::from_secs(1)),
            SocketLiveness::Dead
        );

        let reclaimed = claim_browser_socket_listener(&bridge_dir, ChromiumBrowserKind::Chrome)?;
        assert!(reclaimed.instance_id.is_none());
        assert_eq!(reclaimed.sock_path, first_path);
        assert_eq!(
            probe_unix_socket_liveness(&reclaimed.sock_path),
            SocketLiveness::Live
        );
        assert_eq!(
            probe_unix_socket_liveness(&second.sock_path),
            SocketLiveness::Live
        );
        assert_eq!(
            probe_unix_socket_liveness(&third.sock_path),
            SocketLiveness::Live
        );
        Ok(())
    }
}
