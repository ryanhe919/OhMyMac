//! 识别拉起 Native Messaging 宿主的 macOS 父浏览器应用包身份，彻底避免 Arc 与 Brave 伪装 Chrome UA 导致冲突。

use omm_domain::ChromiumBrowserKind;

#[cfg(target_os = "macos")]
const MAX_PARENT_WALK_DEPTH: usize = 8; // 向上追溯父进程应用包路径的最大祖先层级上限

/// 根据进程可执行文件或应用包路径准确分类所属 Chromium 浏览器类型。
pub fn detect_browser_from_process_path(path: &str) -> Option<ChromiumBrowserKind> {
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("/arc.app/") || lower.ends_with("/arc.app") || lower.contains("arc helper") {
        return Some(ChromiumBrowserKind::Arc);
    }
    if lower.contains("brave browser.app") || lower.contains("brave-browser") {
        return Some(ChromiumBrowserKind::Brave);
    }
    if lower.contains("microsoft edge.app") || lower.contains("microsoft-edge") {
        return Some(ChromiumBrowserKind::Edge);
    }
    if lower.contains("google chrome.app") || lower.contains("google-chrome") {
        return Some(ChromiumBrowserKind::Chrome);
    }
    None
}

/// 在 macOS 上沿父进程链向上探测启动当前 Native Messaging 宿主的真实 Chromium 浏览器类型。
pub fn detect_parent_chromium_browser() -> Option<ChromiumBrowserKind> {
    #[cfg(target_os = "macos")]
    {
        detect_parent_chromium_browser_macos()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// 在 macOS 上通过 libproc `proc_pidpath` 与 `proc_pidinfo` 追溯祖先进程并匹配已知浏览器应用包。
#[cfg(target_os = "macos")]
fn detect_parent_chromium_browser_macos() -> Option<ChromiumBrowserKind> {
    let mut pid = unsafe { libc::getppid() };
    for _ in 0..MAX_PARENT_WALK_DEPTH {
        if pid <= 1 {
            break;
        }
        if let Some(path) = macos_pid_path(pid)
            && let Some(kind) = detect_browser_from_process_path(&path)
        {
            return Some(kind);
        }
        let Some(parent_pid) = macos_parent_pid(pid) else {
            break;
        };
        if parent_pid == pid {
            break;
        }
        pid = parent_pid;
    }
    None
}

/// 查询 macOS 指定进程 PID 对应的可执行文件绝对路径。
#[cfg(target_os = "macos")]
fn macos_pid_path(pid: libc::pid_t) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe {
        libc::proc_pidpath(
            pid,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    buf.truncate(len as usize);
    String::from_utf8(buf).ok()
}

/// 查询 macOS 指定进程 PID 的直接父进程号（PPID）。
#[cfg(target_os = "macos")]
fn macos_parent_pid(pid: libc::pid_t) -> Option<libc::pid_t> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            expected,
        )
    };
    if written != expected {
        return None;
    }
    Some(info.pbi_ppid as libc::pid_t)
}
