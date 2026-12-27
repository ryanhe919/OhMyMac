//! 提供当前有效 Unix 用户登录主目录判定能力，避免沙盒测试误触真实宿主进程。

use std::path::Path;

#[cfg(unix)]
const PASSWD_BUF_INITIAL_LEN: usize = 4096; // getpwuid_r 线程安全缓冲区初始字节长度
#[cfg(unix)]
const PASSWD_BUF_MAX_LEN: usize = 65_536; // getpwuid_r 遭遇 ERANGE 扩容时的最大字节上限

/// 判断给定目录是否与当前有效 Unix 用户的真实登录主目录一致，用于保护沙盒测试不向宿主发信号。
pub fn is_real_login_home(home_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(canon_given) = std::fs::canonicalize(home_dir) else {
            return false;
        };
        let Some(login_path) = lookup_unix_login_home() else {
            return false;
        };
        let Ok(canon_login) = std::fs::canonicalize(login_path) else {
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
fn lookup_unix_login_home() -> Option<std::path::PathBuf> {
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
        return Some(std::path::PathBuf::from(OsString::from_vec(bytes)));
    }
    None
}
