//! 提供用户主目录敏感路径保护、线程安全 `getpwuid_r` 主目录解析与通用 `/users/*/` 凭据拦截。

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::error::DomainError;

const PROTECTED_HOME_SUBDIRS: &[&str] = &[
    // 禁止整目录删除的用户主目录与顶层资源库子目录列表
    "",
    "applications",
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "movies",
    "music",
    "public",
    "library",
    "library/application scripts",
    "library/application support",
    "library/application support/ohmymac",
    "library/caches",
    "library/containers",
    "library/cookies",
    "library/group containers",
    "library/httpstorages",
    "library/keychains",
    "library/launchagents",
    "library/logs",
    "library/mobile documents",
    "library/cloudstorage",
    "library/preferences",
    "library/saved application state",
    "library/webkit",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
];

const PROTECTED_HOME_PREFIXES: &[&str] = &[
    // 禁止删除的用户敏感凭据与自身安全配置目录前缀列表
    "library/application support/ohmymac/",
    "library/keychains/",
    ".ssh/",
    ".gnupg/",
    ".aws/",
    ".kube/",
];

/// 将路径规整为折叠斜杠与 `.`/`..` 穿越段后的小写标准表示（纯内存零系统调用）。
pub(crate) fn lexical_normalize_lower(candidate: &Path) -> String {
    let raw = candidate.to_string_lossy();
    let is_abs = raw.starts_with('/');
    let mut stack: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if !stack.is_empty() {
                stack.pop();
            }
            continue;
        }
        stack.push(seg.to_ascii_lowercase());
    }
    if stack.is_empty() {
        if is_abs {
            "/".to_string()
        } else {
            String::new()
        }
    } else if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

/// 校验目标路径是否命中用户主目录保护规则（`$HOME` 缺失或为根时回退至缓存的 `getpwuid_r` 与通用 `/users/*/` 规则）。
pub(crate) fn check_home_protected(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
) -> Result<(), DomainError> {
    let env_home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let fallback_home = cached_passwd_home_dir();
    for home_path in [env_home, fallback_home].into_iter().flatten() {
        let home_norm = lexical_normalize_lower(&home_path);
        if home_norm.is_empty() || home_norm == "/" {
            continue;
        }
        check_single_home_root(candidate, normalized, with_slash, &home_norm)?;
    }
    check_generic_users_sensitive_prefix(candidate, normalized, with_slash)
}

/// 校验单条主目录根路径下的受保护顶层子目录与敏感凭据前缀。
fn check_single_home_root(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
    home_norm: &str,
) -> Result<(), DomainError> {
    for sub in PROTECTED_HOME_SUBDIRS {
        let protected = if sub.is_empty() {
            home_norm.to_string()
        } else {
            format!("{home_norm}/{sub}")
        };
        if normalized == protected {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "protected user root or top-level Library directory".to_string(),
            });
        }
    }
    for sub_prefix in PROTECTED_HOME_PREFIXES {
        let protected_prefix = format!("{home_norm}/{sub_prefix}");
        if normalized.starts_with(&protected_prefix) || with_slash.starts_with(&protected_prefix) {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: format!("protected sensitive user directory ({sub_prefix})"),
            });
        }
    }
    Ok(())
}

/// 零系统调用拦截任意 `/users/<user>/` 下命中高敏凭据与自身数据前缀的路径。
fn check_generic_users_sensitive_prefix(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
) -> Result<(), DomainError> {
    let Some(rest) = with_slash.strip_prefix("/users/") else {
        return Ok(());
    };
    let Some((_, after_user)) = rest.split_once('/') else {
        return Ok(());
    };
    for sub_prefix in PROTECTED_HOME_PREFIXES {
        if after_user.starts_with(sub_prefix)
            || normalized.ends_with(&format!("/{}", sub_prefix.trim_end_matches('/')))
        {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: format!("protected sensitive user directory ({sub_prefix})"),
            });
        }
    }
    Ok(())
}

/// 通过线程安全 `getpwuid_r` 查询并永久缓存当前有效用户的系统主目录路径。
pub(crate) fn cached_passwd_home_dir() -> Option<PathBuf> {
    static CACHED_HOME: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED_HOME
        .get_or_init(|| {
            let uid = unsafe { libc::geteuid() };
            let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
            let mut buf = vec![0u8; 4096];
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwuid_r(
                    uid,
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc != 0 || result.is_null() {
                return None;
            }
            let dir_ptr = unsafe { (*result).pw_dir };
            if dir_ptr.is_null() {
                return None;
            }
            let c_dir = unsafe { CStr::from_ptr(dir_ptr) };
            if c_dir.to_bytes().is_empty() {
                return None;
            }
            Some(PathBuf::from(OsStr::from_bytes(c_dir.to_bytes())))
        })
        .clone()
}
