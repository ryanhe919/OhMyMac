//! 提供用户主目录敏感路径保护、线程安全 `getpwuid_r` 主目录解析与通用 `/users/*/` 凭据拦截。

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::error::DomainError;

const PROTECTED_HOME_SUBDIRS: &[&str] = &[
    // 禁止整目录删除的用户主目录、顶层资源库与系统用户核心数据目录列表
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
    "library/application support/addressbook",
    "library/application support/callhistorydb",
    "library/application support/clouddocs",
    "library/application support/crashreporter",
    "library/application support/dock",
    "library/application support/fileprovider",
    "library/application support/knowledge",
    "library/application support/mobilesync",
    "library/application support/ohmymac",
    "library/application support/syncservices",
    "library/caches",
    "library/calendars",
    "library/containers",
    "library/cookies",
    "library/group containers",
    "library/httpstorages",
    "library/keychains",
    "library/launchagents",
    "library/logs",
    "library/mail",
    "library/messages",
    "library/mobile documents",
    "library/cloudstorage",
    "library/preferences",
    "library/safari",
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

const PROTECTED_SCAN_ROOT_HOME_EXACT: &[&str] = &[
    // 禁止直接作为扫描根目录的用户主目录自身及核心资源库目录
    "",
    "library",
    "library/application support",
    "library/caches",
    "library/containers",
    "library/group containers",
    "library/keychains",
    "library/preferences",
    "library/launchagents",
];

const PROTECTED_SCAN_ROOT_HOME_PREFIXES: &[&str] = &[
    // 禁止作为扫描根目录的用户敏感凭据、偏好设置、启动代理与自身目录前缀
    "library/application support/ohmymac/",
    "library/preferences/",
    "library/launchagents/",
    "library/keychains/",
    ".ssh/",
    ".gnupg/",
    ".aws/",
    ".kube/",
];

/// 展开路径开头的波浪号用户主目录缩写（`~` 或 `~/`），环境未设置 HOME 时保持原样。
pub fn expand_leading_tilde(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return resolve_env_home_clean().unwrap_or_else(|| trimmed.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = resolve_env_home_clean()
    {
        if home == "/" {
            return format!("/{rest}");
        }
        return format!("{home}/{rest}");
    }
    trimmed.to_string()
}

/// 标准化用于跨模块比对与缓存裁剪的绝对路径，折叠斜杠、解析 `.`/`..` 并收敛 `/private/var` 与 `/private/tmp` 前缀。
pub fn normalize_reconcile_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return String::new();
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
            continue;
        }
        stack.push(seg);
    }
    let base = if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    };
    if let Some(rest) = base.strip_prefix("/private/var/") {
        return format!("/var/{rest}");
    }
    if base == "/private/var" {
        return "/var".to_string();
    }
    if let Some(rest) = base.strip_prefix("/private/tmp/") {
        return format!("/tmp/{rest}");
    }
    if base == "/private/tmp" {
        return "/tmp".to_string();
    }
    base
}

/// 将路径规整为折叠斜杠与 `.`/`..` 穿越段后的小写标准表示（纯内存零系统调用）。
pub fn lexical_normalize_lower(candidate: &Path) -> String {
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

/// 校验目标路径是否命中用户主目录保护规则（`$HOME` 缺失或为根时回退至缓存的 `getpwuid_r`、规范主目录及通用 `/users/*/` 规则）。
pub(crate) fn check_home_protected(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
) -> Result<(), DomainError> {
    for home_norm in collect_home_root_variants() {
        check_single_home_root(candidate, normalized, with_slash, &home_norm)?;
    }
    check_generic_users_sensitive_prefix(candidate, normalized, with_slash)
}

/// 校验扫描根目录是否命中用户主目录自身、核心资源库或敏感凭据前缀（允许 `~/Documents` 等普通目录）。
pub(crate) fn check_scan_root_home_protected(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
) -> Result<(), DomainError> {
    for home_norm in collect_home_root_variants() {
        for sub in PROTECTED_SCAN_ROOT_HOME_EXACT {
            let protected = if sub.is_empty() {
                home_norm.clone()
            } else {
                format!("{home_norm}/{sub}")
            };
            if normalized == protected {
                return Err(DomainError::ProtectedPath {
                    path: candidate.to_path_buf(),
                    reason: "top-level Home or ~/Library root cannot be scanned directly"
                        .to_string(),
                });
            }
        }
        for sub_prefix in PROTECTED_SCAN_ROOT_HOME_PREFIXES {
            let protected_prefix = format!("{home_norm}/{sub_prefix}");
            if normalized.starts_with(&protected_prefix)
                || with_slash.starts_with(&protected_prefix)
            {
                return Err(DomainError::ProtectedPath {
                    path: candidate.to_path_buf(),
                    reason: format!("protected user directory ({sub_prefix}) cannot be scanned"),
                });
            }
        }
    }
    check_generic_users_sensitive_prefix(candidate, normalized, with_slash)
}

/// 收集环境变量、系统 passwd 及其规范真实路径对应的去重小写主目录集合（缓存系统 passwd 规范路径避免热路径重复系统调用）。
fn collect_home_root_variants() -> Vec<String> {
    let mut variants = cached_passwd_home_variants().to_vec();
    if let Some(env_home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
    {
        let raw_norm = lexical_normalize_lower(&env_home);
        if !raw_norm.is_empty() && raw_norm != "/" && !variants.iter().any(|v| v == &raw_norm) {
            variants.push(raw_norm);
            if let Ok(canon) = std::fs::canonicalize(&env_home) {
                push_home_variant(&mut variants, &canon);
            }
        }
    }
    variants
}

/// 返回永久缓存的系统 passwd 主目录及其规范真实路径小写列表。
fn cached_passwd_home_variants() -> &'static [String] {
    static CACHED_VARIANTS: OnceLock<Vec<String>> = OnceLock::new();
    CACHED_VARIANTS.get_or_init(|| {
        let mut variants = Vec::new();
        if let Some(home_path) = cached_passwd_home_dir() {
            push_home_variant(&mut variants, &home_path);
            if let Ok(canon) = std::fs::canonicalize(&home_path) {
                push_home_variant(&mut variants, &canon);
            }
        }
        variants
    })
}

/// 将非根、非空的主目录路径规范化并去重加入候选集合。
fn push_home_variant(variants: &mut Vec<String>, path: &Path) {
    let norm = lexical_normalize_lower(path);
    if norm.is_empty() || norm == "/" {
        return;
    }
    if !variants.iter().any(|existing| existing == &norm) {
        variants.push(norm);
    }
}

/// 读取当前环境变量 HOME 并去除非根末尾斜杠。
fn resolve_env_home_clean() -> Option<String> {
    let raw = std::env::var_os("HOME")?;
    let text = raw.to_string_lossy();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        Some("/".to_string())
    } else {
        Some(stripped.to_string())
    }
}

/// 零分配校验单条主目录根路径下的受保护顶层子目录与敏感凭据前缀。
fn check_single_home_root(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
    home_norm: &str,
) -> Result<(), DomainError> {
    if normalized == home_norm {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "protected user root or top-level Library directory".to_string(),
        });
    }
    let Some(rel_with_slash) = with_slash
        .strip_prefix(home_norm)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return Ok(());
    };
    let rel = rel_with_slash.trim_end_matches('/');
    if PROTECTED_HOME_SUBDIRS.contains(&rel) {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "protected user root or top-level Library directory".to_string(),
        });
    }
    for sub_prefix in PROTECTED_HOME_PREFIXES {
        if rel_with_slash.starts_with(sub_prefix) {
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
