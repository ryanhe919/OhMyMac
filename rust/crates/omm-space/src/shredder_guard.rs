//! 提供文件粉碎机的不可绕过路径校验、符号链接逃逸拦截与 macOS 不可变标志解锁能力。

use std::fs;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "macos")]
use std::ffi::CString;
#[cfg(target_os = "macos")]
use std::os::macos::fs::MetadataExt as MacosMetadataExt;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;

use omm_domain::{DomainError, MacOsSafetyGuard, SafetyGuard, ShredTargetKind};

/// APFS 固态硬盘写时复制与快照物理限制的标准警示文本。
pub const APFS_COW_PHYSICAL_NOTICE: &str = "APFS SSD Copy-on-Write (CoW) Notice: On macOS APFS SSDs, flash wear-leveling, Copy-on-Write blocks, and local Time Machine snapshots may retain copies of overwritten data. For full data confidentiality, enable FileVault full-disk encryption."; // APFS 写时复制物理限制提示文案

const SHREDDER_PROTECTED_EXACT: &[&str] = &[
    // 粉碎器禁止操作的精确系统与根目录路径名单
    "/",
    "/system",
    "/library",
    "/applications",
    "/applications/utilities",
    "/usr",
    "/usr/local",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/dev",
    "/private",
    "/private/etc",
    "/private/var",
    "/private/tmp",
    "/tmp",
    "/users",
    "/volumes",
    "/volumes/.timemachine",
    "/opt",
    "/opt/homebrew",
];

const SHREDDER_PROTECTED_PREFIXES: &[&str] = &[
    // 粉碎器禁止操作的系统目录前缀名单
    "/system/",
    "/library/",
    "/applications/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/etc/",
    "/var/",
    "/dev/",
    "/private/etc/",
    "/private/var/db/",
    "/private/var/root/",
    "/private/var/vm/",
    "/private/var/log/",
    "/private/var/run/",
    "/volumes/.timemachine/",
    "/opt/homebrew/",
];

const SHREDDER_PROTECTED_HOME_EXACT: &[&str] = &[
    // 粉碎器禁止整目录操作的用户关键子目录名单
    "",
    "library",
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "movies",
    "music",
    "public",
    "applications",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".claude",
    ".codex",
    ".gemini",
];

const SHREDDER_PROTECTED_HOME_PREFIXES: &[&str] = &[
    // 粉碎器禁止粉碎的用户敏感凭据与 AI 数据目录前缀名单
    "library/keychains/",
    ".ssh/",
    ".gnupg/",
    ".aws/",
    ".kube/",
    ".claude/",
    ".codex/",
    ".gemini/",
];

#[cfg(target_os = "macos")]
const UF_IMMUTABLE_FLAG: u32 = 0x0000_0002; // macOS 用户不可变锁定标志位 (uchg)
#[cfg(target_os = "macos")]
const SF_IMMUTABLE_FLAG: u32 = 0x0002_0000; // macOS 系统不可变锁定标志位 (schg)

/// 封装经由安全护栏预检通过后的目标规范路径、类别与不可变标志信息。
#[derive(Debug, Clone)]
pub(crate) struct ValidatedShredTarget {
    pub(crate) normalized_path: PathBuf,
    pub(crate) canonical_path: Option<PathBuf>,
    pub(crate) kind: ShredTargetKind,
    pub(crate) is_user_immutable: bool,
    pub(crate) is_system_immutable: bool,
}

/// 折叠冗余斜杠与尾部斜杠（保留 `/`），避免尾部斜杠绕过保护名单或隐式解引用符号链接。
pub(crate) fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() && raw.starts_with('/') {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

/// 将绝对路径规整为折叠斜杠后的小写标准串用于保护名单匹配。
fn lexical_normalize_lower(candidate: &Path) -> String {
    let raw = candidate.to_string_lossy();
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch.to_ascii_lowercase());
            prev_slash = false;
        }
    }
    let trimmed = collapsed.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 在不访问磁盘的前提下将基础目录与可能含 `..` 的相对链接目标规整为逻辑绝对路径。
fn resolve_lexical_link_target(parent_dir: &Path, link_target: &Path) -> PathBuf {
    let combined = if link_target.is_absolute() {
        link_target.to_path_buf()
    } else {
        parent_dir.join(link_target)
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in combined.components() {
        match comp {
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = stack.pop();
            }
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::Prefix(prefix) => stack.push(prefix.as_os_str().to_os_string()),
        }
    }
    let mut resolved = PathBuf::from("/");
    for part in stack {
        resolved.push(part);
    }
    resolved
}

/// 校验目标路径是否命中系统目录、用户关键目录、AI 敏感数据目录或自身可执行程序保护规则。
pub(crate) fn check_path_not_protected(candidate: &Path) -> Result<(), String> {
    let normalized = lexical_normalize_lower(candidate);
    let with_slash = if normalized == "/" {
        "/".to_string()
    } else {
        format!("{normalized}/")
    };

    if SHREDDER_PROTECTED_EXACT.contains(&normalized.as_str()) {
        return Err(format!(
            "protected system or root directory ({})",
            candidate.display()
        ));
    }
    for prefix in SHREDDER_PROTECTED_PREFIXES {
        if normalized.starts_with(prefix) || with_slash.starts_with(prefix) {
            return Err(format!("protected system prefix ({prefix})"));
        }
    }
    check_home_protected_paths(candidate, &normalized, &with_slash)?;
    check_self_executable_protection(candidate)?;

    let guard = MacOsSafetyGuard;
    guard
        .validate_removable(candidate)
        .map_err(|err| err.to_string())
}

/// 校验规整后的路径是否命中用户主目录、顶层资源库及凭据/AI 用户数据保护规则。
fn check_home_protected_paths(
    candidate: &Path,
    normalized: &str,
    with_slash: &str,
) -> Result<(), String> {
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(());
    };
    let home_norm = lexical_normalize_lower(&PathBuf::from(home));
    for sub in SHREDDER_PROTECTED_HOME_EXACT {
        let protected = if sub.is_empty() {
            home_norm.clone()
        } else {
            format!("{home_norm}/{sub}")
        };
        if normalized == protected {
            return Err(format!(
                "protected user directory ({})",
                candidate.display()
            ));
        }
    }
    for sub_prefix in SHREDDER_PROTECTED_HOME_PREFIXES {
        let protected_prefix = format!("{home_norm}/{sub_prefix}");
        if normalized.starts_with(&protected_prefix) || with_slash.starts_with(&protected_prefix) {
            return Err(format!(
                "protected credential or AI user-data directory ({sub_prefix})"
            ));
        }
    }
    Ok(())
}

/// 校验候选路径是否命中当前运行中的 OhMyMac 可执行文件、其祖先目录或所属 `.app` 应用包。
fn check_self_executable_protection(candidate: &Path) -> Result<(), String> {
    let Ok(exe) = std::env::current_exe() else {
        return Ok(());
    };
    let candidate_norm = lexical_normalize_lower(candidate);
    let exe_variants = collect_exe_variants(&exe);
    for variant in &exe_variants {
        let exe_norm = lexical_normalize_lower(variant);
        if candidate_norm == exe_norm || is_lexical_ancestor(&candidate_norm, &exe_norm) {
            return Err("cannot shred running OhMyMac executable or its parent path".to_string());
        }
        if let Some(bundle_root) = find_app_bundle_ancestor(variant) {
            let bundle_norm = lexical_normalize_lower(&bundle_root);
            if candidate_norm == bundle_norm
                || is_lexical_ancestor(&bundle_norm, &candidate_norm)
                || is_lexical_ancestor(&candidate_norm, &bundle_norm)
            {
                return Err("cannot shred running OhMyMac application bundle".to_string());
            }
        }
    }
    Ok(())
}

/// 收集当前可执行文件的原始路径与规范化路径副本集合。
fn collect_exe_variants(exe: &Path) -> Vec<PathBuf> {
    let mut variants = vec![exe.to_path_buf()];
    if let Ok(canon) = fs::canonicalize(exe)
        && canon != exe
    {
        variants.push(canon);
    }
    variants
}

/// 查找可执行文件路径中所属的 `.app` 应用程序包根路径。
fn find_app_bundle_ancestor(exe: &Path) -> Option<PathBuf> {
    for ancestor in exe.ancestors() {
        let is_app = ancestor
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
        if is_app {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// 判断已小写规整的路径前缀是否为另一路径的严格祖先目录。
fn is_lexical_ancestor(ancestor: &str, candidate: &str) -> bool {
    if ancestor == "/" {
        return candidate != "/";
    }
    candidate
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// 在执行任何文件系统元数据读取前完成词法层面的空路径、相对路径、遍历与空字节校验。
pub(crate) fn validate_lexical_shred_path(raw_path: &Path) -> Result<PathBuf, String> {
    let raw_str = raw_path.to_string_lossy();
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Err("target path must not be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("target path must not contain NUL byte".to_string());
    }
    if trimmed == "~" || trimmed.starts_with("~/") {
        return Err("unexpanded home shortcut (~) is not allowed".to_string());
    }
    if !raw_path.is_absolute() {
        return Err("only absolute paths are allowed for shredding".to_string());
    }
    if raw_str.split('/').any(|seg| seg == "." || seg == "..")
        || raw_path
            .components()
            .any(|comp| matches!(comp, Component::CurDir | Component::ParentDir))
    {
        return Err("path traversal (. or ..) is not allowed".to_string());
    }
    if raw_path
        .components()
        .any(|comp| matches!(comp, Component::Normal(name) if name == ".git"))
    {
        return Err("git repository metadata (.git) is protected".to_string());
    }

    let stripped = strip_trailing_slashes(raw_path);
    check_path_not_protected(&stripped)?;
    Ok(stripped)
}

/// 综合执行词法校验、父目录规范化防逃逸校验、符号链接目标校验与不可变标志检查。
pub(crate) fn validate_target_for_shred(raw_path: &Path) -> Result<ValidatedShredTarget, String> {
    let normalized_path = validate_lexical_shred_path(raw_path)?;
    let meta = fs::symlink_metadata(&normalized_path)
        .map_err(|err| format!("target cannot be inspected: {err}"))?;

    let canonical_parent = validate_parent_directory(&normalized_path)?;
    let leaf = normalized_path
        .file_name()
        .ok_or_else(|| "target path has no file name".to_string())?;
    let canonical_via_parent = canonical_parent.join(leaf);
    check_path_not_protected(&canonical_via_parent).map_err(|reason| {
        format!(
            "ancestor symlink escapes into protected path ({}): {reason}",
            canonical_via_parent.display()
        )
    })?;

    if meta.file_type().is_symlink() {
        validate_symlink_target(&normalized_path, &canonical_parent)?;
        return Ok(ValidatedShredTarget {
            normalized_path,
            canonical_path: None,
            kind: ShredTargetKind::Symlink,
            is_user_immutable: false,
            is_system_immutable: false,
        });
    }

    let canonical_path = fs::canonicalize(&normalized_path)
        .map_err(|err| format!("failed to canonicalize target path: {err}"))?;
    check_path_not_protected(&canonical_path)?;

    let (is_user_immutable, is_system_immutable) = detect_immutable_flags(&meta);
    if is_system_immutable {
        return Err(
            "target is protected by macOS system-immutable flag (schg / SF_IMMUTABLE)".to_string(),
        );
    }

    let kind = classify_non_symlink_kind(&meta)?;
    Ok(ValidatedShredTarget {
        normalized_path,
        canonical_path: Some(canonical_path),
        kind,
        is_user_immutable,
        is_system_immutable,
    })
}

/// 规范化目标父目录以拦截通过祖先符号链接绕过保护边界的企图。
fn validate_parent_directory(normalized_path: &Path) -> Result<PathBuf, String> {
    let parent = normalized_path
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_string())?;
    fs::canonicalize(parent).map_err(|err| format!("failed to resolve parent directory: {err}"))
}

/// 校验符号链接自身指向的目标（包含悬空与相对链接）不得命中任意受保护路径。
fn validate_symlink_target(symlink_path: &Path, canonical_parent: &Path) -> Result<(), String> {
    let raw_target = fs::read_link(symlink_path)
        .map_err(|err| format!("failed to inspect symlink target: {err}"))?;
    let lexical_resolved = resolve_lexical_link_target(canonical_parent, &raw_target);
    check_path_not_protected(&lexical_resolved).map_err(|reason| {
        format!(
            "symlink points to protected path ({}): {reason}",
            lexical_resolved.display()
        )
    })?;

    if let Ok(canon_target) = fs::canonicalize(symlink_path) {
        check_path_not_protected(&canon_target).map_err(|reason| {
            format!(
                "symlink resolves to protected path ({}): {reason}",
                canon_target.display()
            )
        })?;
    }
    Ok(())
}

/// 判定非符号链接元信息属于常规文件还是目录并拒绝设备节点或管道等特殊文件。
fn classify_non_symlink_kind(meta: &fs::Metadata) -> Result<ShredTargetKind, String> {
    if meta.is_file() {
        Ok(ShredTargetKind::File)
    } else if meta.is_dir() {
        Ok(ShredTargetKind::Directory)
    } else {
        Err("unsupported special filesystem entry (device, socket, or FIFO)".to_string())
    }
}

/// 检测目标元信息上的用户不可变锁定标志 (`uchg`) 与系统不可变锁定标志 (`schg`)。
pub(crate) fn detect_immutable_flags(meta: &fs::Metadata) -> (bool, bool) {
    #[cfg(target_os = "macos")]
    {
        let flags = meta.st_flags();
        (
            (flags & UF_IMMUTABLE_FLAG) != 0,
            (flags & SF_IMMUTABLE_FLAG) != 0,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        (false, false)
    }
}

/// 在 macOS 上解除常规文件或目录上的用户不可变锁定标志 (`UF_IMMUTABLE` / `uchg`)。
pub(crate) fn clear_user_immutable_flag(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<bool, DomainError> {
    #[cfg(target_os = "macos")]
    {
        let current_flags = meta.st_flags();
        if (current_flags & UF_IMMUTABLE_FLAG) == 0 {
            return Ok(false);
        }
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            DomainError::InvalidArgument("path contains interior NUL byte".to_string())
        })?;
        let next_flags = current_flags & !UF_IMMUTABLE_FLAG;
        let rc = unsafe { libc::chflags(c_path.as_ptr(), next_flags) };
        if rc != 0 {
            return Err(DomainError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(true)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, meta);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证相对链接目标词法归一化能精准还原多级父目录穿越路径。
    #[test]
    fn resolve_lexical_link_target_normalizes_parent_components() {
        let resolved = resolve_lexical_link_target(
            Path::new("/private/var/folders/ab/cd/T/sandbox"),
            Path::new("../../../../../../../etc/hosts"),
        );
        assert_eq!(resolved, PathBuf::from("/etc/hosts"));
    }
}
