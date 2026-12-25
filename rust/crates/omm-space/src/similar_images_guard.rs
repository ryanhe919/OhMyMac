//! 校验相似图片扫描根目录与遍历目录的安全边界，拦截系统路径、macOS 复合包、AI 用户数据与只读卷。

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::fs;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use omm_domain::{DomainError, SafetyGuard};
use omm_scanner::is_macos_package_bundle;

#[cfg(target_os = "macos")]
const MNT_RDONLY_FLAG: u32 = 0x0000_0001; // macOS statfs 只读挂载卷标志位（用于拦截只读 DMG）

const SKIPPED_DIR_NAMES: &[&str] = &[
    // 发现图片时必须跳过的代码仓库元数据与构建依赖目录名称
    ".git",
    "node_modules",
    "target",
    ".Trash",
];

const BLOCKED_ROOT_EXACT: &[&str] = &[
    // 禁止作为相似图片扫描根目录的系统核心目录精确路径列表
    "/",
    "/applications",
    "/applications/utilities",
    "/library",
    "/library/application support",
    "/library/caches",
    "/library/launchagents",
    "/library/launchdaemons",
    "/library/preferences",
    "/library/privilegedhelpertools",
    "/system",
    "/system/volumes",
    "/users",
    "/volumes",
    "/bin",
    "/sbin",
    "/dev",
    "/etc",
    "/var",
    "/private",
    "/private/etc",
    "/private/var",
    "/usr",
    "/opt",
    "/opt/homebrew",
];

const BLOCKED_ROOT_PREFIXES: &[&str] = &[
    // 禁止作为相似图片扫描根目录的系统与包管理器受保护前缀列表
    "/opt/homebrew/",
    "/library/preferences/",
    "/library/launchagents/",
    "/library/launchdaemons/",
    "/library/privilegedhelpertools/",
];

const BLOCKED_HOME_EXACT: &[&str] = &[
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

const BLOCKED_HOME_PREFIXES: &[&str] = &[
    // 禁止扫描的用户偏好设置、启动代理与敏感凭据目录前缀列表
    "library/preferences/",
    "library/launchagents/",
    "library/keychains/",
    ".ssh/",
    ".gnupg/",
    ".aws/",
    ".kube/",
];

const PROTECTED_AI_USER_SEQUENCES: &[&str] = &[
    // 禁止扫描或遍历的用户 AI 工具配置、对话记录与状态目录相对路径前缀列表
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".windsurf",
    ".config/github-copilot",
    ".openai",
    ".anthropic",
    "library/application support/cursor/user",
    "library/application support/windsurf/user",
    "library/application support/claude/local storage",
    "library/application support/claude/indexeddb",
    "library/application support/claude/session storage",
    "library/application support/antigravity/user",
];

const BLOCKED_VOLUME_NAMES: &[&str] = &[
    // 禁止作为相似图片扫描目标的 APFS 系统保留卷名称集合
    "vm",
    "preboot",
    "recovery",
    "update",
    "xarts",
    "iscpreboot",
    "hardware",
    "basesystem",
    "macos base system",
];

/// 严格校验单个相似图片扫描根目录，拒绝路径穿越、符号链接根、复合包、AI 数据与只读/系统卷。
pub fn validate_similar_scan_root(
    root: &Path,
    guard: &dyn SafetyGuard,
) -> Result<PathBuf, DomainError> {
    validate_similar_clean_path(root)?;
    let meta = fs::symlink_metadata(root).map_err(|source| DomainError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: root.to_path_buf(),
            reason: "symlink scan roots are blocked for similar image scan".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(DomainError::InvalidArgument(format!(
            "similar image scan root is not a directory: {}",
            root.display()
        )));
    }
    let canonical = fs::canonicalize(root).map_err(|source| DomainError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    ensure_safe_similar_root(&canonical, guard)?;
    Ok(canonical)
}

/// 判断给定子目录是否属于应跳过的代码元数据、AI 用户数据目录或 macOS 复合文档/照片包。
pub(crate) fn should_skip_directory(path: &Path, home: Option<&Path>) -> bool {
    if let Some(name) = path.file_name().and_then(|s| s.to_str())
        && SKIPPED_DIR_NAMES
            .iter()
            .any(|skip| name.eq_ignore_ascii_case(skip))
    {
        return true;
    }
    is_macos_package_bundle(path) || is_protected_ai_user_dir(path, home)
}

/// 判断给定路径在剔除主目录/用户名段后是否包含受保护的 AI 工具配置、对话或状态目录序列。
pub(crate) fn is_protected_ai_user_dir(path: &Path, home: Option<&Path>) -> bool {
    let rel_segments = extract_user_relative_segments(path, home);
    if rel_segments.is_empty() {
        return false;
    }
    for pattern in PROTECTED_AI_USER_SEQUENCES {
        let parts: Vec<&str> = pattern.split('/').collect();
        if parts.is_empty() || parts.len() > rel_segments.len() {
            continue;
        }
        if rel_segments.windows(parts.len()).any(|window| {
            window
                .iter()
                .zip(parts.iter())
                .all(|(seg, expected)| seg == expected)
        }) {
            return true;
        }
    }
    false
}

/// 校验相似图片输入路径为合法非空绝对路径且不含控制符或相对目录穿越段。
fn validate_similar_clean_path(path: &Path) -> Result<(), DomainError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(DomainError::InvalidArgument(
            "similar images path must not be empty".to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "similar images path must not contain NUL bytes".to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(DomainError::InvalidArgument(format!(
            "similar images path must be absolute: {raw}"
        )));
    }
    if raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "path traversal (. or ..) is not allowed in similar images scan".to_string(),
        });
    }
    Ok(())
}

/// 校验规范化根目录不属于系统核心目录、macOS 复合包、AI 用户数据、只读卷或受保护资源库路径。
fn ensure_safe_similar_root(canonical: &Path, guard: &dyn SafetyGuard) -> Result<(), DomainError> {
    let lower = canonical
        .to_string_lossy()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let normalized = if lower.is_empty() { "/" } else { &lower };
    let with_slash = format!("{normalized}/");
    if BLOCKED_ROOT_EXACT.contains(&normalized)
        || BLOCKED_ROOT_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix) || with_slash.starts_with(prefix))
    {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "protected system or library root cannot be scanned for similar images"
                .to_string(),
        });
    }
    if canonical.ancestors().any(is_macos_package_bundle) {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "macOS package or photo library bundle cannot be scanned internally"
                .to_string(),
        });
    }
    if canonical
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ".git"))
    {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "git metadata directory cannot be scanned".to_string(),
        });
    }
    ensure_safe_volume_and_home_root(canonical, normalized, &with_slash)?;
    let probe = canonical.join(".ohmymac_similar_probe.jpg");
    guard.validate_removable(&probe)
}

/// 校验目标路径未落入只读或保留系统挂载卷、用户敏感资源库子目录或 AI 工具用户数据目录。
fn ensure_safe_volume_and_home_root(
    canonical: &Path,
    normalized: &str,
    with_slash: &str,
) -> Result<(), DomainError> {
    if normalized.starts_with("/volumes/") {
        validate_mounted_volume_root(canonical)?;
    }
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    if is_protected_ai_user_dir(canonical, env_home.as_deref()) {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "protected AI user configuration or conversation directory is blocked"
                .to_string(),
        });
    }
    if let Some(ref home) = env_home {
        let home_lower = home
            .to_string_lossy()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        for sub in BLOCKED_HOME_EXACT {
            let blocked = if sub.is_empty() {
                home_lower.clone()
            } else {
                format!("{home_lower}/{sub}")
            };
            if normalized == blocked {
                return Err(DomainError::ProtectedPath {
                    path: canonical.to_path_buf(),
                    reason: "top-level Home or ~/Library root cannot be scanned directly"
                        .to_string(),
                });
            }
        }
        for sub_prefix in BLOCKED_HOME_PREFIXES {
            let blocked = format!("{home_lower}/{sub_prefix}");
            if normalized.starts_with(&blocked) || with_slash.starts_with(&blocked) {
                return Err(DomainError::ProtectedPath {
                    path: canonical.to_path_buf(),
                    reason: format!("protected user directory ({sub_prefix}) cannot be scanned"),
                });
            }
        }
    }
    Ok(())
}

/// 校验 /Volumes 下的目标卷不属于隐藏卷、APFS 系统保留卷或只读挂载映像（如 DMG）。
fn validate_mounted_volume_root(canonical: &Path) -> Result<(), DomainError> {
    let mut comps = canonical.components();
    let _ = comps.next();
    let _ = comps.next();
    let Some(Component::Normal(vol_os)) = comps.next() else {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "invalid /Volumes target path".to_string(),
        });
    };
    let vol_name = vol_os.to_string_lossy();
    if vol_name.starts_with('.')
        || BLOCKED_VOLUME_NAMES.contains(&vol_name.to_ascii_lowercase().as_str())
    {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "hidden or APFS system reserved volume cannot be scanned".to_string(),
        });
    }
    if is_readonly_mount(canonical) {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "read-only mounted volume (such as .dmg) cannot be scanned".to_string(),
        });
    }
    Ok(())
}

/// 在 macOS 上通过 statfs 检查目标路径所在挂载卷是否处于只读状态。
#[cfg(target_os = "macos")]
fn is_readonly_mount(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    rc == 0 && (stat.f_flags & MNT_RDONLY_FLAG) != 0
}

/// 在非 macOS 平台上保守返回非只读状态以保持跨平台编译兼容。
#[cfg(not(target_os = "macos"))]
fn is_readonly_mount(_path: &Path) -> bool {
    false
}

/// 提取去除用户主目录前缀（或 /Users/<用户名> 前缀）后的小写相对路径分段列表。
fn extract_user_relative_segments(path: &Path, home: Option<&Path>) -> Vec<String> {
    if let Some(home_dir) = home {
        if let Ok(rel) = path.strip_prefix(home_dir) {
            return normal_segments_lower(rel);
        }
        if let Ok(canon_home) = fs::canonicalize(home_dir)
            && let Ok(rel) = path.strip_prefix(&canon_home)
        {
            return normal_segments_lower(rel);
        }
    }
    let all = normal_segments_lower(path);
    if all.len() >= 2 && (all[0] == "users" || all[0] == "home") {
        return all[2..].to_vec();
    }
    all
}

/// 提取路径中全部常规分段名称并规整为小写字符串列表。
fn normal_segments_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => Some(seg.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}
