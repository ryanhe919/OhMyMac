//! 发现本机可读写已挂载外置磁盘卷并严格校验杂乱整理扫描根目录的安全边界。

#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    ClutterVolumeOption, DomainError, MacOsSafetyGuard, SafetyGuard, is_reserved_macos_volume_name,
    lexical_normalize_lower,
};

const VOLUMES_ROOT: &str = "/Volumes"; // macOS 外置与附加卷默认挂载目录
const MAX_DISCOVERED_VOLUMES: usize = 32; // 单次扫描最多返回的可选挂载卷上限
#[cfg(target_os = "macos")]
const MNT_RDONLY_FLAG: u32 = 0x0000_0001; // macOS sys/mount.h 只读挂载标志位（排除只读 DMG）
#[cfg(target_os = "macos")]
const MNT_REMOVABLE_FLAG: u32 = 0x0000_0200; // macOS sys/mount.h 可移除卷挂载标志位

const FORBIDDEN_PATH_CHARS: &[char] = &[
    // 禁止出现在用户指定扫描根路径中的控制符
    '\0', '\n', '\r',
];

/// 发现当前 macOS 挂载在 /Volumes 下可供读写扫描的真实用户外置卷列表（排除只读 DMG 映像）。
pub fn discover_external_volumes() -> Vec<ClutterVolumeOption> {
    discover_external_volumes_under(Path::new(VOLUMES_ROOT), true)
}

/// 在指定卷挂载根目录下枚举可选外置卷并过滤符号链接、隐藏卷、只读卷与系统保留卷。
pub fn discover_external_volumes_under(
    volumes_root: &Path,
    require_distinct_mount: bool,
) -> Vec<ClutterVolumeOption> {
    let Ok(entries) = fs::read_dir(volumes_root) else {
        return Vec::new();
    };
    #[cfg(unix)]
    let parent_dev = fs::metadata(volumes_root).ok().map(|meta| meta.dev());
    #[cfg(not(unix))]
    let parent_dev: Option<u64> = None;
    let mut children: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    children.sort();

    let mut volumes = Vec::new();
    for path in children {
        if volumes.len() >= MAX_DISCOVERED_VOLUMES {
            break;
        }
        let Some(option) =
            inspect_volume_entry(&path, volumes_root, parent_dev, require_distinct_mount)
        else {
            continue;
        };
        volumes.push(option);
    }
    volumes
}

/// 严格校验 /Volumes 下的单个外置卷路径，拒绝大小写/双斜杠绕过、符号链接、隐藏卷与 SIP 卷。
pub fn validate_external_volume_path_under(
    raw_path: &str,
    volumes_root: &Path,
) -> Result<PathBuf, DomainError> {
    let cleaned = sanitize_raw_scan_path(raw_path)?;
    let collapsed = collapse_slashes(cleaned);
    let candidate = Path::new(&collapsed);
    ensure_no_hidden_or_system_volume_name(candidate, cleaned)?;

    let Some(parent) = candidate.parent() else {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(cleaned),
            reason: "external volume must have a parent directory".to_string(),
        });
    };
    if !paths_equal_case_folded(parent, volumes_root) {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(cleaned),
            reason: format!(
                "external volume must be a direct child of {}",
                volumes_root.display()
            ),
        });
    }

    let meta = fs::symlink_metadata(candidate).map_err(|err| {
        DomainError::InvalidArgument(format!("volume path is inaccessible ({cleaned}): {err}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(cleaned),
            reason: "symlink mount points under /Volumes are blocked".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(DomainError::InvalidArgument(format!(
            "volume path is not a directory: {cleaned}"
        )));
    }

    let canon_root = fs::canonicalize(volumes_root).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to canonicalize volumes root: {err}"))
    })?;
    let canon_target = fs::canonicalize(candidate).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to canonicalize volume path: {err}"))
    })?;

    if canon_target.parent() != Some(canon_root.as_path()) {
        return Err(DomainError::ProtectedPath {
            path: canon_target,
            reason: "canonical volume path escaped /Volumes root".to_string(),
        });
    }
    ensure_no_hidden_or_system_volume_name(&canon_target, cleaned)?;
    Ok(canon_target)
}

/// 校验用户选择的杂乱整理扫描根目录（支持用户业务目录、自定义文件夹与可读写外置卷）。
pub fn validate_clutter_scan_root(
    raw_path: &str,
    guard: &dyn SafetyGuard,
) -> Result<PathBuf, DomainError> {
    validate_clutter_scan_root_with_volumes_root(raw_path, Path::new(VOLUMES_ROOT), true, guard)
}

/// 在可注入卷挂载根目录下校验杂乱整理扫描根目录，防止符号链接跨卷逃逸与保护目录绕过。
pub fn validate_clutter_scan_root_with_volumes_root(
    raw_path: &str,
    volumes_root: &Path,
    require_distinct_mount: bool,
    guard: &dyn SafetyGuard,
) -> Result<PathBuf, DomainError> {
    let cleaned = sanitize_raw_scan_path(raw_path)?;
    let collapsed = collapse_slashes(cleaned);
    let candidate = Path::new(&collapsed);
    let canon_volume_bound =
        validate_volume_prefix_if_applicable(candidate, volumes_root, require_distinct_mount)?;

    let meta = fs::symlink_metadata(candidate).map_err(|err| {
        DomainError::InvalidArgument(format!("scan root is inaccessible ({cleaned}): {err}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "symlink scan roots are blocked for safety".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(DomainError::InvalidArgument(format!(
            "scan root must be a directory: {cleaned}"
        )));
    }

    let canonical = fs::canonicalize(candidate).map_err(|err| {
        DomainError::InvalidArgument(format!("failed to canonicalize scan root: {err}"))
    })?;

    if let Some(ref bound) = canon_volume_bound
        && !canonical.starts_with(bound)
    {
        return Err(DomainError::ProtectedPath {
            path: canonical,
            reason: "symlink escaped outside mounted external volume boundary".to_string(),
        });
    }

    ensure_safe_scan_root_path(&canonical, guard)?;
    Ok(canonical)
}

/// 若路径在大小写不敏感归一后落于 /Volumes 下，校验其卷根合法性、独立挂载点及可写状态。
fn validate_volume_prefix_if_applicable(
    candidate: &Path,
    volumes_root: &Path,
    require_distinct_mount: bool,
) -> Result<Option<PathBuf>, DomainError> {
    let norm_cand = lexical_normalize_lower(candidate);
    let norm_root = lexical_normalize_lower(volumes_root);
    let root_prefix = format!("{norm_root}/");
    if norm_cand == norm_root {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "scanning /Volumes root directly is not allowed".to_string(),
        });
    }
    if !norm_cand.starts_with(&root_prefix) {
        return Ok(None);
    }

    let root_depth = volumes_root.components().count();
    let Some(Component::Normal(first_vol)) = candidate.components().nth(root_depth) else {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "invalid external volume path structure".to_string(),
        });
    };
    let volume_entry = volumes_root.join(first_vol);
    let canon_vol =
        validate_external_volume_path_under(&volume_entry.to_string_lossy(), volumes_root)?;

    #[cfg(unix)]
    if require_distinct_mount {
        let root_dev = fs::metadata(volumes_root).ok().map(|m| m.dev());
        let vol_dev = fs::symlink_metadata(&canon_vol).ok().map(|m| m.dev());
        if root_dev.is_none() || vol_dev.is_none() || root_dev == vol_dev {
            return Err(DomainError::ProtectedPath {
                path: canon_vol,
                reason: "target under /Volumes is not an independent mounted volume".to_string(),
            });
        }
        if query_is_readonly_volume(&canon_vol) {
            return Err(DomainError::ProtectedPath {
                path: canon_vol,
                reason: "read-only mounted volume (such as .dmg) cannot be cleaned".to_string(),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = require_distinct_mount;

    Ok(Some(canon_vol))
}

/// 检验单个 /Volumes 直接子项是否为有效可读写独立外置挂载点并查询其容量指标。
fn inspect_volume_entry(
    path: &Path,
    volumes_root: &Path,
    #[cfg(unix)] parent_dev: Option<u64>,
    #[cfg(not(unix))] _parent_dev: Option<u64>,
    require_distinct_mount: bool,
) -> Option<ClutterVolumeOption> {
    let raw = path.to_string_lossy();
    let canonical = validate_external_volume_path_under(&raw, volumes_root).ok()?;
    let name = canonical.file_name()?.to_str()?.to_string();

    #[cfg(unix)]
    if require_distinct_mount {
        let meta = fs::symlink_metadata(&canonical).ok()?;
        let root_dev = parent_dev?;
        if meta.dev() == root_dev || query_is_readonly_volume(&canonical) {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = require_distinct_mount;

    let (available_bytes, total_bytes) = query_volume_capacity(&canonical);
    let is_removable = query_is_removable_volume(&canonical);

    Some(ClutterVolumeOption {
        path: canonical.to_string_lossy().to_string(),
        name,
        is_external: true,
        is_removable,
        available_bytes,
        total_bytes,
    })
}

/// 校验并清理原始输入路径，拒绝空字符串、控制符、相对路径、尾部斜杠逃逸与目录遍历片段。
fn sanitize_raw_scan_path(raw_path: &str) -> Result<&str, DomainError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidArgument(
            "scan path must not be empty".to_string(),
        ));
    }
    if trimmed.chars().any(|ch| FORBIDDEN_PATH_CHARS.contains(&ch)) {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(trimmed),
            reason: "scan path contains forbidden control characters".to_string(),
        });
    }
    if trimmed == "/" {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from("/"),
            reason: "root directory '/' cannot be scanned directly".to_string(),
        });
    }
    let cleaned = trimmed.trim_end_matches('/');
    if cleaned.is_empty() {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(trimmed),
            reason: "trailing-slash root escape is blocked".to_string(),
        });
    }
    let candidate = Path::new(cleaned);
    if !candidate.is_absolute() {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "scan path must be absolute".to_string(),
        });
    }
    if cleaned.split('/').any(|seg| seg == "." || seg == "..")
        || candidate
            .components()
            .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::ProtectedPath {
            path: candidate.to_path_buf(),
            reason: "path traversal (. or ..) is not allowed".to_string(),
        });
    }
    Ok(cleaned)
}

/// 拒绝点前缀隐藏卷、SIP 路径与 APFS 系统保留卷名称。
fn ensure_no_hidden_or_system_volume_name(path: &Path, raw: &str) -> Result<(), DomainError> {
    let lower = lexical_normalize_lower(path);
    if lower == "/system" || lower.starts_with("/system/") {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(raw),
            reason: "SIP /System/Volumes paths are strictly blocked".to_string(),
        });
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.starts_with('.') {
            return Err(DomainError::ProtectedPath {
                path: PathBuf::from(raw),
                reason: "dot-prefixed hidden volumes are blocked".to_string(),
            });
        }
        if is_reserved_macos_volume_name(name) {
            return Err(DomainError::ProtectedPath {
                path: PathBuf::from(raw),
                reason: "macOS system reserved APFS volume is blocked".to_string(),
            });
        }
    }
    Ok(())
}

/// 委托全仓统一安全守卫校验规范化扫描根目录是否避开系统核心、资源库、凭据与 AI 用户数据目录。
fn ensure_safe_scan_root_path(
    canonical: &Path,
    guard: &dyn SafetyGuard,
) -> Result<(), DomainError> {
    MacOsSafetyGuard::validate_scan_root(canonical, guard)
}

/// 使用 Unix statvfs 查询指定挂载卷的可用与总空间字节数。
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn query_volume_capacity(path: &Path) -> (u64, u64) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return (0, 0);
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return (0, 0);
    }
    let frsize = stat.f_frsize as u64;
    let bsize = stat.f_bsize as u64;
    let block_size = if frsize > 0 { frsize } else { bsize };
    let available = (stat.f_bavail as u64).saturating_mul(block_size);
    let total = (stat.f_blocks as u64).saturating_mul(block_size);
    (available, total)
}

/// 在非 Unix 平台上返回零容量占位值。
#[cfg(not(unix))]
fn query_volume_capacity(_path: &Path) -> (u64, u64) {
    (0, 0)
}

/// 在 macOS 上通过 statfs 标志位检测挂载卷是否处于只读状态（过滤已挂载 .dmg 安装包）。
#[cfg(target_os = "macos")]
fn query_is_readonly_volume(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return false;
    }
    (stat.f_flags & MNT_RDONLY_FLAG) != 0
}

/// 在非 macOS 平台上返回非只读占位值以保持跨平台编译兼容。
#[cfg(not(target_os = "macos"))]
fn query_is_readonly_volume(_path: &Path) -> bool {
    false
}

/// 在 macOS 上通过 statfs 标志位检测挂载卷是否属于可弹出移动存储介质。
#[cfg(target_os = "macos")]
fn query_is_removable_volume(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return false;
    }
    let flags = stat.f_flags;
    (flags & MNT_REMOVABLE_FLAG) != 0 || (flags & (libc::MNT_LOCAL as u32)) == 0
}

/// 在非 macOS 平台上保守标记外置卷为非可弹出介质以保证跨平台编译兼容。
#[cfg(not(target_os = "macos"))]
fn query_is_removable_volume(_path: &Path) -> bool {
    false
}

/// 折叠路径中连续斜杠并保留原始大小写。
fn collapse_slashes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    let trimmed = out.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 在忽略大小写与冗余斜杠的前提下比较两个路径是否指向同一目录。
fn paths_equal_case_folded(lhs: &Path, rhs: &Path) -> bool {
    lexical_normalize_lower(lhs) == lexical_normalize_lower(rhs)
}

#[cfg(test)]
#[path = "external_volumes_tests.rs"]
mod tests;
