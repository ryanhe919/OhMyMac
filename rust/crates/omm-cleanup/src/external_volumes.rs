//! 发现本机已挂载外置磁盘卷并严格校验杂乱整理扫描根目录的安全边界。

#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use omm_domain::{ClutterVolumeOption, DomainError, SafetyGuard};

const VOLUMES_ROOT: &str = "/Volumes"; // macOS 外置与附加卷默认挂载目录
const MAX_DISCOVERED_VOLUMES: usize = 32; // 单次扫描最多返回的可选挂载卷上限
#[cfg(target_os = "macos")]
const MNT_REMOVABLE_FLAG: u32 = 0x0000_0200; // macOS sys/mount.h 可移除卷挂载标志位

const BLOCKED_SYSTEM_PREFIXES: &[&str] = &[
    // 禁止作为杂乱整理扫描根目录的系统与 SIP 保护前缀列表
    "/system/",
    "/bin/",
    "/sbin/",
    "/dev/",
    "/etc/",
    "/var/",
    "/private/etc/",
    "/private/var/db/",
    "/private/var/root/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/library/apple/",
    "/library/extensions/",
    "/library/application support/com.apple.tcc/",
];

const BLOCKED_SYSTEM_EXACT: &[&str] = &[
    // 禁止作为杂乱整理扫描根目录的系统顶层精确路径列表
    "/",
    "/system",
    "/system/volumes",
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
];

const BLOCKED_VOLUME_NAMES: &[&str] = &[
    // 禁止暴露给用户的 APFS 系统保留卷名集合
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

const BLOCKED_HOME_CREDENTIAL_PREFIXES: &[&str] = &[
    // 禁止作为杂乱整理扫描根目录的用户敏感凭据目录前缀
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    "library/keychains",
];

const FORBIDDEN_PATH_CHARS: &[char] = &[
    // 禁止出现在用户指定扫描根路径中的控制符
    '\0', '\n', '\r',
];

/// 发现当前 macOS 挂载在 /Volumes 下可供扫描的真实用户可访问外置卷列表。
pub fn discover_external_volumes() -> Vec<ClutterVolumeOption> {
    discover_external_volumes_under(Path::new(VOLUMES_ROOT), true)
}

/// 在指定卷挂载根目录下枚举可选外置卷并过滤符号链接、隐藏卷与系统保留卷。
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

/// 严格校验 /Volumes 下的单个外置卷路径，拒绝符号链接、尾部斜杠绕过、隐藏卷与 SIP 卷。
pub fn validate_external_volume_path_under(
    raw_path: &str,
    volumes_root: &Path,
) -> Result<PathBuf, DomainError> {
    let cleaned = sanitize_raw_scan_path(raw_path)?;
    let candidate = Path::new(cleaned);
    ensure_no_hidden_or_system_volume_name(candidate, cleaned)?;

    if candidate.parent() != Some(volumes_root) {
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

/// 校验用户选择的杂乱整理扫描根目录（支持主目录子目录、自定义文件夹与已挂载外置卷）。
pub fn validate_clutter_scan_root(
    raw_path: &str,
    guard: &dyn SafetyGuard,
) -> Result<PathBuf, DomainError> {
    let cleaned = sanitize_raw_scan_path(raw_path)?;
    let candidate = Path::new(cleaned);
    let volumes_root = Path::new(VOLUMES_ROOT);

    if candidate.starts_with(volumes_root) {
        let mut iter = candidate
            .strip_prefix(volumes_root)
            .ok()
            .into_iter()
            .flat_map(Path::components);
        if let Some(Component::Normal(first)) = iter.next() {
            let volume_entry = volumes_root.join(first);
            let _ =
                validate_external_volume_path_under(&volume_entry.to_string_lossy(), volumes_root)?;
        } else {
            return Err(DomainError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "scanning /Volumes root directly is not allowed".to_string(),
            });
        }
    }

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

    ensure_safe_scan_root_path(&canonical, guard)?;
    Ok(canonical)
}

/// 检验单个 /Volumes 直接子项是否为有效独立外置挂载点并查询其容量指标。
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
        if meta.dev() == root_dev {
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
    let lower = normalize_lower_path(path);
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
        if BLOCKED_VOLUME_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(DomainError::ProtectedPath {
                path: PathBuf::from(raw),
                reason: "macOS system reserved APFS volume is blocked".to_string(),
            });
        }
    }
    Ok(())
}

/// 校验规范化后的扫描根目录不属于系统保护目录、仓库元数据或用户敏感凭据目录。
fn ensure_safe_scan_root_path(
    canonical: &Path,
    guard: &dyn SafetyGuard,
) -> Result<(), DomainError> {
    let normalized = normalize_lower_path(canonical);
    let with_slash = format!("{normalized}/");
    if BLOCKED_SYSTEM_EXACT.contains(&normalized.as_str())
        || BLOCKED_SYSTEM_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix) || with_slash.starts_with(prefix))
    {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "system or SIP directory cannot be scanned".to_string(),
        });
    }

    if canonical
        .components()
        .any(|c| matches!(c, Component::Normal(name) if name == ".git"))
    {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "git metadata directory is protected".to_string(),
        });
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_norm = normalize_lower_path(&PathBuf::from(home));
        for cred in BLOCKED_HOME_CREDENTIAL_PREFIXES {
            let blocked = format!("{home_norm}/{cred}");
            if normalized == blocked || normalized.starts_with(&format!("{blocked}/")) {
                return Err(DomainError::ProtectedPath {
                    path: canonical.to_path_buf(),
                    reason: format!("sensitive credential directory ({cred}) is protected"),
                });
            }
        }
    }

    let probe_child = canonical.join(".ohmymac_scan_probe_file");
    guard.validate_removable(&probe_child)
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

/// 将路径规整为折叠斜杠并去除末尾斜杠的小写字符串。
fn normalize_lower_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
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

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::MacOsSafetyGuard;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 验证外置卷发现会排除符号链接、点前缀隐藏卷与系统保留卷名，仅保留真实子卷。
    #[test]
    fn external_volume_discovery_filters_symlinks_hidden_and_reserved_names() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let good_vol = root.join("WorkSSD");
        let hidden_vol = root.join(".timemachine");
        let reserved_vol = root.join("Preboot");
        fs::create_dir_all(&good_vol)?;
        fs::create_dir_all(&hidden_vol)?;
        fs::create_dir_all(&reserved_vol)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(Path::new("/"), root.join("Macintosh HD"))?;

        let discovered = discover_external_volumes_under(&root, false);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].name, "WorkSSD");
        assert!(discovered[0].is_external);
        Ok(())
    }

    /// 验证外置卷路径校验器拦截路径遍历、尾部斜杠逃逸与 SIP 系统卷路径。
    #[test]
    fn volume_validator_blocks_escapes_and_sip_paths() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let good_vol = root.join("BackupDrive");
        fs::create_dir_all(&good_vol)?;

        assert!(validate_external_volume_path_under(&good_vol.to_string_lossy(), &root).is_ok());
        assert!(validate_external_volume_path_under("/", &root).is_err());
        assert!(validate_external_volume_path_under("///", &root).is_err());
        assert!(validate_external_volume_path_under("/System/Volumes/Data", &root).is_err());
        assert!(
            validate_external_volume_path_under(&format!("{}/../etc", root.display()), &root)
                .is_err()
        );
        assert!(validate_clutter_scan_root("/System/Volumes/Preboot", &MacOsSafetyGuard).is_err());
        assert!(validate_clutter_scan_root(&good_vol.to_string_lossy(), &MacOsSafetyGuard).is_ok());
        Ok(())
    }
}
