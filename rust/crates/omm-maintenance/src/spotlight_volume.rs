//! 提供 Spotlight 可选用户卷发现、真实挂载与 APFS/HFS 校验、SIP 排斥过滤及 mdutil 状态解析能力。

#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::time::Duration;

use omm_domain::MaintenanceVolumeOption;
#[cfg(target_os = "macos")]
use omm_scanner::run_command_output_sync;

const VOLUMES_ROOT: &str = "/Volumes"; // macOS 外置与数据卷默认挂载根目录
const STARTUP_DISK_DEFAULT_NAME: &str = "Macintosh HD"; // 无法探测卷名时的启动盘默认展示名
const MAX_DISCOVERED_VOLUMES: usize = 24; // 单次概览最多返回的可选挂载卷上限
#[cfg(target_os = "macos")]
const MDUTIL_BIN: &str = "/usr/bin/mdutil"; // macOS Spotlight 索引管理工具绝对路径
#[cfg(target_os = "macos")]
const MDUTIL_STATUS_TIMEOUT: Duration = Duration::from_secs(2); // 单卷索引状态探测超时上限

const BLOCKED_VOLUME_EXACT: &[&str] = &[
    // 严禁执行索引重建的 SIP 与系统保留卷精确路径列表
    "/system",
    "/system/volumes",
    "/system/volumes/vm",
    "/system/volumes/preboot",
    "/system/volumes/recovery",
    "/system/volumes/update",
    "/system/volumes/data",
    "/system/volumes/xarts",
    "/system/volumes/iscpreboot",
    "/system/volumes/hardware",
    "/volumes",
    "/private",
    "/dev",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/library",
    "/applications",
    "/users",
];

const BLOCKED_VOLUME_PREFIXES: &[&str] = &[
    // 严禁执行索引重建的系统目录与保留卷前缀列表
    "/system/",
    "/private/",
    "/dev/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/etc/",
    "/var/",
    "/library/",
    "/applications/",
    "/users/",
];

const BLOCKED_VOLUME_NAMES: &[&str] = &[
    // 严禁纳入可选列表的 APFS 系统保留卷名称集合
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

const FORBIDDEN_PATH_CHARS: &[char] = &[
    // 禁止出现在目标卷路径中的控制符与 Shell 注入元字符集合
    '\0', '\n', '\r', '\t', ';', '&', '|', '`', '$', '<', '>', '\\',
];

/// 判断路径是否命中 SIP、APFS 系统保留卷或非用户挂载目录黑名单。
pub fn is_blocked_system_volume_path(path: &Path) -> bool {
    let normalized = normalize_lower_path(path);
    if normalized == "/" {
        return false;
    }
    if BLOCKED_VOLUME_EXACT.contains(&normalized.as_str()) {
        return true;
    }
    let with_slash = format!("{normalized}/");
    if BLOCKED_VOLUME_PREFIXES
        .iter()
        .any(|prefix| normalized.starts_with(prefix) || with_slash.starts_with(prefix))
    {
        return true;
    }
    is_blocked_volume_name(path)
}

/// 严格校验面向 Spotlight 重建的目标卷路径，拒绝目录穿越、尾部斜杠绕过、隐藏卷、符号链接逃逸与 SIP 系统卷。
pub fn validate_spotlight_volume(raw_path: &str) -> Result<PathBuf, String> {
    validate_spotlight_volume_under(raw_path, Path::new(VOLUMES_ROOT))
}

/// 在指定卷挂载根目录下校验 Spotlight 目标卷路径（支持隔离沙盒安全测试）。
pub fn validate_spotlight_volume_under(
    raw_path: &str,
    volumes_root: &Path,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("目标卷路径不能为空".to_string());
    }
    if trimmed.chars().any(|ch| FORBIDDEN_PATH_CHARS.contains(&ch)) {
        return Err("安全护栏拦截：目标卷路径包含非法控制符或危险元字符".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("安全护栏拦截：目标卷路径不得以连字符开头".to_string());
    }

    let cleaned = if trimmed == "/" {
        "/"
    } else {
        trimmed.trim_end_matches('/')
    };
    if cleaned.is_empty() {
        return Err("目标卷路径格式无效".to_string());
    }

    let candidate = Path::new(cleaned);
    if !candidate.is_absolute() {
        return Err("安全护栏拦截：目标卷路径必须为绝对路径".to_string());
    }
    if has_traversal_segments(cleaned, candidate) {
        return Err("安全护栏拦截：目标卷路径禁止包含 . 或 .. 遍历片段".to_string());
    }
    if cleaned == "/" {
        return Ok(PathBuf::from("/"));
    }

    if let Some(name) = candidate.file_name().and_then(|n| n.to_str())
        && name.starts_with('.')
    {
        return Err(format!("安全护栏拦截：禁止操作隐藏挂载卷（{cleaned}）"));
    }

    let is_default_root = volumes_root == Path::new(VOLUMES_ROOT);
    if is_default_root && is_blocked_system_volume_path(candidate) {
        return Err(format!(
            "安全护栏拦截：禁止对 SIP 或系统保留卷执行 Spotlight 操作（{cleaned}）"
        ));
    }
    if is_blocked_volume_name(candidate) || is_sip_system_path(candidate) {
        return Err(format!(
            "安全护栏拦截：禁止对 SIP 或系统保留卷执行 Spotlight 操作（{cleaned}）"
        ));
    }

    validate_mounted_child_volume(candidate, volumes_root, is_default_root)
}

/// 校验非根目录的挂载卷必须为卷挂载根下的真实非符号链接直接子目录且无逃逸。
fn validate_mounted_child_volume(
    candidate: &Path,
    volumes_root: &Path,
    is_default_root: bool,
) -> Result<PathBuf, String> {
    if candidate.parent() != Some(volumes_root) {
        return Err(format!(
            "安全护栏拦截：仅允许选择启动卷 / 或 {} 下的直接挂载卷",
            volumes_root.display()
        ));
    }

    let meta = fs::symlink_metadata(candidate)
        .map_err(|err| format!("目标卷不存在或无法访问（{}）：{err}", candidate.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "安全护栏拦截：拒绝通过符号链接访问目标卷（{}）",
            candidate.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("目标卷路径不是有效目录（{}）", candidate.display()));
    }

    let canon_root =
        fs::canonicalize(volumes_root).map_err(|err| format!("无法规范化卷挂载根目录：{err}"))?;
    let canon_target = fs::canonicalize(candidate)
        .map_err(|err| format!("无法规范化目标卷路径（{}）：{err}", candidate.display()))?;

    if canon_target.parent() != Some(canon_root.as_path()) {
        return Err(format!(
            "安全护栏拦截：目标卷规范路径必须为挂载根目录的直接子项（{}）",
            canon_target.display()
        ));
    }
    if (is_default_root && is_blocked_system_volume_path(&canon_target))
        || is_blocked_volume_name(&canon_target)
        || is_sip_system_path(&canon_target)
    {
        return Err(format!(
            "安全护栏拦截：规范路径命中系统保留卷（{}）",
            canon_target.display()
        ));
    }

    Ok(canon_target)
}

/// 判断路径是否指向 /System 或 SIP 系统保留卷层级。
fn is_sip_system_path(path: &Path) -> bool {
    let norm = normalize_lower_path(path);
    norm == "/system" || norm.starts_with("/system/")
}

/// 判断路径末级卷名是否命中系统保留卷黑名单。
fn is_blocked_volume_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|lower| BLOCKED_VOLUME_NAMES.contains(&lower.as_str()))
}

/// 将 mdutil -s 的标准输出或错误文本解析为简洁可读的中文 Spotlight 索引状态。
pub fn parse_mdutil_status(stdout: &str, stderr: &str) -> String {
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_ascii_lowercase();
    if lower.contains("indexing enabled") {
        return "已启用索引".to_string();
    }
    if lower.contains("indexing and searching disabled") {
        return "已禁用索引与搜索".to_string();
    }
    if lower.contains("indexing disabled") {
        return "已禁用索引".to_string();
    }
    if lower.contains("no index") {
        return "未建立索引".to_string();
    }
    if lower.contains("operation not permitted") || lower.contains("permission denied") {
        return "权限受限".to_string();
    }
    combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.ends_with(':'))
        .unwrap_or("状态未知")
        .to_string()
}

/// 发现当前系统可供用户选择重建 Spotlight 索引的启动卷与已挂载 APFS/HFS 用户卷列表。
pub fn discover_selectable_volumes() -> Vec<MaintenanceVolumeOption> {
    let mut volumes = Vec::new();
    let volumes_root = Path::new(VOLUMES_ROOT);
    let startup_name = resolve_startup_disk_name(volumes_root);
    volumes.push(MaintenanceVolumeOption {
        path: "/".to_string(),
        name: startup_name,
        indexing_status: query_volume_indexing_status(Path::new("/")),
        is_startup_disk: true,
    });

    let Ok(entries) = fs::read_dir(volumes_root) else {
        return volumes;
    };
    #[cfg(unix)]
    let root_dev = fs::metadata(volumes_root).ok().map(|m| m.dev());
    let mut child_paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    child_paths.sort();

    for path in child_paths {
        if volumes.len() >= MAX_DISCOVERED_VOLUMES {
            break;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let raw_str = path.to_string_lossy();
        if validate_spotlight_volume(&raw_str).is_err() {
            continue;
        }
        #[cfg(unix)]
        if !is_distinct_mountpoint(&path, root_dev) {
            continue;
        }
        if !is_supported_apfs_or_hfs_volume(&path) {
            continue;
        }
        volumes.push(MaintenanceVolumeOption {
            path: raw_str.to_string(),
            name: name.to_string(),
            indexing_status: query_volume_indexing_status(&path),
            is_startup_disk: false,
        });
    }

    volumes
}

/// 判断目录是否位于与 /Volumes 根目录不同的独立挂载点设备号上，排除残留普通子目录。
#[cfg(unix)]
pub(crate) fn is_distinct_mountpoint(path: &Path, volumes_root_dev: Option<u64>) -> bool {
    let Some(parent_dev) = volumes_root_dev else {
        return false;
    };
    fs::symlink_metadata(path)
        .map(|meta| meta.dev() != parent_dev)
        .unwrap_or(false)
}

/// 在 macOS 上通过 statfs 校验挂载卷的文件系统类型严格为 APFS 或 HFS。
#[cfg(target_os = "macos")]
pub(crate) fn is_supported_apfs_or_hfs_volume(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return false;
    }
    let fstype = unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    fstype == "apfs" || fstype == "hfs"
}

/// 在非 macOS 平台上放行已校验的挂载卷以保证跨平台编译兼容。
#[cfg(not(target_os = "macos"))]
pub(crate) fn is_supported_apfs_or_hfs_volume(_path: &Path) -> bool {
    true
}

/// 探测指定挂载卷当前的 Spotlight 索引状态文本。
#[cfg(target_os = "macos")]
pub fn query_volume_indexing_status(volume: &Path) -> String {
    query_volume_indexing_status_with_bin(Path::new(MDUTIL_BIN), volume)
}

/// 使用指定 mdutil 路径探测挂载卷当前的 Spotlight 索引状态文本。
#[cfg(target_os = "macos")]
pub(crate) fn query_volume_indexing_status_with_bin(mdutil_bin: &Path, volume: &Path) -> String {
    let Some(path_str) = volume.to_str() else {
        return "路径编码异常".to_string();
    };
    match run_command_output_sync(mdutil_bin, &["-s", path_str], MDUTIL_STATUS_TIMEOUT) {
        Ok(output) => parse_mdutil_status(
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ),
        Err(_) => "探测超时".to_string(),
    }
}

/// 在非 macOS 平台上返回只读占位 Spotlight 索引状态。
#[cfg(not(target_os = "macos"))]
pub fn query_volume_indexing_status(_volume: &Path) -> String {
    "仅 macOS 支持 Spotlight 探测".to_string()
}

/// 在非 macOS 平台上委托返回只读占位 Spotlight 索引状态。
#[cfg(not(target_os = "macos"))]
pub(crate) fn query_volume_indexing_status_with_bin(_mdutil_bin: &Path, volume: &Path) -> String {
    query_volume_indexing_status(volume)
}

/// 通过 /Volumes 下指向根目录的符号链接解析启动磁盘展示名称。
pub(crate) fn resolve_startup_disk_name(volumes_root: &Path) -> String {
    let Ok(entries) = fs::read_dir(volumes_root) else {
        return STARTUP_DISK_DEFAULT_NAME.to_string();
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(target) = fs::read_link(&path)
            && target == Path::new("/")
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            return name.to_string();
        }
    }
    STARTUP_DISK_DEFAULT_NAME.to_string()
}

/// 检查原始路径字符串与解析分量中是否存在任何目录遍历片段。
fn has_traversal_segments(raw: &str, path: &Path) -> bool {
    raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir))
}

/// 将路径规整为折叠连续斜杠并去除尾部斜杠的小写字符串。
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
