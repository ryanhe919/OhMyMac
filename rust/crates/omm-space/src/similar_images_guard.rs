//! 校验相似图片扫描根目录与遍历目录的安全边界，拦截系统路径、macOS 复合包、AI 用户数据与只读卷。

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::fs;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

pub(crate) use omm_domain::is_protected_ai_user_dir_in as is_protected_ai_user_dir;
use omm_domain::{
    DomainError, MacOsSafetyGuard, SafetyGuard, is_reserved_macos_volume_name,
    lexical_normalize_lower,
};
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

/// 校验规范化根目录不属于 macOS 复合包、只读/保留卷，并委托全仓安全守卫拦截系统与敏感目录。
fn ensure_safe_similar_root(canonical: &Path, guard: &dyn SafetyGuard) -> Result<(), DomainError> {
    if canonical.ancestors().any(is_macos_package_bundle) {
        return Err(DomainError::ProtectedPath {
            path: canonical.to_path_buf(),
            reason: "macOS package or photo library bundle cannot be scanned internally"
                .to_string(),
        });
    }
    let normalized = lexical_normalize_lower(canonical);
    if normalized.starts_with("/volumes/") {
        validate_mounted_volume_root(canonical)?;
    }
    MacOsSafetyGuard::validate_scan_root(canonical, guard)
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
    if vol_name.starts_with('.') || is_reserved_macos_volume_name(&vol_name) {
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

#[cfg(test)]
#[path = "similar_images_guard_tests.rs"]
mod tests;
