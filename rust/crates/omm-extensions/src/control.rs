//! 提供 PlugInKit 扩展安全启停控制与用户级插件移除前安全校验护栏。

use std::fs;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    DomainError, ExtensionCategory, ExtensionItem, ExtensionScope, ExtensionToggleResult,
    MacOsSafetyGuard, SafetyGuard,
};

#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use omm_scanner::run_command_output_async;

#[cfg(target_os = "macos")]
const PLUGINKIT_BIN: &str = "/usr/bin/pluginkit"; // macOS 系统 PlugInKit 可执行文件绝对路径
#[cfg(target_os = "macos")]
const PLUGINKIT_TOGGLE_TIMEOUT_SECS: u64 = 15; // 切换单个扩展启用状态的命令超时秒数

const MAX_IDENTIFIER_LEN: usize = 255; // 允许传递给 PlugInKit 的扩展包标识最大字符长度
const ALLOWED_USER_PLUGIN_SUBDIRS: &[&str] = &[
    // 允许移入废纸篓的用户级独立插件资源库子目录白名单
    "Spotlight",
    "QuickLook",
    "PreferencePanes",
    "Input Methods",
    "Screen Savers",
    "Audio/Plug-Ins/Components",
    "Audio/Plug-Ins/VST",
    "Audio/Plug-Ins/VST3",
];

/// 校验拟传递给 PlugInKit 的扩展包标识，拒绝空串、空白、Shell 元字符及 Apple 内置扩展。
pub fn validate_pluginkit_identifier(identifier: &str) -> Result<String, DomainError> {
    let trimmed = identifier.trim();
    if trimmed.is_empty() || trimmed != identifier {
        return Err(DomainError::InvalidArgument(
            "extension identifier must be non-empty without surrounding whitespace".to_string(),
        ));
    }
    if trimmed.len() > MAX_IDENTIFIER_LEN {
        return Err(DomainError::InvalidArgument(
            "extension identifier exceeds maximum length".to_string(),
        ));
    }
    if trimmed.contains('\0')
        || trimmed.contains("..")
        || trimmed.starts_with('-')
        || trimmed.starts_with('.')
    {
        return Err(DomainError::InvalidArgument(
            "extension identifier contains forbidden prefix or traversal sequence".to_string(),
        ));
    }

    let first_ok = trimmed
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric());
    let all_allowed = trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'));
    if !first_ok || !all_allowed {
        return Err(DomainError::InvalidArgument(
            "extension identifier contains disallowed characters".to_string(),
        ));
    }

    if trimmed.to_ascii_lowercase().starts_with("com.apple.") {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(trimmed),
            reason: "Apple built-in extensions are read-only and cannot be toggled".to_string(),
        });
    }

    Ok(trimmed.to_string())
}

/// 异步校验并切换第三方 PlugInKit 扩展的启用或停用状态，严禁修改 Apple 内置扩展。
pub async fn toggle_pluginkit_extension(
    extension_id: &str,
    identifier: &str,
    enable: bool,
) -> Result<ExtensionToggleResult, DomainError> {
    let validated = validate_pluginkit_identifier(identifier)?;
    run_pluginkit_toggle(extension_id, &validated, enable).await
}

/// 在 macOS 上通过参数数组调用 PlugInKit 切换指定扩展启用状态。
#[cfg(target_os = "macos")]
async fn run_pluginkit_toggle(
    extension_id: &str,
    validated_identifier: &str,
    enable: bool,
) -> Result<ExtensionToggleResult, DomainError> {
    let election = if enable { "use" } else { "ignore" };
    let output = run_command_output_async(
        Path::new(PLUGINKIT_BIN),
        &["-e", election, "-i", validated_identifier],
        Duration::from_secs(PLUGINKIT_TOGGLE_TIMEOUT_SECS),
    )
    .await
    .map_err(|message| DomainError::ProviderFailure {
        provider: "pluginkit".to_string(),
        message,
    })?;

    let succeeded = output.status.success();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let action_label = if enable { "启用" } else { "停用" };
    let message = if succeeded {
        format!("已{action_label}扩展 {validated_identifier}")
    } else if !stderr.is_empty() {
        format!("{action_label}扩展失败：{stderr}")
    } else {
        format!("{action_label}扩展失败，退出码 {:?}", output.status.code())
    };

    Ok(ExtensionToggleResult {
        extension_id: extension_id.to_string(),
        identifier: validated_identifier.to_string(),
        enabled: enable,
        succeeded,
        message,
    })
}

/// 非 macOS 平台上的 PlugInKit 启停安全占位实现。
#[cfg(not(target_os = "macos"))]
async fn run_pluginkit_toggle(
    extension_id: &str,
    validated_identifier: &str,
    enable: bool,
) -> Result<ExtensionToggleResult, DomainError> {
    Ok(ExtensionToggleResult {
        extension_id: extension_id.to_string(),
        identifier: validated_identifier.to_string(),
        enabled: enable,
        succeeded: false,
        message: "pluginkit 仅支持在 macOS 上执行".to_string(),
    })
}

/// 使用当前用户主目录校验扩展条目是否满足可安全移入废纸篓的全部前置护栏。
pub fn validate_removable_extension(item: &ExtensionItem) -> Result<(), DomainError> {
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
        DomainError::InvalidArgument("HOME environment variable is not set".into())
    })?;
    validate_removable_extension_with_home(item, &home)
}

/// 使用可注入用户主目录校验扩展条目是否属于非受保护且位于用户插件白名单目录内的插件包。
pub fn validate_removable_extension_with_home(
    item: &ExtensionItem,
    home_dir: &Path,
) -> Result<(), DomainError> {
    if item.path.contains('\0') || item.path.trim().is_empty() {
        return Err(DomainError::InvalidArgument(
            "extension path must be non-empty and must not contain NUL bytes".to_string(),
        ));
    }
    let path = Path::new(&item.path);

    if item.is_protected || !item.can_remove || item.scope != ExtensionScope::User {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "only non-protected user-scoped plugins may be removed".to_string(),
        });
    }

    if !is_removable_category(item.category) {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "app extensions and browser-managed extensions cannot be deleted directly"
                .to_string(),
        });
    }

    if item
        .identifier
        .as_deref()
        .is_some_and(|id| id.to_ascii_lowercase().starts_with("com.apple."))
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "Apple built-in extensions cannot be removed".to_string(),
        });
    }

    if has_traversal_or_system_prefix(path) {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "system paths and path traversal segments are forbidden".to_string(),
        });
    }

    let guard = MacOsSafetyGuard;
    guard.validate_removable(path)?;

    ensure_strictly_inside_user_plugin_roots(path, home_dir)
}

/// 判断扩展分类是否属于允许通过废纸篓移除的独立插件包类别。
fn is_removable_category(category: ExtensionCategory) -> bool {
    matches!(
        category,
        ExtensionCategory::SpotlightImporter
            | ExtensionCategory::QuickLookPlugin
            | ExtensionCategory::PreferencePane
            | ExtensionCategory::InputMethod
            | ExtensionCategory::ScreenSaver
            | ExtensionCategory::AudioPlugin
    )
}

/// 检测目标路径是否包含相对遍历段或命中系统只读目录前缀。
fn has_traversal_or_system_prefix(path: &Path) -> bool {
    if !path.is_absolute() {
        return true;
    }
    let raw = path.to_string_lossy();
    if raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("/system/")
        || lower == "/system"
        || lower.starts_with("/library/")
        || lower == "/library"
        || crate::pluginkit::is_system_protected_path(path)
}

/// 校验目标路径及其规范化目标均严格位于用户资源库允许的插件子目录之内且非根目录本身。
fn ensure_strictly_inside_user_plugin_roots(
    path: &Path,
    home_dir: &Path,
) -> Result<(), DomainError> {
    let user_library = home_dir.join("Library");
    let canonical_home_lib = fs::canonicalize(&user_library).ok();

    for subdir in ALLOWED_USER_PLUGIN_SUBDIRS {
        let allowed_root = user_library.join(subdir);
        if is_strict_descendant(path, &allowed_root) {
            return verify_canonical_containment(path, &allowed_root);
        }
        if let Some(ref canon_lib) = canonical_home_lib {
            let canon_root = canon_lib.join(subdir);
            if is_strict_descendant(path, &canon_root) {
                return verify_canonical_containment(path, &canon_root);
            }
        }
    }

    Err(DomainError::ProtectedPath {
        path: path.to_path_buf(),
        reason: "plugin path must reside strictly inside ~/Library user plugin directories"
            .to_string(),
    })
}

/// 判断候选路径是否为基准目录的严格后代路径。
fn is_strict_descendant(candidate: &Path, root: &Path) -> bool {
    candidate != root && candidate.starts_with(root)
}

/// 若路径或父目录存在于磁盘，进一步核查符号链接解析后的规范路径仍留在白名单根目录内。
fn verify_canonical_containment(path: &Path, allowed_root: &Path) -> Result<(), DomainError> {
    let Ok(canon_root) = fs::canonicalize(allowed_root) else {
        return Ok(());
    };
    if let Ok(canon_target) = fs::canonicalize(path) {
        if !is_strict_descendant(&canon_target, &canon_root) {
            return Err(DomainError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "plugin symlink escapes allowed ~/Library plugin directory".to_string(),
            });
        }
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && canon_parent != canon_root
        && !canon_parent.starts_with(&canon_root)
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "plugin parent directory escapes allowed ~/Library plugin directory"
                .to_string(),
        });
    }
    Ok(())
}
