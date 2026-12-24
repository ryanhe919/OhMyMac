//! 提供 PlugInKit 扩展安全启停控制与用户级插件移除前安全校验护栏。

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    DomainError, ExtensionCategory, ExtensionItem, ExtensionScope, ExtensionToggleResult,
    MacOsSafetyGuard, SafetyGuard,
};

use crate::audio_plugins::AUDIO_PLUGIN_SPECS;
use crate::system_plugins::{
    PluginDirSpec, SYSTEM_PLUGIN_SPECS, is_path_writable, matches_plugin_extension,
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

/// 使用可注入用户主目录严格校验扩展条目：绑定分类目录与后缀、阻断符号链接逃逸与不可写路径并失败封闭。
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

    let specs = removable_specs_for_category(item.category);
    if specs.is_empty() {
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

    verify_strict_category_plugin_containment(path, home_dir, &specs)
}

/// 返回给定扩展分类对应的允许移除插件目录与后缀规格列表。
fn removable_specs_for_category(category: ExtensionCategory) -> Vec<&'static PluginDirSpec> {
    SYSTEM_PLUGIN_SPECS
        .iter()
        .chain(AUDIO_PLUGIN_SPECS.iter())
        .filter(|spec| spec.category == category)
        .collect()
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

/// 失败封闭地校验目标为所属分类用户插件目录的直接子项、非符号链接、非 root 且具备写权限。
fn verify_strict_category_plugin_containment(
    path: &Path,
    home_dir: &Path,
    specs: &[&PluginDirSpec],
) -> Result<(), DomainError> {
    let user_library = home_dir.join("Library");
    let canon_home_lib =
        fs::canonicalize(&user_library).map_err(|_| DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "cannot canonicalize ~/Library for containment verification".to_string(),
        })?;

    let (matched_spec, allowed_root) =
        find_matching_direct_root(path, &user_library, &canon_home_lib, specs)?;
    if !matches_plugin_extension(path, matched_spec.extensions) {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "plugin bundle suffix does not match declared extension category".to_string(),
        });
    }

    let canon_root = verify_plugin_root_dir(
        &allowed_root,
        &canon_home_lib,
        matched_spec.relative_subdir,
        path,
    )?;
    verify_direct_target_bundle(path, &canon_root)
}

/// 定位与目标路径父目录严格一致且符合当前分类的插件根目录。
fn find_matching_direct_root<'a>(
    path: &Path,
    user_library: &Path,
    canon_home_lib: &Path,
    specs: &[&'a PluginDirSpec],
) -> Result<(&'a PluginDirSpec, PathBuf), DomainError> {
    let Some(parent) = path.parent() else {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "plugin path has no parent directory".to_string(),
        });
    };

    for spec in specs {
        let raw_root = user_library.join(spec.relative_subdir);
        if parent == raw_root {
            return Ok((*spec, raw_root));
        }
        let canon_root = canon_home_lib.join(spec.relative_subdir);
        if parent == canon_root {
            return Ok((*spec, canon_root));
        }
    }

    Err(DomainError::ProtectedPath {
        path: path.to_path_buf(),
        reason:
            "plugin path must be a direct child of its category ~/Library user plugin directory"
                .to_string(),
    })
}

/// 校验插件根目录自身为非符号链接、非 root、可写目录且规范路径与预期子目录严格一致。
fn verify_plugin_root_dir(
    allowed_root: &Path,
    canon_home_lib: &Path,
    expected_subdir: &str,
    original_path: &Path,
) -> Result<PathBuf, DomainError> {
    let root_meta = fs::symlink_metadata(allowed_root).map_err(|_| DomainError::ProtectedPath {
        path: original_path.to_path_buf(),
        reason: "plugin parent directory does not exist or is unreadable".to_string(),
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(DomainError::ProtectedPath {
            path: original_path.to_path_buf(),
            reason: "plugin root directory must be a real non-symlink directory".to_string(),
        });
    }
    if root_meta.uid() == 0 || !is_path_writable(allowed_root) {
        return Err(DomainError::ProtectedPath {
            path: original_path.to_path_buf(),
            reason: "plugin parent directory is root-owned or not writable".to_string(),
        });
    }

    let canon_root = fs::canonicalize(allowed_root).map_err(|_| DomainError::ProtectedPath {
        path: original_path.to_path_buf(),
        reason: "cannot canonicalize plugin parent directory".to_string(),
    })?;
    let expected_canon_root = canon_home_lib.join(expected_subdir);
    if !is_strict_descendant(&canon_root, canon_home_lib) || canon_root != expected_canon_root {
        return Err(DomainError::ProtectedPath {
            path: original_path.to_path_buf(),
            reason: "plugin parent directory escapes expected ~/Library plugin root".to_string(),
        });
    }
    Ok(canon_root)
}

/// 失败封闭地校验待移除插件实体为非符号链接、非 root、可写且规范路径是根目录直接子项。
fn verify_direct_target_bundle(path: &Path, canon_root: &Path) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(path).map_err(|_| DomainError::ProtectedPath {
        path: path.to_path_buf(),
        reason: "plugin target does not exist or cannot be inspected".to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "symlink plugin targets cannot be removed".to_string(),
        });
    }
    if meta.uid() == 0 || !is_path_writable(path) {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "plugin target is root-owned or not writable".to_string(),
        });
    }

    let canon_target = fs::canonicalize(path).map_err(|_| DomainError::ProtectedPath {
        path: path.to_path_buf(),
        reason: "cannot canonicalize plugin target path".to_string(),
    })?;
    if !is_strict_descendant(&canon_target, canon_root) || canon_target.parent() != Some(canon_root)
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "canonical plugin path escapes allowed ~/Library plugin root".to_string(),
        });
    }
    Ok(())
}

/// 判断候选路径是否为基准目录的严格后代路径。
fn is_strict_descendant(candidate: &Path, root: &Path) -> bool {
    candidate != root && candidate.starts_with(root)
}
