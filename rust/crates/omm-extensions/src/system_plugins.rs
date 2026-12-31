//! 扫描用户级与系统级传统插件目录，涵盖 Spotlight、QuickLook、偏好面板、输入法与屏保。

use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use omm_domain::{ExtensionCategory, ExtensionItem, ExtensionScope, MacOsSafetyGuard, SafetyGuard};
use omm_scanner::calculate_path_size_bytes;
use rayon::prelude::*;

const APPLE_PLUGIN_PROTECTED_REASON: &str = "Apple 系统内置插件，默认只读保护"; // Apple 内置插件保护原因说明
const SYSTEM_PLUGIN_PROTECTED_REASON: &str =
    "系统级插件位于 /Library，需管理员权限或官方卸载器移除"; // 系统级目录插件只读原因说明
const SAFETY_GUARD_BLOCKED_REASON: &str = "该路径未通过系统安全护栏校验，禁止直接移除"; // 安全护栏拦截时的原因说明

/// 描述单个待扫描传统插件目录的分类与允许后缀规格。
pub(crate) struct PluginDirSpec {
    pub relative_subdir: &'static str,
    pub category: ExtensionCategory,
    pub extensions: &'static [&'static str],
    pub extension_point: Option<&'static str>,
}

pub(crate) const SYSTEM_PLUGIN_SPECS: &[PluginDirSpec] = &[
    // 五类传统系统插件对应的资源库相对路径与包后缀配置
    PluginDirSpec {
        relative_subdir: "Spotlight",
        category: ExtensionCategory::SpotlightImporter,
        extensions: &["mdimporter"],
        extension_point: Some("Spotlight Importer"),
    },
    PluginDirSpec {
        relative_subdir: "QuickLook",
        category: ExtensionCategory::QuickLookPlugin,
        extensions: &["qlgenerator"],
        extension_point: Some("Quick Look Generator"),
    },
    PluginDirSpec {
        relative_subdir: "PreferencePanes",
        category: ExtensionCategory::PreferencePane,
        extensions: &["prefpane"],
        extension_point: Some("System Settings Pane"),
    },
    PluginDirSpec {
        relative_subdir: "Input Methods",
        category: ExtensionCategory::InputMethod,
        extensions: &["app", "component"],
        extension_point: Some("Input Method"),
    },
    PluginDirSpec {
        relative_subdir: "Screen Savers",
        category: ExtensionCategory::ScreenSaver,
        extensions: &["saver"],
        extension_point: Some("Screen Saver"),
    },
];

/// 定义用户资源库与系统资源库扫描根目录，支持测试按需注入隔离目录。
#[derive(Debug, Clone)]
pub struct ExtensionScanRoots {
    /// 用户主目录路径（通常为 `$HOME`）。
    pub home_dir: PathBuf,
    /// 用户资源库目录路径（通常为 `~/Library`）。
    pub user_library: PathBuf,
    /// 系统资源库目录路径（通常为 `/Library`）。
    pub system_library: PathBuf,
}

impl ExtensionScanRoots {
    /// 使用当前宿主机真实 `$HOME` 与 `/Library` 构造默认扫描根目录。
    pub fn default_macos() -> Self {
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/Users/unknown"));
        let user_library = home_dir.join("Library");
        Self {
            home_dir,
            user_library,
            system_library: PathBuf::from("/Library"),
        }
    }
}

/// 封装目录插件扫描产生的条目与告警集合。
#[derive(Debug, Default)]
pub struct PluginScanOutput {
    /// 已发现的插件条目列表。
    pub items: Vec<ExtensionItem>,
    /// 遍历受限目录时收集的非致命告警。
    pub warnings: Vec<String>,
}

/// 保存从插件包 `Info.plist` 读取的名称、标识与版本号。
#[derive(Default)]
struct BundlePlistMeta {
    display_name: Option<String>,
    bundle_id: Option<String>,
    version: Option<String>,
}

/// 扫描注入根目录下的 Spotlight、QuickLook、偏好面板、输入法与屏保插件。
pub fn scan_system_plugins_in_roots(roots: &ExtensionScanRoots) -> PluginScanOutput {
    scan_specs_in_roots(roots, SYSTEM_PLUGIN_SPECS)
}

/// 按给定目录规格列表同时扫描用户级与系统级资源库插件目录。
pub(crate) fn scan_specs_in_roots(
    roots: &ExtensionScanRoots,
    specs: &[PluginDirSpec],
) -> PluginScanOutput {
    let mut output = PluginScanOutput::default();
    for spec in specs {
        let user_dir = roots.user_library.join(spec.relative_subdir);
        scan_single_plugin_dir(
            &user_dir,
            &roots.user_library,
            ExtensionScope::User,
            spec,
            &mut output,
        );

        let system_dir = roots.system_library.join(spec.relative_subdir);
        scan_single_plugin_dir(
            &system_dir,
            &roots.system_library,
            ExtensionScope::System,
            spec,
            &mut output,
        );
    }
    output
}

/// 检查目录项扩展名是否命中允许的插件包后缀集合。
pub(crate) fn matches_plugin_extension(path: &Path, allowed: &[&str]) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    allowed.iter().any(|candidate| *candidate == lower)
}

/// 通过 POSIX `access(..., W_OK)` 校验当前有效用户是否真实拥有对目标路径的写权限。
pub(crate) fn is_path_writable(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

/// 扫描单个插件目录并将符合后缀条件的插件包转换为领域模型。
fn scan_single_plugin_dir(
    dir: &Path,
    library_root: &Path,
    default_scope: ExtensionScope,
    spec: &PluginDirSpec,
    output: &mut PluginScanOutput,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            output.warnings.push(format!(
                "无权读取插件目录 {}（需要完全磁盘访问权限）",
                dir.display()
            ));
            return;
        }
        Err(_) => return,
    };

    let matched_paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| matches_plugin_extension(path, spec.extensions))
        .collect();
    let built: Vec<ExtensionItem> = matched_paths
        .par_iter()
        .map(|path| build_bundle_plugin_item(path, dir, library_root, default_scope, spec))
        .collect();
    output.items.extend(built);
}

/// 构造单个传统或音频插件包的完整领域记录与安全保护属性。
fn build_bundle_plugin_item(
    path: &Path,
    parent_dir: &Path,
    library_root: &Path,
    default_scope: ExtensionScope,
    spec: &PluginDirSpec,
) -> ExtensionItem {
    let meta = read_bundle_plist_meta(path);
    let path_str = path.to_string_lossy().to_string();
    let name = meta
        .display_name
        .or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| path_str.clone());
    let size_bytes = calculate_path_size_bytes(path);
    let (scope, is_protected, can_remove, protection_reason) = evaluate_bundle_protection(
        path,
        parent_dir,
        library_root,
        spec.relative_subdir,
        default_scope,
        meta.bundle_id.as_deref(),
    );

    ExtensionItem {
        id: format!("{}:{path_str}", spec.category.id()),
        name,
        identifier: meta.bundle_id,
        category: spec.category,
        scope,
        path: path_str,
        host_app_name: None,
        host_bundle_id: None,
        browser_name: None,
        version: meta.version,
        size_bytes,
        is_enabled: true,
        can_toggle: false,
        can_remove,
        is_protected,
        protection_reason,
        extension_point: spec.extension_point.map(ToOwned::to_owned),
    }
}

/// 综合路径前缀、包标识、属主可写性与系统安全护栏评估插件保护状态与可移除性。
fn evaluate_bundle_protection(
    path: &Path,
    parent_dir: &Path,
    library_root: &Path,
    expected_subdir: &str,
    default_scope: ExtensionScope,
    bundle_id: Option<&str>,
) -> (ExtensionScope, bool, bool, Option<String>) {
    let is_apple_id = bundle_id.is_some_and(|id| id.to_ascii_lowercase().starts_with("com.apple."));
    let is_system_path = crate::pluginkit::is_system_protected_path(path);
    if is_apple_id || is_system_path {
        return (
            ExtensionScope::AppleBuiltIn,
            true,
            false,
            Some(APPLE_PLUGIN_PROTECTED_REASON.to_string()),
        );
    }

    if default_scope != ExtensionScope::User {
        return (
            ExtensionScope::System,
            true,
            false,
            Some(SYSTEM_PLUGIN_PROTECTED_REASON.to_string()),
        );
    }

    let guard = MacOsSafetyGuard;
    if guard.validate_removable(path).is_err() {
        return (
            ExtensionScope::User,
            true,
            false,
            Some(SAFETY_GUARD_BLOCKED_REASON.to_string()),
        );
    }

    if !is_user_owned_and_contained(path, parent_dir, library_root, expected_subdir) {
        return (
            ExtensionScope::User,
            true,
            false,
            Some(SAFETY_GUARD_BLOCKED_REASON.to_string()),
        );
    }

    (ExtensionScope::User, false, true, None)
}

/// 严格校验用户目录插件及其父目录均为非符号链接、非 root 属主、当前用户可写且未逃逸出预期目录。
fn is_user_owned_and_contained(
    path: &Path,
    parent_dir: &Path,
    user_library: &Path,
    expected_subdir: &str,
) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || meta.uid() == 0 {
        return false;
    }

    let Ok(parent_meta) = fs::symlink_metadata(parent_dir) else {
        return false;
    };
    if parent_meta.file_type().is_symlink()
        || !parent_meta.file_type().is_dir()
        || parent_meta.uid() == 0
    {
        return false;
    }

    if !is_path_writable(path) || !is_path_writable(parent_dir) {
        return false;
    }

    let (Ok(canon_lib), Ok(canon_parent), Ok(canon_target)) = (
        fs::canonicalize(user_library),
        fs::canonicalize(parent_dir),
        fs::canonicalize(path),
    ) else {
        return false;
    };

    canon_parent == canon_lib.join(expected_subdir)
        && canon_target.parent() == Some(canon_parent.as_path())
}

/// 从插件包的 `Contents/Info.plist` 或顶层 `Info.plist` 提取基础元数据。
fn read_bundle_plist_meta(bundle_path: &Path) -> BundlePlistMeta {
    let contents_plist = bundle_path.join("Contents/Info.plist");
    let direct_plist = bundle_path.join("Info.plist");
    let plist_path = if contents_plist.exists() {
        contents_plist
    } else if direct_plist.exists() {
        direct_plist
    } else {
        return BundlePlistMeta::default();
    };

    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&plist_path) else {
        return BundlePlistMeta::default();
    };

    BundlePlistMeta {
        display_name: plist_trimmed(&dict, "CFBundleDisplayName")
            .or_else(|| plist_trimmed(&dict, "CFBundleName")),
        bundle_id: plist_trimmed(&dict, "CFBundleIdentifier"),
        version: plist_trimmed(&dict, "CFBundleShortVersionString")
            .or_else(|| plist_trimmed(&dict, "CFBundleVersion")),
    }
}

/// 提取属性列表字典中的非空修剪字符串字段。
fn plist_trimmed(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
