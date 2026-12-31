//! 解析 macOS PlugInKit 应用扩展与小组件注册表并识别宿主应用及 Safari 扩展。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use omm_domain::{ExtensionCategory, ExtensionItem, ExtensionScope};
use omm_scanner::{calculate_path_size_bytes, read_app_bundle_plist_info};
use rayon::prelude::*;

#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use omm_scanner::run_command_output_async;

#[cfg(target_os = "macos")]
const PLUGINKIT_BIN: &str = "/usr/bin/pluginkit"; // macOS 系统 PlugInKit 命令行工具绝对路径
#[cfg(target_os = "macos")]
const PLUGINKIT_TIMEOUT_SECS: u64 = 15; // 查询 PlugInKit 扩展清单的单次超时秒数

const SAFARI_EXTENSION_POINTS: &[&str] = &[
    // 归入浏览器扩展分类的 Safari 扩展挂载点标识列表
    "com.apple.safari.web-extension",
    "com.apple.safari.extension",
    "com.apple.safari.content-blocker",
];
const OPT_IN_EXTENSION_POINTS: &[&str] = &[
    // 需用户显式启用（PlugInKit 选举位为 '+' 或 '!'）方生效的 macOS 扩展挂载点列表
    "com.apple.safari.web-extension",
    "com.apple.safari.extension",
    "com.apple.safari.content-blocker",
    "com.apple.share-services",
    "com.apple.ui-services",
    "com.apple.findersync",
    "com.apple.photo-editing",
    "com.apple.photo-project",
    "com.apple.quicklook.preview",
    "com.apple.quicklook.thumbnail",
    "com.apple.fileprovider-nonui",
    "com.apple.services",
];
const APPLE_BUILT_IN_REASON: &str = "macOS 系统内置 Apple 扩展，默认只读保护"; // 系统内置扩展只读保护说明
const APPEX_HOST_BOUND_REASON: &str =
    "应用扩展嵌入于宿主应用程序包内，请通过停用开关或卸载宿主应用管理"; // 嵌入宿主应用包扩展的移除限制说明

/// 保存单行 PlugInKit 输出解析后的基础字段。
struct RawPluginkitRow {
    election: char,
    identifier: String,
    version: Option<String>,
    path: String,
}

/// 保存从扩展包信息清单中提取的展示名称与扩展挂载点。
#[derive(Default)]
struct AppexPlistMeta {
    display_name: Option<String>,
    extension_point: Option<String>,
}

/// 描述 PlugInKit 扫描产出的扩展条目与告警集合。
#[derive(Debug, Default)]
pub struct PluginkitScanOutput {
    /// 已解析的应用扩展、小组件与 Safari 扩展列表。
    pub items: Vec<ExtensionItem>,
    /// 执行 PlugInKit 过程中产生的非致命告警。
    pub warnings: Vec<String>,
}

/// 在 macOS 上异步调用 PlugInKit 查询已注册扩展并解析为结构化领域条目。
#[cfg(target_os = "macos")]
pub async fn scan_pluginkit_extensions(home_dir: Option<&Path>) -> PluginkitScanOutput {
    let output = match run_command_output_async(
        Path::new(PLUGINKIT_BIN),
        &["-m", "-v", "-D"],
        Duration::from_secs(PLUGINKIT_TIMEOUT_SECS),
    )
    .await
    {
        Ok(out) => out,
        Err(err) => {
            return PluginkitScanOutput {
                items: Vec::new(),
                warnings: vec![format!("PlugInKit 扫描失败：{err}")],
            };
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let status_ok = output.status.success();
    let home_owned = home_dir.map(Path::to_path_buf);

    let items = tokio::task::spawn_blocking(move || {
        parse_pluginkit_output_with_home(&stdout, home_owned.as_deref())
    })
    .await
    .unwrap_or_default();

    let mut warnings = Vec::new();
    if !stderr.is_empty() && (items.is_empty() || !status_ok) {
        warnings.push(format!("PlugInKit 诊断告警：{stderr}"));
    }
    PluginkitScanOutput { items, warnings }
}

/// 非 macOS 平台上的 PlugInKit 扫描空桩实现以保持跨平台编译零告警。
#[cfg(not(target_os = "macos"))]
pub async fn scan_pluginkit_extensions(_home_dir: Option<&Path>) -> PluginkitScanOutput {
    PluginkitScanOutput::default()
}

/// 使用默认当前用户主目录解析 PlugInKit 原始标准输出文本。
pub fn parse_pluginkit_output(stdout: &str) -> Vec<ExtensionItem> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    parse_pluginkit_output_with_home(stdout, home.as_deref())
}

/// 缓存宿主 `.app` 应用包的名称与 Bundle ID 避免同一宿主下数十个 `.appex` 重复解析 Info.plist。
type HostAppInfoCache = Mutex<HashMap<PathBuf, (Option<String>, Option<String>)>>;

/// 使用可注入用户主目录解析 PlugInKit 输出文本并并行提取包元信息与磁盘大小。
pub fn parse_pluginkit_output_with_home(
    stdout: &str,
    home_dir: Option<&Path>,
) -> Vec<ExtensionItem> {
    let mut rows = Vec::new();
    let mut seen = HashSet::new();

    for line in stdout.lines() {
        let Some(row) = parse_pluginkit_line(line) else {
            continue;
        };
        let dedup_key = format!(
            "{}::{}",
            row.identifier.to_ascii_lowercase(),
            row.path.to_ascii_lowercase()
        );
        if !seen.insert(dedup_key) {
            continue;
        }
        rows.push(row);
    }

    let host_cache: HostAppInfoCache = Mutex::new(HashMap::new());
    rows.into_par_iter()
        .map(|row| build_pluginkit_item(row, home_dir, &host_cache))
        .collect()
}

/// 解析单行 `pluginkit -m -v -D` 文本输出并跳过汇总与空行。
fn parse_pluginkit_line(line: &str) -> Option<RawPluginkitRow> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('(') {
        return None;
    }

    let columns: Vec<&str> = line.split('\t').collect();
    if columns.len() < 2 {
        return None;
    }

    let path = columns.last()?.trim();
    if path.is_empty() || !path.starts_with('/') {
        return None;
    }

    let (election, id_ver) = parse_pluginkit_col0(columns[0])?;
    let (identifier, version) = split_identifier_and_version(id_ver)?;
    if identifier.is_empty() {
        return None;
    }

    Some(RawPluginkitRow {
        election,
        identifier,
        version,
        path: path.to_string(),
    })
}

/// 在裁剪空白前按 Apple PlugInKit 固定 5 字节标志位格式拆解首列状态与标识版本段。
fn parse_pluginkit_col0(raw_col0: &str) -> Option<(char, &str)> {
    let bytes = raw_col0.as_bytes();
    if bytes.len() > 5
        && matches!(bytes[0], b' ' | b'+' | b'-' | b'!' | b'?' | b'=')
        && matches!(bytes[1], b' ' | b'M' | b'D' | b'H')
        && matches!(bytes[2], b' ' | b'D' | b'H')
        && matches!(bytes[3], b' ' | b'.' | b'F')
        && bytes[4] == b' '
    {
        let rest = raw_col0[5..].trim();
        return (!rest.is_empty()).then_some((bytes[0] as char, rest));
    }

    let election = raw_col0
        .chars()
        .next()
        .filter(|ch| matches!(ch, '+' | '-' | '!' | '?' | '='))
        .unwrap_or(' ');
    let rest = strip_election_prefix(raw_col0.trim());
    (!rest.is_empty()).then_some((election, rest))
}

/// 去除首列开头的 PlugInKit 启用状态符号前缀并修剪空白。
fn strip_election_prefix(raw: &str) -> &str {
    let mut rest = raw.trim_start();
    while let Some(first) = rest.chars().next() {
        if matches!(first, '+' | '-' | '!' | '?' | '=') {
            rest = rest[first.len_utf8()..].trim_start();
        } else {
            break;
        }
    }
    rest
}

/// 拆分形如 `com.vendor.ext(1.2.0)` 或 `com.vendor.ext((null))` 的标识与版本字段。
fn split_identifier_and_version(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with("((null))") {
        let id = trimmed.trim_end_matches("((null))").trim();
        return (!id.is_empty()).then(|| (id.to_string(), None));
    }
    if let Some(open_idx) = trimmed.rfind('(')
        && trimmed.ends_with(')')
    {
        let id = trimmed[..open_idx].trim();
        let ver_raw = trimmed[open_idx + 1..trimmed.len() - 1].trim();
        if id.is_empty() {
            return None;
        }
        let version = (!ver_raw.is_empty() && !ver_raw.eq_ignore_ascii_case("null"))
            .then(|| ver_raw.to_string());
        return Some((id.to_string(), version));
    }
    Some((trimmed.to_string(), None))
}

/// 根据单行 PlugInKit 记录结合磁盘清单元信息构造完整扩展领域模型。
fn build_pluginkit_item(
    row: RawPluginkitRow,
    home_dir: Option<&Path>,
    host_cache: &HostAppInfoCache,
) -> ExtensionItem {
    let path_buf = PathBuf::from(&row.path);
    let appex_meta = read_appex_plist_meta(&path_buf);
    let (host_app_name, host_bundle_id) = extract_host_app_info(&path_buf, host_cache);
    let is_apple = is_apple_protected(&row.identifier, &path_buf);
    let scope = classify_pluginkit_scope(&path_buf, home_dir, is_apple);
    let is_safari = appex_meta
        .extension_point
        .as_deref()
        .is_some_and(is_safari_extension_point);

    let category = if is_safari {
        ExtensionCategory::BrowserExtension
    } else {
        ExtensionCategory::AppExtensionAndWidget
    };
    let browser_name = is_safari.then(|| "Safari".to_string());
    let name = appex_meta
        .display_name
        .or_else(|| {
            path_buf
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| fallback_name_from_identifier(&row.identifier));
    let size_bytes = if path_buf.exists() {
        calculate_path_size_bytes(&path_buf)
    } else {
        0
    };
    let is_enabled = resolve_pluginkit_enabled(row.election, appex_meta.extension_point.as_deref());
    let protection_reason = if is_apple {
        Some(APPLE_BUILT_IN_REASON.to_string())
    } else {
        Some(APPEX_HOST_BOUND_REASON.to_string())
    };
    let prefix = if is_safari { "safari" } else { "pluginkit" };

    ExtensionItem {
        id: format!("{prefix}:{}:{}", row.identifier, row.path),
        name,
        identifier: Some(row.identifier),
        category,
        scope,
        path: row.path,
        host_app_name,
        host_bundle_id,
        browser_name,
        version: row.version,
        size_bytes,
        is_enabled,
        can_toggle: !is_apple,
        can_remove: false,
        is_protected: is_apple,
        protection_reason,
        extension_point: appex_meta.extension_point,
    }
}

/// 根据 PlugInKit 选举标志位与扩展挂载点特性准确判定扩展当前是否启用。
fn resolve_pluginkit_enabled(election: char, extension_point: Option<&str>) -> bool {
    match election {
        '+' | '!' => true,
        '-' | '=' | '?' => false,
        _ => !extension_point.is_some_and(is_opt_in_extension_point),
    }
}

/// 判断扩展挂载点是否属于必须经用户显式勾选方才启用的扩展类型。
fn is_opt_in_extension_point(point: &str) -> bool {
    let lower = point.trim().to_ascii_lowercase();
    OPT_IN_EXTENSION_POINTS.contains(&lower.as_str())
}

/// 读取 `.appex` 扩展包的信息清单以获取展示名称和扩展挂载点标识。
fn read_appex_plist_meta(appex_path: &Path) -> AppexPlistMeta {
    let contents_plist = appex_path.join("Contents/Info.plist");
    let direct_plist = appex_path.join("Info.plist");
    let plist_path = if contents_plist.exists() {
        contents_plist
    } else if direct_plist.exists() {
        direct_plist
    } else {
        return AppexPlistMeta::default();
    };

    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&plist_path) else {
        return AppexPlistMeta::default();
    };
    let display_name =
        plist_string(&dict, "CFBundleDisplayName").or_else(|| plist_string(&dict, "CFBundleName"));
    let extension_point = dict
        .get("NSExtension")
        .and_then(plist::Value::as_dictionary)
        .and_then(|ns| plist_string(ns, "NSExtensionPointIdentifier"))
        .or_else(|| {
            dict.get("EXAppExtensionAttributes")
                .and_then(plist::Value::as_dictionary)
                .and_then(|ex| plist_string(ex, "EXExtensionPointIdentifier"))
        });

    AppexPlistMeta {
        display_name,
        extension_point,
    }
}

/// 从属性列表字典读取非空修剪字符串键值。
fn plist_string(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

/// 沿扩展包父目录向上定位最近的宿主 `.app` 应用名称与包标识，并借助并发缓存复用解析结果。
fn extract_host_app_info(
    appex_path: &Path,
    host_cache: &HostAppInfoCache,
) -> (Option<String>, Option<String>) {
    for ancestor in appex_path.ancestors().skip(1) {
        let is_app = ancestor
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
        if !is_app {
            continue;
        }
        if let Some(cached) = host_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(ancestor)
            .cloned()
        {
            return cached;
        }
        let resolved = if let Some(info) = read_app_bundle_plist_info(ancestor) {
            let name = info.display_name.or_else(|| {
                ancestor
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(ToOwned::to_owned)
            });
            (name, info.bundle_id)
        } else {
            let fallback_name = ancestor
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned);
            (fallback_name, None)
        };
        host_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(ancestor.to_path_buf(), resolved.clone());
        return resolved;
    }
    (None, None)
}

/// 判断扩展标识或路径是否归属于 Apple 或系统只读保护范围。
pub(crate) fn is_apple_protected(identifier: &str, path: &Path) -> bool {
    let id_lower = identifier.to_ascii_lowercase();
    if id_lower.starts_with("com.apple.") {
        return true;
    }
    is_system_protected_path(path)
}

/// 判断给定路径或其规范化符号链接目标是否落入 macOS 系统只读区域。
pub(crate) fn is_system_protected_path(path: &Path) -> bool {
    if is_system_prefix_str(&path.to_string_lossy()) {
        return true;
    }
    if let Ok(canonical) = std::fs::canonicalize(path)
        && is_system_prefix_str(&canonical.to_string_lossy())
    {
        return true;
    }
    false
}

/// 检查路径字符串是否命中系统卷或 Apple 内置目录前缀。
fn is_system_prefix_str(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("/system/")
        || lower == "/system"
        || lower.starts_with("/library/apple/")
        || lower.starts_with("/usr/")
        || lower.starts_with("/private/var/db/")
}

/// 判断扩展挂载点是否属于 Safari 浏览器扩展家族。
fn is_safari_extension_point(point: &str) -> bool {
    let lower = point.trim().to_ascii_lowercase();
    SAFARI_EXTENSION_POINTS.contains(&lower.as_str())
}

/// 根据路径与是否属于系统内置判定 PlugInKit 扩展作用域。
fn classify_pluginkit_scope(
    path: &Path,
    home_dir: Option<&Path>,
    is_apple: bool,
) -> ExtensionScope {
    if is_apple {
        return ExtensionScope::AppleBuiltIn;
    }
    if let Some(home) = home_dir
        && path.starts_with(home)
    {
        return ExtensionScope::User;
    }
    ExtensionScope::System
}

/// 当扩展缺少展示名称和文件名时从包标识末段提取可读名称。
fn fallback_name_from_identifier(identifier: &str) -> String {
    identifier
        .rsplit('.')
        .next()
        .filter(|seg| !seg.is_empty())
        .unwrap_or(identifier)
        .to_string()
}
