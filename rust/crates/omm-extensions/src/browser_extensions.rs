//! 解析 Chrome、Edge、Arc 与 Firefox 浏览器已安装扩展清单与本地化名称。

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use omm_domain::{ExtensionCategory, ExtensionItem, ExtensionScope, compare_versions};
use omm_scanner::calculate_path_size_bytes;
use rayon::prelude::*;
use serde_json::Value;

const BROWSER_MANAGED_REASON: &str =
    "浏览器扩展由浏览器配置托管，请在对应浏览器扩展页卸载或在访达中定位"; // 浏览器托管扩展禁止直接文件删除的提示语
const PREFERRED_LOCALES: &[&str] = &["zh_CN", "zh_Hans", "en", "en_US"]; // 解析 Chromium 多语言扩展名时的优先语言目录顺序
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF]; // 部分扩展 JSON 清单头部可能携带的 UTF-8 字节序标记
const FIREFOX_BUILTIN_LOCATIONS: &[&str] = &[
    // Firefox 内置与系统级预装附加组件来源位置列表
    "app-builtin",
    "app-builtin-addons",
    "app-system-defaults",
    "app-system-addons",
];

/// 描述单个 Chromium 系浏览器的展示名称、唯一前缀与配置目录相对路径。
struct ChromiumBrowserSpec {
    browser_name: &'static str,
    slug: &'static str,
    relative_user_data: &'static str,
}

const CHROMIUM_BROWSERS: &[ChromiumBrowserSpec] = &[
    // 支持清单解析的 Chromium 系浏览器配置目录映射表
    ChromiumBrowserSpec {
        browser_name: "Google Chrome",
        slug: "chrome",
        relative_user_data: "Library/Application Support/Google/Chrome",
    },
    ChromiumBrowserSpec {
        browser_name: "Microsoft Edge",
        slug: "edge",
        relative_user_data: "Library/Application Support/Microsoft Edge",
    },
    ChromiumBrowserSpec {
        browser_name: "Arc",
        slug: "arc",
        relative_user_data: "Library/Application Support/Arc/User Data",
    },
    ChromiumBrowserSpec {
        browser_name: "Brave Browser",
        slug: "brave",
        relative_user_data: "Library/Application Support/BraveSoftware/Brave-Browser",
    },
];

/// 封装浏览器扩展清单解析结果与权限受限告警。
#[derive(Debug, Default)]
pub struct BrowserScanOutput {
    /// 已发现的 Chromium 与 Firefox 浏览器扩展列表。
    pub items: Vec<ExtensionItem>,
    /// 访问受限浏览器配置目录时收集的非致命告警。
    pub warnings: Vec<String>,
}

/// 扫描指定用户主目录下的 Chrome、Edge、Arc 与 Firefox 已安装浏览器扩展。
pub fn scan_browser_extensions_in_home(home_dir: &Path) -> BrowserScanOutput {
    let mut output = BrowserScanOutput::default();
    for spec in CHROMIUM_BROWSERS {
        scan_chromium_browser(home_dir, spec, &mut output);
    }
    scan_firefox_profiles(home_dir, &mut output);
    output
}

/// 扫描单个 Chromium 系浏览器的全部用户配置文件扩展目录。
fn scan_chromium_browser(
    home_dir: &Path,
    spec: &ChromiumBrowserSpec,
    output: &mut BrowserScanOutput,
) {
    let user_data_dir = home_dir.join(spec.relative_user_data);
    let entries = match fs::read_dir(&user_data_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            output.warnings.push(format!(
                "无权访问 {} 配置目录 {}（需要完全磁盘访问权限）",
                spec.browser_name,
                user_data_dir.display()
            ));
            return;
        }
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let profile_path = entry.path();
        if !profile_path.is_dir() {
            continue;
        }
        let Some(profile_name) = profile_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_chromium_profile_dir(profile_name) {
            continue;
        }
        scan_chromium_profile_extensions(&profile_path, profile_name, spec, output);
    }
}

/// 判断目录名是否为 Chromium 默认或编号用户配置文件目录。
fn is_chromium_profile_dir(name: &str) -> bool {
    name == "Default" || name.starts_with("Profile ")
}

/// 扫描单个 Chromium 配置文件的 `Extensions` 子目录并提取各扩展最新版本清单。
fn scan_chromium_profile_extensions(
    profile_path: &Path,
    profile_name: &str,
    spec: &ChromiumBrowserSpec,
    output: &mut BrowserScanOutput,
) {
    let extensions_dir = profile_path.join("Extensions");
    let entries = match fs::read_dir(&extensions_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            output.warnings.push(format!(
                "无权读取 {} 扩展目录 {}（需要完全磁盘访问权限）",
                spec.browser_name,
                extensions_dir.display()
            ));
            return;
        }
        Err(_) => return,
    };

    let candidates: Vec<(PathBuf, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let ext_dir = entry.path();
            if !ext_dir.is_dir() {
                return None;
            }
            let ext_id = ext_dir.file_name()?.to_str()?.to_string();
            if ext_id.eq_ignore_ascii_case("Temp") || ext_id.starts_with('.') {
                return None;
            }
            Some((ext_dir, ext_id))
        })
        .collect();

    let items: Vec<ExtensionItem> = candidates
        .par_iter()
        .filter_map(|(ext_dir, ext_id)| {
            parse_chromium_extension_dir(ext_dir, ext_id, profile_name, spec)
        })
        .collect();
    output.items.extend(items);
}

/// 解析单个 Chromium 扩展目录下的最新版本 `manifest.json` 及 `_locales` 名称。
fn parse_chromium_extension_dir(
    ext_dir: &Path,
    ext_id: &str,
    profile_name: &str,
    spec: &ChromiumBrowserSpec,
) -> Option<ExtensionItem> {
    let version_dir = pick_latest_version_dir(ext_dir)?;
    let manifest_path = version_dir.join("manifest.json");
    let raw_bytes = fs::read(&manifest_path).ok()?;
    let json: Value = serde_json::from_slice(strip_utf8_bom(&raw_bytes)).ok()?;

    let raw_name = json
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ext_id);
    let default_locale = json
        .get("default_locale")
        .and_then(Value::as_str)
        .map(str::trim);
    let resolved_name = resolve_chromium_i18n_name(&version_dir, raw_name, default_locale);
    let version = json
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            version_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        });
    let size_bytes = calculate_path_size_bytes(ext_dir);

    Some(ExtensionItem {
        id: format!("browser:{}:{profile_name}:{ext_id}", spec.slug),
        name: resolved_name,
        identifier: Some(ext_id.to_string()),
        category: ExtensionCategory::BrowserExtension,
        scope: ExtensionScope::User,
        path: ext_dir.to_string_lossy().to_string(),
        host_app_name: Some(spec.browser_name.to_string()),
        host_bundle_id: None,
        browser_name: Some(spec.browser_name.to_string()),
        version,
        size_bytes,
        is_enabled: true,
        can_toggle: false,
        can_remove: false,
        is_protected: false,
        protection_reason: Some(BROWSER_MANAGED_REASON.to_string()),
        extension_point: Some(format!("Chromium ({profile_name})")),
    })
}

/// 在扩展版本子目录中按语义版本号挑选最新的有效清单目录。
fn pick_latest_version_dir(ext_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(ext_dir).ok()?;
    let mut best: Option<(String, PathBuf)> = None;
    for entry in entries.flatten() {
        let candidate = entry.path();
        if !candidate.is_dir() || !candidate.join("manifest.json").is_file() {
            continue;
        }
        let Some(ver_name) = candidate.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some((current_ver, _)) => {
                compare_versions(ver_name, current_ver) == std::cmp::Ordering::Greater
            }
        };
        if replace {
            best = Some((ver_name.to_string(), candidate));
        }
    }
    best.map(|(_, path)| path)
}

/// 解析 Chromium 扩展清单中的 `__MSG_<key>__` 国际化占位符名称。
fn resolve_chromium_i18n_name(
    version_dir: &Path,
    raw_name: &str,
    default_locale: Option<&str>,
) -> String {
    let Some(stripped) = raw_name
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return raw_name.to_string();
    };
    if stripped.is_empty() {
        return raw_name.to_string();
    }

    let mut candidates: Vec<&str> = Vec::with_capacity(PREFERRED_LOCALES.len() + 1);
    for locale in PREFERRED_LOCALES {
        candidates.push(locale);
    }
    if let Some(def) = default_locale
        && is_safe_locale_name(def)
        && !candidates.contains(&def)
    {
        candidates.push(def);
    }

    for locale in candidates {
        let messages_path = version_dir
            .join("_locales")
            .join(locale)
            .join("messages.json");
        if let Some(msg) = read_locale_message(&messages_path, stripped) {
            return msg;
        }
    }
    raw_name.to_string()
}

/// 从单个 `_locales/<lang>/messages.json` 中忽略大小写查找指定消息键文本。
fn read_locale_message(messages_path: &Path, target_key: &str) -> Option<String> {
    let bytes = fs::read(messages_path).ok()?;
    let json: Value = serde_json::from_slice(strip_utf8_bom(&bytes)).ok()?;
    let map = json.as_object()?;
    for (key, value) in map {
        if !key.eq_ignore_ascii_case(target_key) {
            continue;
        }
        let text = value
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        return Some(text.to_string());
    }
    None
}

/// 剥离扩展 JSON 清单头部可能存在的 UTF-8 BOM 字节前缀。
fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes)
}

/// 校验 Chromium `default_locale` 名称不含路径分隔符、遍历段或空字节。
fn is_safe_locale_name(locale: &str) -> bool {
    !locale.is_empty()
        && locale != "."
        && !locale.contains("..")
        && !locale.contains('/')
        && !locale.contains('\\')
        && !locale.contains('\0')
}

/// 扫描 Firefox 各配置文件目录下的 `extensions.json` 并提取用户安装的附加组件。
fn scan_firefox_profiles(home_dir: &Path, output: &mut BrowserScanOutput) {
    let profiles_dir = home_dir.join("Library/Application Support/Firefox/Profiles");
    let entries = match fs::read_dir(&profiles_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            output.warnings.push(format!(
                "无权访问 Firefox 配置目录 {}（需要完全磁盘访问权限）",
                profiles_dir.display()
            ));
            return;
        }
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let profile_path = entry.path();
        if !profile_path.is_dir() {
            continue;
        }
        let ext_json = profile_path.join("extensions.json");
        parse_firefox_extensions_json(&profile_path, &ext_json, output);
    }
}

/// 解析单个 Firefox `extensions.json` 文件并将非内置用户扩展写入结果集。
fn parse_firefox_extensions_json(
    profile_path: &Path,
    ext_json_path: &Path,
    output: &mut BrowserScanOutput,
) {
    let raw = match fs::read(ext_json_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            output.warnings.push(format!(
                "无权读取 Firefox 扩展清单 {}（需要完全磁盘访问权限）",
                ext_json_path.display()
            ));
            return;
        }
        Err(_) => return,
    };
    let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
        return;
    };
    let Some(addons) = parsed.get("addons").and_then(Value::as_array) else {
        return;
    };
    let profile_name = profile_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("default");

    for addon in addons {
        if let Some(item) = parse_firefox_addon(addon, profile_path, profile_name, ext_json_path) {
            output.items.push(item);
        }
    }
}

/// 将单个 Firefox 附加组件 JSON 对象转换为用户浏览器扩展领域条目。
fn parse_firefox_addon(
    addon: &Value,
    profile_path: &Path,
    profile_name: &str,
    ext_json_path: &Path,
) -> Option<ExtensionItem> {
    let addon_type = addon
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if addon_type != "extension" {
        return None;
    }
    let location = addon
        .get("location")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let hidden = addon
        .get("hidden")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if hidden || FIREFOX_BUILTIN_LOCATIONS.contains(&location) {
        return None;
    }
    let addon_id = addon
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let name = addon
        .get("defaultLocale")
        .and_then(|loc| loc.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(addon_id)
        .to_string();
    let version = addon
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let is_enabled = addon.get("active").and_then(Value::as_bool).unwrap_or(true);
    let resolved_path = resolve_firefox_addon_path(addon, profile_path, addon_id, ext_json_path);
    let size_bytes = if resolved_path.exists() && resolved_path != ext_json_path {
        calculate_path_size_bytes(&resolved_path)
    } else {
        0
    };

    Some(ExtensionItem {
        id: format!("browser:firefox:{profile_name}:{addon_id}"),
        name,
        identifier: Some(addon_id.to_string()),
        category: ExtensionCategory::BrowserExtension,
        scope: ExtensionScope::User,
        path: resolved_path.to_string_lossy().to_string(),
        host_app_name: Some("Firefox".to_string()),
        host_bundle_id: None,
        browser_name: Some("Firefox".to_string()),
        version,
        size_bytes,
        is_enabled,
        can_toggle: false,
        can_remove: false,
        is_protected: false,
        protection_reason: Some(BROWSER_MANAGED_REASON.to_string()),
        extension_point: Some(format!("Firefox ({profile_name})")),
    })
}

/// 确定 Firefox 扩展对应的本地 `.xpi` 包路径或回退清单路径。
fn resolve_firefox_addon_path(
    addon: &Value,
    profile_path: &Path,
    addon_id: &str,
    ext_json_path: &Path,
) -> PathBuf {
    if let Some(raw_path) = addon
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(raw_path);
    }
    let xpi = profile_path
        .join("extensions")
        .join(format!("{addon_id}.xpi"));
    if xpi.exists() {
        xpi
    } else {
        ext_json_path.to_path_buf()
    }
}
