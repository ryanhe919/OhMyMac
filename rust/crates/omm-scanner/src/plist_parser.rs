//! 提供 macOS 应用程序包信息清单与权限描述的元数据解析能力。

use std::fs;
use std::path::Path;

const APP_GROUPS_KEY: &str = "com.apple.security.application-groups"; // 应用共享容器组权限键名
const ARRAY_OPEN_TAG: &str = "<array>"; // 属性列表数组起始标签
const ARRAY_CLOSE_TAG: &str = "</array>"; // 属性列表数组结束标签
const STRING_OPEN_TAG: &str = "<string>"; // 属性列表字符串起始标签
const STRING_CLOSE_TAG: &str = "</string>"; // 属性列表字符串结束标签

/// 描述从应用程序包中解析出的完整元数据与特征标记。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppBundleMetadata {
    /// 应用展示名称。
    pub display_name: Option<String>,
    /// 应用包唯一标识符。
    pub bundle_id: Option<String>,
    /// 面向用户展示的版本号。
    pub version: Option<String>,
    /// 构建版本号。
    pub bundle_version: Option<String>,
    /// 主可执行文件名称。
    pub executable_name: Option<String>,
    /// Sparkle 更新源地址。
    pub sparkle_feed_url: Option<String>,
    /// Sparkle 更新校验公钥。
    pub sparkle_public_ed_key: Option<String>,
    /// 是否包含 Mac App Store 商店收据。
    pub is_app_store: bool,
    /// 声明的应用共享容器组标识列表。
    pub app_group_ids: Vec<String>,
}

/// 描述从应用程序包信息清单提取的基础标识与版本摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundlePlistInfo {
    /// 应用包唯一标识符。
    pub bundle_id: Option<String>,
    /// 应用展示版本号。
    pub short_version: Option<String>,
    /// 应用展示名称。
    pub display_name: Option<String>,
}

/// 解析应用程序包的信息清单、商店收据与内嵌权限配置。
pub fn parse_app_bundle_metadata(app_path: &Path) -> AppBundleMetadata {
    let mut meta = AppBundleMetadata {
        is_app_store: app_path.join("Contents/_MASReceipt/receipt").exists(),
        ..Default::default()
    };

    let info_plist = app_path.join("Contents/Info.plist");
    if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&info_plist) {
        populate_metadata_from_plist(&dict, &mut meta);
    }

    let provision = app_path.join("Contents/embedded.provisionprofile");
    if provision.exists() {
        for group in extract_app_groups_from_blob(&provision) {
            if !meta.app_group_ids.contains(&group) {
                meta.app_group_ids.push(group);
            }
        }
    }

    meta
}

/// 读取应用程序包的基础包标识、版本号与展示名称。
pub fn read_app_bundle_plist_info(app_bundle: &Path) -> Option<AppBundlePlistInfo> {
    let plist_path = app_bundle.join("Contents/Info.plist");
    let value = plist::Value::from_file(&plist_path).ok()?;
    let dict = value.as_dictionary()?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(ToOwned::to_owned);
    let short_version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleVersion").and_then(|v| v.as_string()))
        .map(ToOwned::to_owned);
    let display_name = dict
        .get("CFBundleDisplayName")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleName").and_then(|v| v.as_string()))
        .map(ToOwned::to_owned);

    Some(AppBundlePlistInfo {
        bundle_id,
        short_version,
        display_name,
    })
}

/// 从信息清单字典中提取并填充应用元数据字段。
fn populate_metadata_from_plist(dict: &plist::Dictionary, meta: &mut AppBundleMetadata) {
    meta.display_name = plist_trimmed_string(dict, "CFBundleDisplayName")
        .or_else(|| plist_trimmed_string(dict, "CFBundleName"));
    meta.bundle_id = plist_trimmed_string(dict, "CFBundleIdentifier");
    meta.bundle_version = plist_trimmed_string(dict, "CFBundleVersion");
    meta.version = plist_trimmed_string(dict, "CFBundleShortVersionString")
        .or_else(|| meta.bundle_version.clone());
    meta.executable_name = plist_trimmed_string(dict, "CFBundleExecutable");
    meta.sparkle_feed_url = plist_trimmed_string(dict, "SUFeedURL");
    meta.sparkle_public_ed_key = plist_trimmed_string(dict, "SUPublicEDKey");

    if let Some(plist::Value::Array(groups)) = dict.get(APP_GROUPS_KEY) {
        for group in groups {
            if let Some(s) = group.as_string()
                && !s.trim().is_empty()
            {
                meta.app_group_ids.push(s.trim().to_string());
            }
        }
    }
}

/// 读取属性列表字典中指定键的非空修剪字符串值。
fn plist_trimmed_string(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// 从嵌入的描述文件数据块中提取应用共享容器组标识列表。
fn extract_app_groups_from_blob(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let Some(idx) = text.find(APP_GROUPS_KEY) else {
        return Vec::new();
    };
    let slice = &text[idx..];
    let Some(arr_start) = slice.find(ARRAY_OPEN_TAG) else {
        return Vec::new();
    };
    let Some(arr_end) = slice[arr_start..].find(ARRAY_CLOSE_TAG) else {
        return Vec::new();
    };
    let mut rest = &slice[arr_start..arr_start + arr_end];
    let mut groups = Vec::new();
    while let Some(s_start) = rest.find(STRING_OPEN_TAG) {
        let after = &rest[s_start + STRING_OPEN_TAG.len()..];
        let Some(s_end) = after.find(STRING_CLOSE_TAG) else {
            break;
        };
        let value = after[..s_end].trim();
        if !value.is_empty() {
            groups.push(value.to_string());
        }
        rest = &after[s_end + STRING_CLOSE_TAG.len()..];
    }
    groups
}
