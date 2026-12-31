//! 提供 macOS 应用程序包信息清单与权限描述的元数据解析能力。

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const APP_GROUPS_KEY: &str = "com.apple.security.application-groups"; // 应用共享容器组权限键名
const ARRAY_OPEN_TAG: &str = "<array>"; // 属性列表数组起始标签
const ARRAY_CLOSE_TAG: &str = "</array>"; // 属性列表数组结束标签
const STRING_OPEN_TAG: &str = "<string>"; // 属性列表字符串起始标签
const STRING_CLOSE_TAG: &str = "</string>"; // 属性列表字符串结束标签
const MACHO_MAGIC_64: u32 = 0xFEED_FACF; // 64 位小端 Mach-O 文件头魔数
const MACHO_MAGIC_32: u32 = 0xFEED_FACE; // 32 位小端 Mach-O 文件头魔数
const FAT_MAGIC_32: u32 = 0xCAFE_BABE; // 32 位胖二进制文件头魔数
const FAT_MAGIC_64: u32 = 0xCAFE_BABF; // 64 位胖二进制文件头魔数
const LC_CODE_SIGNATURE: u32 = 0x1D; // Mach-O 内嵌代码签名加载命令标识
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0; // 代码签名 SuperBlob 魔数
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171; // 内嵌 XML 权限声明块魔数
const CSSLOT_ENTITLEMENTS: u32 = 5; // 代码签名权限声明槽位索引
const MAX_CODE_SIG_BYTES: usize = 512 * 1024; // 内嵌代码签名块最大读取字节上限
const MAX_LOAD_CMDS_BYTES: usize = 64 * 1024; // Mach-O 加载命令区最大读取字节上限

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

/// 描述从应用程序包信息清单提取的基础标识、主程序名与版本摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundlePlistInfo {
    /// 应用包唯一标识符。
    pub bundle_id: Option<String>,
    /// 应用展示版本号。
    pub short_version: Option<String>,
    /// 应用展示名称。
    pub display_name: Option<String>,
    /// 应用主可执行文件名称（`CFBundleExecutable`）。
    pub executable_name: Option<String>,
}

/// 解析应用程序包的内容根目录（兼容标准 `Contents/` 与 Apple Silicon iOS `WrappedBundle` 结构）。
pub(crate) fn resolve_app_content_root(app_path: &Path) -> Option<(PathBuf, bool)> {
    let contents = app_path.join("Contents");
    if contents.join("Info.plist").is_file() {
        return Some((contents, false));
    }
    let wrapper_dir = app_path.join("Wrapper");
    let wrapped_link = app_path.join("WrappedBundle");
    if wrapped_link.exists()
        && let (Ok(wrapper_canon), Ok(target_canon)) = (
            fs::canonicalize(&wrapper_dir),
            fs::canonicalize(&wrapped_link),
        )
        && target_canon.starts_with(&wrapper_canon)
        && target_canon.join("Info.plist").is_file()
    {
        return Some((target_canon, true));
    }
    if wrapper_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&wrapper_dir)
    {
        for entry in entries.flatten() {
            let child = entry.path();
            if child.extension().and_then(|e| e.to_str()) == Some("app")
                && child.join("Info.plist").is_file()
            {
                return Some((child, true));
            }
        }
    }
    None
}

/// 解析应用程序包的信息清单、商店收据与内嵌权限配置（含 Mach-O 代码签名权限与 iOS 包装包）。
pub fn parse_app_bundle_metadata(app_path: &Path) -> AppBundleMetadata {
    let resolved = resolve_app_content_root(app_path);
    let is_wrapped = resolved.as_ref().is_some_and(|(_, wrapped)| *wrapped);
    let content_root = resolved
        .map(|(dir, _)| dir)
        .unwrap_or_else(|| app_path.join("Contents"));

    let is_app_store = app_path.join("Contents/_MASReceipt/receipt").exists()
        || app_path.join("Wrapper/_MASReceipt/receipt").exists()
        || content_root.join("_MASReceipt/receipt").exists();

    let mut meta = AppBundleMetadata {
        is_app_store,
        ..Default::default()
    };

    let info_plist = content_root.join("Info.plist");
    if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&info_plist) {
        populate_metadata_from_plist(&dict, &mut meta);
    }

    let provision = content_root.join("embedded.provisionprofile");
    if provision.exists() {
        append_unique_groups(
            &mut meta.app_group_ids,
            extract_app_groups_from_blob(&provision),
        );
    }

    if let Some(ref exec_name) = meta.executable_name {
        let exec_path = if is_wrapped {
            content_root.join(exec_name)
        } else {
            content_root.join("MacOS").join(exec_name)
        };
        if exec_path.is_file() {
            append_unique_groups(
                &mut meta.app_group_ids,
                extract_app_groups_from_macho(&exec_path),
            );
        }
    }

    meta
}

/// 读取应用程序包的基础包标识、版本号与展示名称（兼容 iOS `WrappedBundle`）。
pub fn read_app_bundle_plist_info(app_bundle: &Path) -> Option<AppBundlePlistInfo> {
    let plist_path = resolve_app_content_root(app_bundle)
        .map(|(root, _)| root.join("Info.plist"))
        .unwrap_or_else(|| app_bundle.join("Contents/Info.plist"));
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
    let executable_name = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Some(AppBundlePlistInfo {
        bundle_id,
        short_version,
        display_name,
        executable_name,
    })
}

/// 将新解析出的 App Group 标识去重追加到目标集合中。
fn append_unique_groups(target: &mut Vec<String>, incoming: Vec<String>) {
    for group in incoming {
        if !target.contains(&group) {
            target.push(group);
        }
    }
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
    extract_app_groups_from_xml_text(&String::from_utf8_lossy(&bytes))
}

/// 从 XML 权限文本中解析 `com.apple.security.application-groups` 字符串数组。
fn extract_app_groups_from_xml_text(text: &str) -> Vec<String> {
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

/// 纯 Rust 解析 Mach-O 可执行文件 `LC_CODE_SIGNATURE` 内嵌权限声明提取 App Group 标识。
fn extract_app_groups_from_macho(binary_path: &Path) -> Vec<String> {
    let Ok(mut file) = File::open(binary_path) else {
        return Vec::new();
    };
    let Some(slice_offset) = resolve_primary_macho_slice_offset(&mut file) else {
        return Vec::new();
    };
    let Some((sig_off, sig_size)) = find_code_signature_range(&mut file, slice_offset) else {
        return Vec::new();
    };
    let read_len = (sig_size as usize).min(MAX_CODE_SIG_BYTES);
    if read_len < 12
        || file
            .seek(SeekFrom::Start(slice_offset.saturating_add(sig_off)))
            .is_err()
    {
        return Vec::new();
    }
    let mut blob = vec![0u8; read_len];
    if file.read_exact(&mut blob).is_err() {
        return Vec::new();
    }
    extract_entitlements_groups_from_superblob(&blob)
}

/// 定位单架构或通用 Mach-O 二进制的首个有效切片文件偏移。
fn resolve_primary_macho_slice_offset(file: &mut File) -> Option<u64> {
    let mut head = [0u8; 40];
    let n = file.read(&mut head).ok()?;
    if n < 8 {
        return None;
    }
    let magic_be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let magic_le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if matches!(magic_le, MACHO_MAGIC_64 | MACHO_MAGIC_32) {
        return Some(0);
    }
    if magic_be == FAT_MAGIC_32 && n >= 28 {
        let count = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if count > 0 {
            return Some(u64::from(u32::from_be_bytes([
                head[16], head[17], head[18], head[19],
            ])));
        }
    }
    if magic_be == FAT_MAGIC_64 && n >= 40 {
        let count = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if count > 0 {
            return Some(u64::from_be_bytes([
                head[16], head[17], head[18], head[19], head[20], head[21], head[22], head[23],
            ]));
        }
    }
    None
}

/// 在指定 Mach-O 切片的加载命令表中查找 `LC_CODE_SIGNATURE` 的偏移与长度。
fn find_code_signature_range(file: &mut File, slice_offset: u64) -> Option<(u64, u32)> {
    file.seek(SeekFrom::Start(slice_offset)).ok()?;
    let mut hdr = [0u8; 32];
    file.read_exact(&mut hdr).ok()?;
    let magic_le = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let hdr_size: u64 = match magic_le {
        MACHO_MAGIC_64 => 32,
        MACHO_MAGIC_32 => 28,
        _ => return None,
    };
    let ncmds = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
    let sizeofcmds = (u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize)
        .min(MAX_LOAD_CMDS_BYTES);
    file.seek(SeekFrom::Start(slice_offset + hdr_size)).ok()?;
    let mut cmds = vec![0u8; sizeofcmds];
    file.read_exact(&mut cmds).ok()?;

    let mut pos = 0usize;
    for _ in 0..ncmds {
        if pos + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes([cmds[pos], cmds[pos + 1], cmds[pos + 2], cmds[pos + 3]]);
        let cmdsize =
            u32::from_le_bytes([cmds[pos + 4], cmds[pos + 5], cmds[pos + 6], cmds[pos + 7]])
                as usize;
        if cmdsize < 8 || pos + cmdsize > cmds.len() {
            break;
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            let dataoff =
                u32::from_le_bytes([cmds[pos + 8], cmds[pos + 9], cmds[pos + 10], cmds[pos + 11]]);
            let datasize = u32::from_le_bytes([
                cmds[pos + 12],
                cmds[pos + 13],
                cmds[pos + 14],
                cmds[pos + 15],
            ]);
            return Some((u64::from(dataoff), datasize));
        }
        pos += cmdsize;
    }
    None
}

/// 从代码签名 SuperBlob 中定位 `CSSLOT_ENTITLEMENTS` 槽位并提取 App Group 列表。
fn extract_entitlements_groups_from_superblob(blob: &[u8]) -> Vec<String> {
    if blob.len() < 12 {
        return Vec::new();
    }
    let magic = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return Vec::new();
    }
    let count = u32::from_be_bytes([blob[8], blob[9], blob[10], blob[11]]) as usize;
    for idx in 0..count.min(32) {
        let off = 12 + idx * 8;
        if off + 8 > blob.len() {
            break;
        }
        let slot = u32::from_be_bytes([blob[off], blob[off + 1], blob[off + 2], blob[off + 3]]);
        let item_off =
            u32::from_be_bytes([blob[off + 4], blob[off + 5], blob[off + 6], blob[off + 7]])
                as usize;
        if slot != CSSLOT_ENTITLEMENTS || item_off + 8 > blob.len() {
            continue;
        }
        let item_magic = u32::from_be_bytes([
            blob[item_off],
            blob[item_off + 1],
            blob[item_off + 2],
            blob[item_off + 3],
        ]);
        let item_len = u32::from_be_bytes([
            blob[item_off + 4],
            blob[item_off + 5],
            blob[item_off + 6],
            blob[item_off + 7],
        ]) as usize;
        if item_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS
            && item_len > 8
            && item_off + item_len <= blob.len()
        {
            let xml = String::from_utf8_lossy(&blob[item_off + 8..item_off + item_len]);
            return extract_app_groups_from_xml_text(&xml);
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 Apple Silicon iOS WrappedBundle 应用可正确解析包标识、版本与商店来源。
    #[test]
    fn parses_ios_wrapped_bundle_metadata() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let app = tmp.path().join("MobileApp.app");
        let inner = app.join("Wrapper/MobileApp.app");
        fs::create_dir_all(&inner)?;
        fs::create_dir_all(app.join("Wrapper/_MASReceipt"))?;
        fs::write(app.join("Wrapper/_MASReceipt/receipt"), b"receipt")?;
        fs::write(
            inner.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.iosapp</string>
<key>CFBundleDisplayName</key><string>MobileApp</string>
<key>CFBundleShortVersionString</key><string>2.4.1</string>
</dict></plist>"#,
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            Path::new("Wrapper/MobileApp.app"),
            app.join("WrappedBundle"),
        )?;

        let meta = parse_app_bundle_metadata(&app);
        assert_eq!(meta.bundle_id.as_deref(), Some("com.example.iosapp"));
        assert_eq!(meta.version.as_deref(), Some("2.4.1"));
        assert!(meta.is_app_store);
        let short = read_app_bundle_plist_info(&app).ok_or("missing plist info")?;
        assert_eq!(short.bundle_id.as_deref(), Some("com.example.iosapp"));
        Ok(())
    }
}
