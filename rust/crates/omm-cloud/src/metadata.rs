//! 基于 lstat 元数据分类云盘文件的物理块占用与 dataless 占位态，严禁读取文件内容。

use std::fs;
use std::os::unix::fs::MetadataExt as UnixMetadataExt;

use omm_domain::CloudProviderKind;
use omm_scanner::days_since;

const CLOUD_BLOCK_SIZE_BYTES: u64 = 512; // Unix 磁盘分配块标准字节大小
const ICLOUD_PLACEHOLDER_SUFFIX: &str = ".icloud"; // iCloud Drive 云端占位文件隐藏后缀

#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000; // macOS 文件系统无本地数据（dataless）标志位
#[cfg(target_os = "macos")]
const UF_COMPRESSED: u32 = 0x0000_0020; // macOS APFS 透明内联压缩标志位

/// 封装单个云盘文件的零回拉只读元数据分类结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CloudFileMetadata {
    /// 面向展示的文件名（对 iCloud 占位符剥离隐藏前后缀）。
    pub display_name: String,
    /// 文件逻辑总大小（字节）。
    pub logical_bytes: u64,
    /// 文件本地实际分配的物理磁盘字节数（占位文件恒为 0）。
    pub physical_bytes: u64,
    /// 是否为云端占位（dataless）文件。
    pub is_dataless: bool,
    /// 最近访问时间的 Unix 秒级时间戳。
    pub last_accessed_epoch_secs: i64,
    /// 最近修改时间的 Unix 秒级时间戳。
    pub modified_epoch_secs: i64,
    /// 距离参考时刻的闲置天数。
    pub age_days: u32,
}

/// 判断给定文件名是否为 iCloud Drive 典型的 `.Name.ext.icloud` 云端占位文件。
pub fn is_icloud_placeholder_name(file_name: &str) -> bool {
    file_name.starts_with('.')
        && file_name.ends_with(ICLOUD_PLACEHOLDER_SUFFIX)
        && file_name.len() > ICLOUD_PLACEHOLDER_SUFFIX.len() + 1
}

/// 剥离 iCloud 占位文件名前导点号与 `.icloud` 后缀以还原可读展示名称。
pub fn clean_icloud_placeholder_name(file_name: &str) -> String {
    if is_icloud_placeholder_name(file_name) {
        let stripped = &file_name[1..file_name.len() - ICLOUD_PLACEHOLDER_SUFFIX.len()];
        if !stripped.is_empty() {
            return stripped.to_string();
        }
    }
    file_name.to_string()
}

/// 在 macOS 上通过 `st_flags & SF_DATALESS` 识别内核级无本地数据占位标志。
#[cfg(target_os = "macos")]
fn has_platform_dataless_flag(meta: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt as MacosMetadataExt;
    (meta.st_flags() & SF_DATALESS) != 0
}

/// 在非 macOS 平台上返回无内核级 dataless 标志，由块占用与占位后缀接管判定。
#[cfg(not(target_os = "macos"))]
fn has_platform_dataless_flag(_meta: &fs::Metadata) -> bool {
    false
}

/// 在 macOS 上检测 APFS 透明内联压缩标志，防止小型内联压缩本地文件被误判为云端占位。
#[cfg(target_os = "macos")]
fn is_apfs_inline_compressed(meta: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt as MacosMetadataExt;
    (meta.st_flags() & UF_COMPRESSED) != 0
}

/// 在非 macOS 平台上返回非 APFS 内联压缩态。
#[cfg(not(target_os = "macos"))]
fn is_apfs_inline_compressed(_meta: &fs::Metadata) -> bool {
    false
}

/// 仅凭 `lstat` 元数据分离计算逻辑体积、本地物理块占用、占位态与闲置天数。
pub(crate) fn classify_file_metadata(
    provider: CloudProviderKind,
    file_name: &str,
    meta: &fs::Metadata,
    now_secs: i64,
) -> CloudFileMetadata {
    let logical_bytes = meta.len();
    let raw_physical_bytes = meta.blocks().saturating_mul(CLOUD_BLOCK_SIZE_BYTES);
    let is_icloud_stub =
        provider == CloudProviderKind::ICloudDrive && is_icloud_placeholder_name(file_name);
    let inline_compressed = is_apfs_inline_compressed(meta);
    let is_dataless = has_platform_dataless_flag(meta)
        || is_icloud_stub
        || (raw_physical_bytes == 0 && logical_bytes > 0 && !inline_compressed);
    let physical_bytes = if is_dataless {
        0
    } else if raw_physical_bytes == 0 && inline_compressed {
        logical_bytes
    } else {
        raw_physical_bytes
    };
    let display_name = if is_icloud_stub {
        clean_icloud_placeholder_name(file_name)
    } else {
        file_name.to_string()
    };

    let last_accessed_epoch_secs = meta.atime().max(0);
    let modified_epoch_secs = meta.mtime().max(0);
    let effective_epoch = if last_accessed_epoch_secs > 0 {
        last_accessed_epoch_secs.max(modified_epoch_secs)
    } else {
        modified_epoch_secs
    };
    let age_days = if effective_epoch > 0 {
        days_since(effective_epoch, now_secs)
    } else {
        0
    };

    CloudFileMetadata {
        display_name,
        logical_bytes,
        physical_bytes,
        is_dataless,
        last_accessed_epoch_secs,
        modified_epoch_secs,
        age_days,
    }
}

/// 基于提供方标识与绝对路径生成无碰撞确定性条目唯一标识。
pub(crate) fn deterministic_cloud_item_id(provider: CloudProviderKind, full_path: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(provider.id().as_bytes());
    hasher.update(b":");
    hasher.update(full_path.as_bytes());
    let digest = hasher.finalize().to_hex();
    let prefix = &digest[..16];
    format!("cloud:{}:{prefix}", provider.id())
}
