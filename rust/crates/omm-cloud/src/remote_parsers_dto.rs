//! 定义第三方云盘配额与分页响应的内部 JSON 反序列化模型及纯 Rust RFC 3339 时间解析器。

use serde::Deserialize;
use serde_json::Value;

const SECONDS_PER_DAY: i64 = 86_400; // 单日对应的秒数常量

/// 描述 Google Drive `/drive/v3/about` 配额响应载荷结构。
#[derive(Debug, Deserialize)]
pub(crate) struct GoogleAboutResponse {
    pub(crate) user: Option<GoogleUserInfo>,
    #[serde(rename = "storageQuota")]
    pub(crate) storage_quota: Option<GoogleStorageQuota>,
}

/// 描述 Google Drive 用户基础信息子对象。
#[derive(Debug, Deserialize)]
pub(crate) struct GoogleUserInfo {
    #[serde(rename = "emailAddress")]
    pub(crate) email_address: Option<String>,
    #[serde(rename = "displayName")]
    pub(crate) display_name: Option<String>,
}

/// 描述 Google Drive 存储配额数字字段（兼容字符串与整数字面量）。
#[derive(Debug, Deserialize)]
pub(crate) struct GoogleStorageQuota {
    pub(crate) usage: Option<Value>,
    #[serde(rename = "usageInDrive")]
    pub(crate) usage_in_drive: Option<Value>,
    pub(crate) limit: Option<Value>,
    #[serde(rename = "usageInDriveTrash")]
    pub(crate) usage_in_drive_trash: Option<Value>,
}

/// 描述 Google Drive `/drive/v3/files` 分页响应载荷结构。
#[derive(Debug, Deserialize)]
pub(crate) struct GoogleFilesPageResponse {
    pub(crate) files: Vec<GoogleFileEntry>,
    #[serde(rename = "nextPageToken")]
    pub(crate) next_page_token: Option<String>,
}

/// 描述 Google Drive 单条文件元数据对象。
#[derive(Debug, Deserialize)]
pub(crate) struct GoogleFileEntry {
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) size: Option<Value>,
    #[serde(rename = "modifiedTime")]
    pub(crate) modified_time: Option<String>,
    #[serde(rename = "md5Checksum")]
    pub(crate) md5_checksum: Option<String>,
    #[serde(rename = "sha256Checksum")]
    pub(crate) sha256_checksum: Option<String>,
    #[serde(rename = "mimeType")]
    pub(crate) mime_type: Option<String>,
    pub(crate) trashed: Option<bool>,
    #[serde(rename = "webViewLink")]
    pub(crate) web_view_link: Option<String>,
}

/// 描述 Microsoft Graph OneDrive `/v1.0/me/drive` 配额响应载荷结构。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveQuotaResponse {
    pub(crate) owner: Option<OneDriveOwnerWrapper>,
    pub(crate) quota: Option<OneDriveQuotaFields>,
}

/// 描述 OneDrive 所有者封装对象。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveOwnerWrapper {
    pub(crate) user: Option<OneDriveOwnerUser>,
}

/// 描述 OneDrive 用户身份信息对象。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveOwnerUser {
    pub(crate) email: Option<String>,
    #[serde(rename = "userPrincipalName")]
    pub(crate) user_principal_name: Option<String>,
    #[serde(rename = "displayName")]
    pub(crate) display_name: Option<String>,
}

/// 描述 OneDrive 存储配额数值字段。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveQuotaFields {
    pub(crate) used: Option<u64>,
    pub(crate) total: Option<u64>,
    pub(crate) deleted: Option<u64>,
}

/// 描述 Microsoft Graph OneDrive 文件列表分页响应结构。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveFilesPageResponse {
    pub(crate) value: Vec<OneDriveItemEntry>,
    #[serde(rename = "@odata.nextLink")]
    pub(crate) next_link: Option<String>,
}

/// 描述 Microsoft Graph OneDrive 单条驱动器对象元数据。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveItemEntry {
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) size: Option<u64>,
    #[serde(rename = "lastModifiedDateTime")]
    pub(crate) last_modified_date_time: Option<String>,
    pub(crate) file: Option<OneDriveFileFacet>,
    pub(crate) folder: Option<Value>,
    pub(crate) deleted: Option<Value>,
    #[serde(rename = "parentReference")]
    pub(crate) parent_reference: Option<OneDriveParentRef>,
    #[serde(rename = "webUrl")]
    pub(crate) web_url: Option<String>,
}

/// 描述 OneDrive 文件特征与校验和子对象。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveFileFacet {
    #[serde(rename = "mimeType")]
    pub(crate) mime_type: Option<String>,
    pub(crate) hashes: Option<OneDriveHashes>,
}

/// 描述 OneDrive 返回的多种内容哈希字段。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveHashes {
    #[serde(rename = "sha256Hash")]
    pub(crate) sha256_hash: Option<String>,
    #[serde(rename = "quickXorHash")]
    pub(crate) quick_xor_hash: Option<String>,
    #[serde(rename = "sha1Hash")]
    pub(crate) sha1_hash: Option<String>,
}

/// 描述 OneDrive 父路径引用对象。
#[derive(Debug, Deserialize)]
pub(crate) struct OneDriveParentRef {
    pub(crate) path: Option<String>,
}

/// 描述 Dropbox 配额与账号信息（兼容独立空间响应与双接口聚合封装）。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxQuotaEnvelope {
    pub(crate) space_usage: Option<DropboxSpaceUsage>,
    pub(crate) account: Option<DropboxAccountInfo>,
    pub(crate) used: Option<u64>,
    pub(crate) allocation: Option<DropboxAllocation>,
    pub(crate) email: Option<String>,
    pub(crate) name: Option<DropboxAccountName>,
}

/// 描述 Dropbox `/2/users/get_space_usage` 响应体。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxSpaceUsage {
    pub(crate) used: Option<u64>,
    pub(crate) allocation: Option<DropboxAllocation>,
}

/// 描述 Dropbox 存储空间分配上限子对象。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxAllocation {
    pub(crate) allocated: Option<u64>,
}

/// 描述 Dropbox `/2/users/get_current_account` 账号响应体。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxAccountInfo {
    pub(crate) email: Option<String>,
    pub(crate) name: Option<DropboxAccountName>,
}

/// 描述 Dropbox 账号显示名称对象。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxAccountName {
    pub(crate) display_name: Option<String>,
}

/// 描述 Dropbox `/2/files/list_folder` 与 `/continue` 分页响应结构。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxListFolderResponse {
    pub(crate) entries: Vec<DropboxEntry>,
    pub(crate) cursor: Option<String>,
    pub(crate) has_more: Option<bool>,
}

/// 描述 Dropbox 单个目录项元数据。
#[derive(Debug, Deserialize)]
pub(crate) struct DropboxEntry {
    #[serde(rename = ".tag")]
    pub(crate) tag: String,
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) path_display: Option<String>,
    pub(crate) path_lower: Option<String>,
    pub(crate) size: Option<u64>,
    pub(crate) server_modified: Option<String>,
    pub(crate) client_modified: Option<String>,
    pub(crate) content_hash: Option<String>,
}

/// 不依赖外部日期库，严格解析 RFC 3339 时间戳字符串并返回 Unix 秒级时间戳。
pub fn parse_rfc3339_epoch_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() < 20 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let sep = bytes[10];
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (sep != b'T' && sep != b't' && sep != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = parse_strict_ascii_digits(trimmed.get(0..4)?)?;
    let month: u32 = parse_strict_ascii_digits(trimmed.get(5..7)?)?;
    let day: u32 = parse_strict_ascii_digits(trimmed.get(8..10)?)?;
    let hour: i64 = parse_strict_ascii_digits(trimmed.get(11..13)?)?;
    let minute: i64 = parse_strict_ascii_digits(trimmed.get(14..16)?)?;
    let second: i64 = parse_strict_ascii_digits(trimmed.get(17..19)?)?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let tz_part = skip_fractional_seconds(trimmed.get(19..)?)?;
    let tz_offset_secs = parse_rfc3339_tz_offset(tz_part)?;
    let days = days_from_civil(year, month, day);
    let secs_in_day = hour * 3600 + minute * 60 + second.min(59);
    Some(days * SECONDS_PER_DAY + secs_in_day - tz_offset_secs)
}

/// 计算指定修改时间戳距参考当前时间的非负闲置天数。
pub fn compute_age_days(now_epoch_secs: i64, modified_epoch_secs: i64) -> u32 {
    if modified_epoch_secs <= 0 || now_epoch_secs <= modified_epoch_secs {
        return 0;
    }
    let diff = now_epoch_secs.saturating_sub(modified_epoch_secs);
    u32::try_from(diff / SECONDS_PER_DAY).unwrap_or(u32::MAX)
}

/// 将 JSON 整数或数字字符串兼容解析为无符号 64 位整数。
pub(crate) fn parse_value_u64(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(num) => num.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// 跳过 RFC 3339 时间戳中可选的小数秒部分并返回时区后缀切片。
fn skip_fractional_seconds(rest: &str) -> Option<&str> {
    let Some(after_dot) = rest.strip_prefix('.') else {
        return Some(rest);
    };
    let digits_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    Some(&after_dot[digits_len..])
}

/// 解析 RFC 3339 尾部 `Z` 或 `±HH:MM` 时区偏移秒数。
fn parse_rfc3339_tz_offset(tz: &str) -> Option<i64> {
    if tz == "Z" || tz == "z" {
        return Some(0);
    }
    let bytes = tz.as_bytes();
    if bytes.len() != 6 || bytes[3] != b':' {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1_i64,
        b'-' => -1_i64,
        _ => return None,
    };
    let hours: i64 = parse_strict_ascii_digits(tz.get(1..3)?)?;
    let minutes: i64 = parse_strict_ascii_digits(tz.get(4..6)?)?;
    if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

/// 严格校验切片全部由 ASCII 数字字符组成后再解析整数，拒绝前置正负号混入。
fn parse_strict_ascii_digits<T: std::str::FromStr>(raw: &str) -> Option<T> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// 返回公历指定年份和月份的天数（含闰年规则）。
fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// 使用公历日期算法将年月日精确换算为距 Unix 纪元 1970-01-01 的天偏移量。
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = adjusted_year - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
