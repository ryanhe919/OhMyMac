//! 提供 Safari `Cookies.binarycookies` 严格解析、CFNetwork 校验和重算与 0600 原子选择性重写能力。

use std::fs;
use std::path::Path;

use omm_domain::{DomainError, cookie_host_matches_whitelist};

use crate::browser_sqlite::CookieStats;
use crate::path_safety::{atomic_replace_with_backup, ensure_safe_regular_file};

const BINARY_COOKIES_MAGIC: &[u8; 4] = b"cook"; // Safari binarycookies 文件头部魔数
const PAGE_HEADER_MAGIC: [u8; 4] = [0x00, 0x00, 0x01, 0x00]; // binarycookies 单页固定头标识
const COOKIE_MIN_RECORD_LEN: usize = 56; // 单条 Cookie 二进制记录固定头部最小字节长度
const MAX_COOKIE_PAGES: usize = 4_096; // 防畸形文件内存膨胀的最大页数上限
const MAX_COOKIES_PER_PAGE: usize = 65_536; // 单页最大 Cookie 记录数上限
const MAX_BINARY_COOKIES_FILE_BYTES: u64 = 64 * 1024 * 1024; // binarycookies 读取体积硬上限（64 MiB）
const DEFAULT_TRAILER_SUFFIX: [u8; 8] = [0x07, 0x17, 0x20, 0x05, 0x00, 0x00, 0x00, 0x00]; // 无附带 bplist 时的标准 CFNetwork 尾部魔数与零长度后缀

/// 表示单条 Safari binarycookies 原始记录及其提取出的域名。
#[derive(Debug, Clone)]
struct ParsedBinaryCookie {
    domain: String,
    raw_bytes: Vec<u8>,
}

/// 表示完整解析后的 Safari binarycookies 文件页结构与尾部负载。
#[derive(Debug, Clone)]
struct ParsedBinaryCookiesFile {
    pages: Vec<Vec<ParsedBinaryCookie>>,
    trailer: Vec<u8>,
}

/// 保存 Safari binarycookies 清理或安全跳过的执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafariCookieCleanOutcome {
    /// 实际移除的 Cookie 条数。
    pub items_removed: u64,
    /// 受白名单保护保留的 Cookie 条数。
    pub preserved_whitelisted: u64,
    /// 文件体积减少的字节数。
    pub bytes_reclaimed: u64,
    /// 当文件格式无法安全按白名单筛选时返回的跳过原因。
    pub skipped_reason: Option<String>,
}

/// 只读解析 Safari `Cookies.binarycookies` 文件并统计总数与白名单命中数。
pub fn inspect_binary_cookies(
    path: &Path,
    whitelist: &[String],
) -> Result<Option<CookieStats>, DomainError> {
    let bytes = read_bounded_binary_cookies(path)?;
    let Some(parsed) = parse_binary_cookies(&bytes) else {
        return Ok(None);
    };
    let mut stats = CookieStats::default();
    for page in &parsed.pages {
        for cookie in page {
            stats.total_count = stats.total_count.saturating_add(1);
            if cookie_host_matches_whitelist(&cookie.domain, whitelist) {
                stats.whitelisted_count = stats.whitelisted_count.saturating_add(1);
            }
        }
    }
    Ok(Some(stats))
}

/// 在白名单与 CFNetwork 校验和保护下原子重写 Safari `Cookies.binarycookies`；遇不可解析格式且白名单非空时跳过。
pub fn clean_binary_cookies(
    home_dir: &Path,
    expected_root: &Path,
    path: &Path,
    whitelist: &[String],
) -> Result<SafariCookieCleanOutcome, DomainError> {
    let canonical = ensure_safe_regular_file(home_dir, expected_root, path)?;
    let raw_bytes = read_bounded_binary_cookies(&canonical)?;

    let Some(parsed) = parse_binary_cookies(&raw_bytes) else {
        if !whitelist.is_empty() {
            return Ok(SafariCookieCleanOutcome {
                items_removed: 0,
                preserved_whitelisted: 0,
                bytes_reclaimed: 0,
                skipped_reason: Some(
                    "Safari Cookies.binarycookies format could not be selectively filtered; skipped to protect whitelisted domains"
                        .to_string(),
                ),
            });
        }
        let empty = encode_binary_cookies(&[], &[])?;
        let reclaimed = atomic_replace_with_backup(home_dir, expected_root, &canonical, &empty)?;
        return Ok(SafariCookieCleanOutcome {
            items_removed: 1,
            preserved_whitelisted: 0,
            bytes_reclaimed: reclaimed,
            skipped_reason: None,
        });
    };

    let mut kept_pages: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut removed = 0u64;
    let mut preserved = 0u64;
    for page in parsed.pages {
        let mut kept_in_page = Vec::new();
        for cookie in page {
            if cookie_host_matches_whitelist(&cookie.domain, whitelist) {
                preserved = preserved.saturating_add(1);
                kept_in_page.push(cookie.raw_bytes);
            } else {
                removed = removed.saturating_add(1);
            }
        }
        if !kept_in_page.is_empty() {
            kept_pages.push(kept_in_page);
        }
    }

    let encoded = encode_binary_cookies(&kept_pages, &parsed.trailer)?;
    let reclaimed = atomic_replace_with_backup(home_dir, expected_root, &canonical, &encoded)?;
    Ok(SafariCookieCleanOutcome {
        items_removed: removed,
        preserved_whitelisted: preserved,
        bytes_reclaimed: reclaimed,
        skipped_reason: None,
    })
}

/// 构造包含指定 `(domain, name, value)` 列表及有效 CFNetwork 校验和的 Safari binarycookies 字节流。
pub fn build_binary_cookies_bytes(entries: &[(&str, &str, &str)]) -> Vec<u8> {
    if entries.is_empty() {
        return encode_binary_cookies(&[], &[]).unwrap_or_default();
    }
    let records: Vec<Vec<u8>> = entries
        .iter()
        .filter_map(|&(domain, name, value)| {
            encode_single_cookie_record(domain, name, "/", value).ok()
        })
        .collect();
    encode_binary_cookies(&[records], &[]).unwrap_or_default()
}

/// 校验给定 binarycookies 字节流尾部 4 字节大端校验和是否与各页每第 4 字节累加和一致，一致时返回校验和。
pub fn verify_binary_cookies_checksum(data: &[u8]) -> Option<u32> {
    if data.len() < 12 || &data[0..4] != BINARY_COOKIES_MAGIC {
        return None;
    }
    let page_count = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if page_count > MAX_COOKIE_PAGES {
        return None;
    }
    let header_end = 8usize.checked_add(page_count.checked_mul(4)?)?;
    if header_end > data.len() {
        return None;
    }
    let mut offset = header_end;
    let mut expected = 0u32;
    for idx in 0..page_count {
        let pos = 8 + idx * 4;
        let sz =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let end = offset.checked_add(sz)?;
        if end > data.len() {
            return None;
        }
        expected = expected.wrapping_add(page_checksum(&data[offset..end]));
        offset = end;
    }
    let trailer_end = offset.checked_add(4)?;
    if trailer_end > data.len() {
        return None;
    }
    let stored = u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    (stored == expected).then_some(stored)
}

/// 在体积上限约束下读取 binarycookies 文件字节内容，防范超大畸形文件内存耗尽。
fn read_bounded_binary_cookies(path: &Path) -> Result<Vec<u8>, DomainError> {
    let meta = fs::symlink_metadata(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > MAX_BINARY_COOKIES_FILE_BYTES {
        return Err(DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!(
                "Safari binarycookies exceeds 64 MiB safety cap: {}",
                path.display()
            ),
        });
    }
    fs::read(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// 解析 Safari binarycookies 原始字节为按页分组的 Cookie 记录结构。
fn parse_binary_cookies(data: &[u8]) -> Option<ParsedBinaryCookiesFile> {
    if data.len() < 8 || &data[0..4] != BINARY_COOKIES_MAGIC {
        return None;
    }
    let page_count = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if page_count > MAX_COOKIE_PAGES {
        return None;
    }
    let header_end = 8usize.checked_add(page_count.checked_mul(4)?)?;
    if header_end > data.len() {
        return None;
    }
    let mut page_sizes = Vec::with_capacity(page_count);
    for idx in 0..page_count {
        let pos = 8 + idx * 4;
        let sz =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        page_sizes.push(sz);
    }

    let mut offset = header_end;
    let mut pages = Vec::with_capacity(page_count);
    for sz in page_sizes {
        let end = offset.checked_add(sz)?;
        if end > data.len() {
            return None;
        }
        pages.push(parse_binary_cookie_page(&data[offset..end])?);
        offset = end;
    }
    let trailer = data[offset..].to_vec();
    Some(ParsedBinaryCookiesFile { pages, trailer })
}

/// 严格解析单页 binarycookies 字节切片，校验偏移表终止符与记录偏移下界。
fn parse_binary_cookie_page(page: &[u8]) -> Option<Vec<ParsedBinaryCookie>> {
    if page.len() < 12 || page[0..4] != PAGE_HEADER_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes([page[4], page[5], page[6], page[7]]) as usize;
    if count > MAX_COOKIES_PER_PAGE {
        return None;
    }
    let offsets_end = 8usize.checked_add(count.checked_mul(4)?)?;
    let table_end = offsets_end.checked_add(4)?;
    if table_end > page.len() || page[offsets_end..table_end] != [0, 0, 0, 0] {
        return None;
    }
    let mut cookies = Vec::with_capacity(count);
    for idx in 0..count {
        let pos = 8 + idx * 4;
        let record_offset =
            u32::from_le_bytes([page[pos], page[pos + 1], page[pos + 2], page[pos + 3]]) as usize;
        if record_offset < table_end {
            return None;
        }
        cookies.push(parse_cookie_record_at(page, record_offset)?);
    }
    Some(cookies)
}

/// 从页内指定偏移读取单条 Cookie 记录并校验域名偏移不早于固定头部结尾。
fn parse_cookie_record_at(page: &[u8], offset: usize) -> Option<ParsedBinaryCookie> {
    if offset.checked_add(COOKIE_MIN_RECORD_LEN)? > page.len() {
        return None;
    }
    let size = u32::from_le_bytes([
        page[offset],
        page[offset + 1],
        page[offset + 2],
        page[offset + 3],
    ]) as usize;
    if size < COOKIE_MIN_RECORD_LEN {
        return None;
    }
    let record_end = offset.checked_add(size)?;
    if record_end > page.len() {
        return None;
    }
    let record_slice = &page[offset..record_end];
    let url_offset = u32::from_le_bytes([
        record_slice[16],
        record_slice[17],
        record_slice[18],
        record_slice[19],
    ]) as usize;
    if url_offset < COOKIE_MIN_RECORD_LEN || url_offset >= record_slice.len() {
        return None;
    }
    let rest = &record_slice[url_offset..];
    let nul_pos = rest.iter().position(|&b| b == 0)?;
    let domain = std::str::from_utf8(&rest[..nul_pos]).ok()?.to_string();
    Some(ParsedBinaryCookie {
        domain,
        raw_bytes: record_slice.to_vec(),
    })
}

/// 将筛选后保留的 Cookie 页重新编码为含精确 CFNetwork 校验和的 binarycookies 字节流。
fn encode_binary_cookies(
    pages: &[Vec<Vec<u8>>],
    original_trailer: &[u8],
) -> Result<Vec<u8>, DomainError> {
    let page_count_u32 = u32::try_from(pages.len()).map_err(|_| DomainError::ProviderFailure {
        provider: "protection".to_string(),
        message: "binarycookies page count overflow".to_string(),
    })?;
    let mut encoded_pages: Vec<Vec<u8>> = Vec::with_capacity(pages.len());
    let mut checksum = 0u32;
    for page in pages {
        let ep = encode_cookie_page(page)?;
        checksum = checksum.wrapping_add(page_checksum(&ep));
        encoded_pages.push(ep);
    }

    let mut out = Vec::new();
    out.extend_from_slice(BINARY_COOKIES_MAGIC);
    out.extend_from_slice(&page_count_u32.to_be_bytes());
    for ep in &encoded_pages {
        let len_u32 = u32::try_from(ep.len()).map_err(|_| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "binarycookies page size overflow".to_string(),
        })?;
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    for ep in &encoded_pages {
        out.extend_from_slice(ep);
    }
    out.extend_from_slice(&checksum.to_be_bytes());
    if original_trailer.len() >= 12 {
        out.extend_from_slice(&original_trailer[4..]);
    } else {
        out.extend_from_slice(&DEFAULT_TRAILER_SUFFIX);
    }
    Ok(out)
}

/// 计算单页 binarycookies 按每第 4 字节步进累加的 CFNetwork 校验和分量。
fn page_checksum(page: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while idx < page.len() {
        sum = sum.wrapping_add(u32::from(page[idx]));
        idx = idx.saturating_add(4);
    }
    sum
}

/// 将单页内保留的 Cookie 原始记录列表安全编码为合法 binarycookies 页块。
fn encode_cookie_page(records: &[Vec<u8>]) -> Result<Vec<u8>, DomainError> {
    let count_u32 = u32::try_from(records.len()).map_err(|_| DomainError::ProviderFailure {
        provider: "protection".to_string(),
        message: "binarycookies record count overflow".to_string(),
    })?;
    let header_bytes = records
        .len()
        .checked_mul(4)
        .and_then(|v| v.checked_add(12))
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "binarycookies offset table overflow".to_string(),
        })?;

    let mut page = Vec::with_capacity(header_bytes);
    page.extend_from_slice(&PAGE_HEADER_MAGIC);
    page.extend_from_slice(&count_u32.to_le_bytes());

    let mut cursor = header_bytes;
    for record in records {
        let cursor_u32 = u32::try_from(cursor).map_err(|_| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: "binarycookies record offset overflow".to_string(),
        })?;
        page.extend_from_slice(&cursor_u32.to_le_bytes());
        cursor = cursor
            .checked_add(record.len())
            .ok_or_else(|| DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: "binarycookies page length overflow".to_string(),
            })?;
    }
    page.extend_from_slice(&0u32.to_le_bytes());
    for record in records {
        page.extend_from_slice(record);
    }
    Ok(page)
}

/// 将单个 Cookie 属性字段按检查算术编码为标准 binarycookies 二进制记录。
fn encode_single_cookie_record(
    domain: &str,
    name: &str,
    path: &str,
    value: &str,
) -> Result<Vec<u8>, DomainError> {
    let url_offset = COOKIE_MIN_RECORD_LEN;
    let name_offset = url_offset
        .checked_add(domain.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| overflow_err("cookie url offset overflow"))?;
    let path_offset = name_offset
        .checked_add(name.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| overflow_err("cookie name offset overflow"))?;
    let value_offset = path_offset
        .checked_add(path.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| overflow_err("cookie path offset overflow"))?;
    let total_size = value_offset
        .checked_add(value.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| overflow_err("cookie record length overflow"))?;

    let total_u32 = u32::try_from(total_size).map_err(|_| overflow_err("record size overflow"))?;
    let url_u32 = u32::try_from(url_offset).map_err(|_| overflow_err("url offset overflow"))?;
    let name_u32 = u32::try_from(name_offset).map_err(|_| overflow_err("name offset overflow"))?;
    let path_u32 = u32::try_from(path_offset).map_err(|_| overflow_err("path offset overflow"))?;
    let val_u32 = u32::try_from(value_offset).map_err(|_| overflow_err("value offset overflow"))?;

    let mut rec = Vec::with_capacity(total_size);
    rec.extend_from_slice(&total_u32.to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.extend_from_slice(&url_u32.to_le_bytes());
    rec.extend_from_slice(&name_u32.to_le_bytes());
    rec.extend_from_slice(&path_u32.to_le_bytes());
    rec.extend_from_slice(&val_u32.to_le_bytes());
    rec.extend_from_slice(&0u64.to_le_bytes());
    rec.extend_from_slice(&0f64.to_le_bytes());
    rec.extend_from_slice(&0f64.to_le_bytes());
    rec.extend_from_slice(domain.as_bytes());
    rec.push(0);
    rec.extend_from_slice(name.as_bytes());
    rec.push(0);
    rec.extend_from_slice(path.as_bytes());
    rec.push(0);
    rec.extend_from_slice(value.as_bytes());
    rec.push(0);
    Ok(rec)
}

/// 构造二进制 Cookie 编解码算术溢出领域错误。
fn overflow_err(msg: &str) -> DomainError {
    DomainError::ProviderFailure {
        provider: "protection".to_string(),
        message: msg.to_string(),
    }
}
