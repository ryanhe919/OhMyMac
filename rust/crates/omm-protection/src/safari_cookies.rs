//! 提供 Safari `Cookies.binarycookies` 二进制格式解析与带白名单保护的选择性重写能力。

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{DomainError, cookie_host_matches_whitelist};

use crate::browser_sqlite::CookieStats;
use crate::path_safety::{AtomicFileBackup, ensure_safe_regular_file};

static COOKIE_TMP_SEQ: AtomicU64 = AtomicU64::new(1); // 临时重写文件序号计数器
const BINARY_COOKIES_MAGIC: &[u8; 4] = b"cook"; // Safari binarycookies 文件头部魔数
const PAGE_HEADER_MAGIC: [u8; 4] = [0x00, 0x00, 0x01, 0x00]; // binarycookies 单页固定头标识
const COOKIE_MIN_RECORD_LEN: usize = 56; // 单条 Cookie 二进制记录最小字节长度
const MAX_COOKIE_PAGES: usize = 4_096; // 防畸形文件内存膨胀的最大页数上限
const MAX_COOKIES_PER_PAGE: usize = 65_536; // 单页最大 Cookie 记录数上限

/// 表示单条 Safari binarycookies 原始记录及其提取出的域名。
#[derive(Debug, Clone)]
struct ParsedBinaryCookie {
    domain: String,
    raw_bytes: Vec<u8>,
}

/// 表示完整解析后的 Safari binarycookies 文件页结构。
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
    let bytes = fs::read(path).map_err(|source| DomainError::Io {
        path: path.to_path_buf(),
        source,
    })?;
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

/// 在白名单保护下选择性清理 Safari `Cookies.binarycookies`；遇不可解析格式且白名单非空时严格跳过。
pub fn clean_binary_cookies(
    path: &Path,
    expected_root: &Path,
    whitelist: &[String],
) -> Result<SafariCookieCleanOutcome, DomainError> {
    let canonical = ensure_safe_regular_file(path, expected_root)?;
    let raw_bytes = fs::read(&canonical).map_err(|source| DomainError::Io {
        path: canonical.clone(),
        source,
    })?;
    let size_before = raw_bytes.len() as u64;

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
        let backup = AtomicFileBackup::create(&canonical, false)?;
        let empty = encode_binary_cookies(&[], &[]);
        if let Err(err) = write_atomically(&canonical, &empty) {
            let _ = backup.restore();
            backup.cleanup();
            return Err(err);
        }
        backup.cleanup();
        return Ok(SafariCookieCleanOutcome {
            items_removed: 1,
            preserved_whitelisted: 0,
            bytes_reclaimed: size_before.saturating_sub(empty.len() as u64),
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

    let encoded = encode_binary_cookies(&kept_pages, &parsed.trailer);
    let backup = AtomicFileBackup::create(&canonical, false)?;
    if let Err(err) = write_atomically(&canonical, &encoded) {
        let _ = backup.restore();
        backup.cleanup();
        return Err(err);
    }
    backup.cleanup();

    Ok(SafariCookieCleanOutcome {
        items_removed: removed,
        preserved_whitelisted: preserved,
        bytes_reclaimed: size_before.saturating_sub(encoded.len() as u64),
        skipped_reason: None,
    })
}

/// 构造包含指定 `(domain, name, value)` 列表的合法 Safari binarycookies 字节流（供测试与重写使用）。
pub fn build_binary_cookies_bytes(entries: &[(&str, &str, &str)]) -> Vec<u8> {
    if entries.is_empty() {
        return encode_binary_cookies(&[], &[]);
    }
    let records: Vec<Vec<u8>> = entries
        .iter()
        .map(|&(domain, name, value)| encode_single_cookie_record(domain, name, "/", value))
        .collect();
    encode_binary_cookies(&[records], &[])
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

/// 解析单页 binarycookies 字节切片并提取每条 Cookie 的原始字节与域名。
fn parse_binary_cookie_page(page: &[u8]) -> Option<Vec<ParsedBinaryCookie>> {
    if page.len() < 12 || page[0..4] != PAGE_HEADER_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes([page[4], page[5], page[6], page[7]]) as usize;
    if count > MAX_COOKIES_PER_PAGE {
        return None;
    }
    let table_end = 8usize.checked_add(count.checked_mul(4)?)?.checked_add(4)?;
    if table_end > page.len() {
        return None;
    }
    let mut cookies = Vec::with_capacity(count);
    for idx in 0..count {
        let pos = 8 + idx * 4;
        let record_offset =
            u32::from_le_bytes([page[pos], page[pos + 1], page[pos + 2], page[pos + 3]]) as usize;
        let record = parse_cookie_record_at(page, record_offset)?;
        cookies.push(record);
    }
    Some(cookies)
}

/// 从页内指定偏移读取单条 Cookie 记录并解码其 NUL 结尾域名字段。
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
    if url_offset >= record_slice.len() {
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

/// 将筛选后保留的 Cookie 页集合重新编码为合法 Safari binarycookies 字节流。
fn encode_binary_cookies(pages: &[Vec<Vec<u8>>], trailer: &[u8]) -> Vec<u8> {
    let mut encoded_pages: Vec<Vec<u8>> = Vec::with_capacity(pages.len());
    for page in pages {
        encoded_pages.push(encode_cookie_page(page));
    }
    let mut out = Vec::new();
    out.extend_from_slice(BINARY_COOKIES_MAGIC);
    out.extend_from_slice(&(encoded_pages.len() as u32).to_be_bytes());
    for ep in &encoded_pages {
        out.extend_from_slice(&(ep.len() as u32).to_be_bytes());
    }
    for ep in &encoded_pages {
        out.extend_from_slice(ep);
    }
    if trailer.is_empty() {
        out.extend_from_slice(&0u64.to_be_bytes());
    } else {
        out.extend_from_slice(trailer);
    }
    out
}

/// 将单页内保留的 Cookie 原始记录列表编码为合法 binarycookies 页块。
fn encode_cookie_page(records: &[Vec<u8>]) -> Vec<u8> {
    let mut page = Vec::new();
    page.extend_from_slice(&PAGE_HEADER_MAGIC);
    page.extend_from_slice(&(records.len() as u32).to_le_bytes());
    let mut cursor = 8 + records.len() * 4 + 4;
    for record in records {
        page.extend_from_slice(&(cursor as u32).to_le_bytes());
        cursor = cursor.saturating_add(record.len());
    }
    page.extend_from_slice(&0u32.to_le_bytes());
    for record in records {
        page.extend_from_slice(record);
    }
    page
}

/// 将单个 Cookie 属性字段编码为标准 binarycookies 二进制记录。
fn encode_single_cookie_record(domain: &str, name: &str, path: &str, value: &str) -> Vec<u8> {
    let url_offset = COOKIE_MIN_RECORD_LEN;
    let name_offset = url_offset + domain.len() + 1;
    let path_offset = name_offset + name.len() + 1;
    let value_offset = path_offset + path.len() + 1;
    let total_size = value_offset + value.len() + 1;

    let mut rec = Vec::with_capacity(total_size);
    rec.extend_from_slice(&(total_size as u32).to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.extend_from_slice(&0u32.to_le_bytes());
    rec.extend_from_slice(&(url_offset as u32).to_le_bytes());
    rec.extend_from_slice(&(name_offset as u32).to_le_bytes());
    rec.extend_from_slice(&(path_offset as u32).to_le_bytes());
    rec.extend_from_slice(&(value_offset as u32).to_le_bytes());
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
    rec
}

/// 通过同目录临时文件写入再原子重命名覆盖目标文件。
fn write_atomically(destination: &Path, payload: &[u8]) -> Result<(), DomainError> {
    let parent = destination.parent().ok_or_else(|| {
        DomainError::InvalidArgument(format!("invalid file path: {}", destination.display()))
    })?;
    let seq = COOKIE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".omm-cookie-tmp-{}-{seq}", std::process::id()));
    fs::write(&temp_path, payload).map_err(|source| DomainError::Io {
        path: temp_path.clone(),
        source,
    })?;
    if let Err(source) = fs::rename(&temp_path, destination) {
        let _ = fs::remove_file(&temp_path);
        return Err(DomainError::Io {
            path: destination.to_path_buf(),
            source,
        });
    }
    Ok(())
}
