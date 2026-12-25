//! 提供纯 Rust RFC 2047 邮件头 UTF-8/Base64/Quoted-Printable 解码与 RFC 2822 日期时间戳解析。

const SECONDS_PER_DAY: i64 = 86_400; // 单日对应的秒数常量
const SECONDS_PER_HOUR: i64 = 3_600; // 单小时对应的秒数常量
const SECONDS_PER_MINUTE: i64 = 60; // 单分钟对应的秒数常量

/// 解码邮件头中的 RFC 2047 编码词（`=?UTF-8?B?...?=` 与 `=?UTF-8?Q?...?=`）并合并相邻编码段。
pub fn decode_rfc2047_header_value(raw: &str) -> String {
    let mut output = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut prev_was_encoded = false;
    while let Some(start) = rest.find("=?") {
        let prefix = &rest[..start];
        if !(prev_was_encoded && prefix.bytes().all(|b| b.is_ascii_whitespace())) {
            output.push_str(prefix);
        }
        let after_start = &rest[start + 2..];
        let Some((decoded, consumed)) = try_decode_encoded_word(after_start) else {
            output.push_str("=?");
            rest = after_start;
            prev_was_encoded = false;
            continue;
        };
        output.push_str(&decoded);
        rest = &after_start[consumed..];
        prev_was_encoded = true;
    }
    output.push_str(rest);
    output
}

/// 将 RFC 2822 / RFC 5322 邮件 `Date` 头部文本解析为 Unix 秒级时间戳。
pub fn parse_rfc2822_date_epoch(raw: &str) -> Option<i64> {
    let cleaned = strip_date_comments(raw);
    let after_weekday = match cleaned.split_once(',') {
        Some((_, right)) => right.trim(),
        None => cleaned.trim(),
    };
    let tokens: Vec<&str> = after_weekday.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }
    let day: u32 = tokens[0].parse().ok()?;
    let month = parse_english_month(tokens[1])?;
    let raw_year: i32 = tokens[2].parse().ok()?;
    let year = normalize_rfc2822_year(raw_year);
    let (hour, minute, second) = parse_hms(tokens[3])?;
    let tz_offset_secs = tokens
        .get(4)
        .and_then(|tz| parse_timezone_offset_secs(tz))
        .unwrap_or(0);
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let utc_secs = days
        .checked_mul(SECONDS_PER_DAY)?
        .checked_add(i64::from(hour) * SECONDS_PER_HOUR)?
        .checked_add(i64::from(minute) * SECONDS_PER_MINUTE)?
        .checked_add(i64::from(second.min(59)))?
        .checked_sub(tz_offset_secs)?;
    Some(utc_secs)
}

/// 尝试解析 `charset?encoding?encoded-text?=` 并返回解码文本与消耗字节长度。
fn try_decode_encoded_word(slice: &str) -> Option<(String, usize)> {
    let q1 = slice.find('?')?;
    let charset = &slice[..q1];
    let after_q1 = &slice[q1 + 1..];
    let q2 = after_q1.find('?')?;
    let encoding = &after_q1[..q2];
    let after_q2 = &after_q1[q2 + 1..];
    let end_rel = after_q2.find("?=")?;
    let payload = &after_q2[..end_rel];
    if charset.is_empty() || encoding.len() != 1 || payload.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    let decoded_bytes = match encoding.as_bytes()[0].to_ascii_uppercase() {
        b'B' => decode_base64_bytes(payload)?,
        b'Q' => decode_q_encoding_bytes(payload),
        _ => return None,
    };
    let text = decode_charset_bytes(charset, &decoded_bytes);
    let consumed = q1 + 1 + q2 + 1 + end_rel + 2;
    Some((text, consumed))
}

/// 按字符集将解码后的字节流转换为 Rust UTF-8 字符串（支持 UTF-8 与 Latin-1 回退）。
fn decode_charset_bytes(charset: &str, bytes: &[u8]) -> String {
    let lower = charset.to_ascii_lowercase();
    if lower == "iso-8859-1" || lower == "latin1" || lower == "latin-1" {
        return bytes.iter().map(|&b| char::from(b)).collect();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// 严格解码标准 RFC 4648 Base64 字节流（拒绝中间填充、全等号及越界填充）。
fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let mut output = Vec::with_capacity(input.len() * 3 / 4);
    let mut quartet = [0_u8; 4];
    let mut count = 0_usize;
    let mut pad_count = 0_usize;
    let mut finished_padding = false;
    for b in input.bytes() {
        if finished_padding {
            return None;
        }
        if b == b'=' {
            if count < 2 {
                return None;
            }
            quartet[count] = 0;
            count += 1;
            pad_count += 1;
        } else {
            let val = base64_value(b)?;
            if pad_count > 0 {
                return None;
            }
            quartet[count] = val;
            count += 1;
        }
        if count == 4 {
            if pad_count > 2 {
                return None;
            }
            emit_base64_quartet(&mut output, quartet, pad_count);
            if pad_count > 0 {
                finished_padding = true;
            }
            count = 0;
            pad_count = 0;
        }
    }
    Some(output)
}

/// 将 4 个 6-bit Base64 数值按填充字节数写入输出缓冲区。
fn emit_base64_quartet(output: &mut Vec<u8>, q: [u8; 4], pad_count: usize) {
    output.push((q[0] << 2) | (q[1] >> 4));
    if pad_count < 2 {
        output.push((q[1] << 4) | (q[2] >> 2));
    }
    if pad_count == 0 {
        output.push((q[2] << 6) | q[3]);
    }
}

/// 将单个 Base64 ASCII 字节映射至 `0..64` 数值。
fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// 解码 RFC 2047 Q-encoding 字节流（下划线还原为空格，`=XX` 还原为字节）。
fn decode_q_encoding_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'_' {
            out.push(b' ');
            idx += 1;
        } else if bytes[idx] == b'='
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    out
}

/// 将单个 ASCII 十六进制字符转换为 4-bit 数值。
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 去除 RFC 2822 日期末尾可能附带的括号注释（如 `(UTC)`）。
fn strip_date_comments(raw: &str) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut depth = 0_u32;
    for ch in raw.chars() {
        if ch == '(' {
            depth = depth.saturating_add(1);
        } else if ch == ')' && depth > 0 {
            depth -= 1;
        } else if depth == 0 {
            result.push(ch);
        }
    }
    result
}

/// 解析英文三字母月份缩写为 `1..=12` 整数。
fn parse_english_month(token: &str) -> Option<u32> {
    match token.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// 将两位历史年份按 RFC 5322 规则规范化为四位公历年份。
fn normalize_rfc2822_year(raw: i32) -> i32 {
    if (0..50).contains(&raw) {
        2000 + raw
    } else if (50..100).contains(&raw) {
        1900 + raw
    } else {
        raw
    }
}

/// 解析 `HH:MM` 或 `HH:MM:SS` 时间段字符串。
fn parse_hms(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let second: u32 = match parts.next() {
        Some(sec) => sec.parse().ok()?,
        None => 0,
    };
    Some((hour, minute, second))
}

/// 解析 RFC 2822 时区偏移（`+0800`、`-0500` 或常见英文缩写）为相对 UTC 秒数偏移。
fn parse_timezone_offset_secs(token: &str) -> Option<i64> {
    let bytes = token.as_bytes();
    if bytes.len() == 5 && (bytes[0] == b'+' || bytes[0] == b'-') {
        let sign: i64 = if bytes[0] == b'+' { 1 } else { -1 };
        let hours: i64 = token[1..3].parse().ok()?;
        let mins: i64 = token[3..5].parse().ok()?;
        if hours > 23 || mins > 59 {
            return None;
        }
        return Some(sign * (hours * SECONDS_PER_HOUR + mins * SECONDS_PER_MINUTE));
    }
    match token.to_ascii_uppercase().as_str() {
        "UTC" | "GMT" | "UT" | "Z" => Some(0),
        "EST" => Some(-5 * SECONDS_PER_HOUR),
        "EDT" => Some(-4 * SECONDS_PER_HOUR),
        "CST" => Some(-6 * SECONDS_PER_HOUR),
        "CDT" => Some(-5 * SECONDS_PER_HOUR),
        "MST" => Some(-7 * SECONDS_PER_HOUR),
        "MDT" => Some(-6 * SECONDS_PER_HOUR),
        "PST" => Some(-8 * SECONDS_PER_HOUR),
        "PDT" => Some(-7 * SECONDS_PER_HOUR),
        _ => None,
    }
}

/// 使用 Howard Hinnant 无溢出公历算法计算指定年月日距离 1970-01-01 的天数。
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let adjusted_year = i64::from(year) - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = adjusted_year - era * 400;
    let shifted_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
