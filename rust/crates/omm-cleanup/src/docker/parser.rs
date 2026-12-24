//! Docker 与本地模型体积字符串及时间戳格式的解析工具。

/// 从容器大小描述中提取可写层占用字节数。
pub(super) fn parse_container_writable_size(raw: &str) -> u64 {
    let first = raw.split_whitespace().next().unwrap_or("0B");
    parse_human_size(first)
}

/// 将可读的容量单位文本解析为精确字节数。
pub fn parse_human_size(raw: &str) -> u64 {
    let s = raw.trim().replace(',', "");
    if s.is_empty() {
        return 0;
    }

    let split_idx = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let num: f64 = s[..split_idx].trim().parse().unwrap_or(0.0);
    let unit = s[split_idx..].trim().to_ascii_lowercase();

    let multiplier: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" | "k" => 1_000.0,
        "kib" => 1_024.0,
        "mb" | "m" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" | "g" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" | "t" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };

    (num * multiplier).max(0.0) as u64
}

/// 将 Docker 输出的日期时间文本解析为协调世界时秒级时间戳。
pub fn parse_docker_timestamp(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 {
        return None;
    }
    let date_part = &trimmed[0..10];
    let time_part = &trimmed[11..19];
    let mut d_iter = date_part.split('-');
    let year: i64 = d_iter.next()?.parse().ok()?;
    let month: u32 = d_iter.next()?.parse().ok()?;
    let day: u32 = d_iter.next()?.parse().ok()?;

    let mut t_iter = time_part.split(':');
    let hour: i64 = t_iter.next()?.parse().ok()?;
    let min: i64 = t_iter.next()?.parse().ok()?;
    let sec: i64 = t_iter.next()?.parse().ok()?;

    let days = days_from_civil(year, month, day)?;
    let base_epoch = days * 86_400 + hour * 3600 + min * 60 + sec;
    let tz_delta = parse_timezone_adjustment(trimmed[19..].trim());

    Some(base_epoch + tz_delta)
}

/// 解析时间文本尾部可选时区偏移量并返回换算为世界时的秒数调整值。
fn parse_timezone_adjustment(rest: &str) -> i64 {
    let Some(sign) = rest.chars().next().filter(|c| *c == '+' || *c == '-') else {
        return 0;
    };
    let digits: String = rest[1..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ':')
        .collect();
    let clean = digits.replace(':', "");
    if clean.len() < 4 {
        return 0;
    }
    let (Ok(oh), Ok(om)) = (clean[0..2].parse::<i64>(), clean[2..4].parse::<i64>()) else {
        return 0;
    };
    let offset_secs = oh * 3600 + om * 60;
    if sign == '+' {
        -offset_secs
    } else {
        offset_secs
    }
}

/// 将公历年月日转换为距离纪元起点的天数。
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证各类容量单位文本解析结果准确无误。
    #[test]
    fn parses_human_sizes_accurately() {
        assert_eq!(parse_human_size("0B"), 0);
        assert_eq!(parse_human_size("512B"), 512);
        assert_eq!(parse_human_size("12.5kB"), 12_500);
        assert_eq!(parse_human_size("250MB"), 250_000_000);
        assert_eq!(parse_human_size("1.5GB"), 1_500_000_000);
        assert_eq!(parse_human_size("2GiB"), 2_147_483_648);
    }

    /// 验证带时区偏移与标准格式时间戳解析结果一致。
    #[test]
    fn parses_docker_timestamps_with_timezone() {
        let utc = parse_docker_timestamp("2025-01-01T00:00:00Z").unwrap();
        assert_eq!(utc, 1_735_689_600);
        let cst = parse_docker_timestamp("2025-01-01 08:00:00 +0800 CST").unwrap();
        assert_eq!(cst, utc);
    }
}
