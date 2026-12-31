//! 实现纯 Rust 64 位 dHash、基于 2D DCT 的 64 位 pHash、汉明距离与 EXIF 时间解析工具。

use std::f64::consts::{FRAC_1_SQRT_2, PI};
use std::path::Path;
use std::sync::OnceLock;

pub const DHASH_WIDTH: usize = 9; // 差值感知哈希输入灰度网格宽度
pub const DHASH_HEIGHT: usize = 8; // 差值感知哈希输入灰度网格高度
pub const PHASH_GRID_SIZE: usize = 32; // 离散余弦变换感知哈希输入灰度边长
pub const PHASH_LOW_FREQ_SIZE: usize = 8; // 离散余弦变换低频系数保留矩阵边长
const FNV1A_128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d; // 128 位 FNV-1a 初始偏移基数
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b; // 128 位 FNV-1a 乘法素数
const SECONDS_PER_DAY: i64 = 86_400; // 单日对应的总秒数基准

static DCT_COSINE_TABLE: OnceLock<[[f64; PHASH_GRID_SIZE]; PHASH_LOW_FREQ_SIZE]> = OnceLock::new(); // 预计算的 8x32 离散余弦变换基函数查找表

/// 计算两个 64 位感知哈希值之间的按位汉明距离。
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// 从 9x8 灰度亮度网格计算 64 位水平梯度差值感知哈希（dHash）。
pub fn compute_dhash_from_9x8_luma(luma: &[u8; 72]) -> u64 {
    let mut hash: u64 = 0;
    for row in 0..DHASH_HEIGHT {
        let row_offset = row * DHASH_WIDTH;
        for col in 0..8 {
            if luma[row_offset + col] > luma[row_offset + col + 1] {
                let bit = row * 8 + col;
                hash |= 1u64 << bit;
            }
        }
    }
    hash
}

/// 使用区域均值重采样将 32x32 灰度网格平滑下采样至 9x8 差值哈希输入网格。
pub fn downsample_32x32_to_9x8(luma: &[u8; 1024]) -> [u8; 72] {
    let mut out = [0u8; 72];
    for dst_y in 0..DHASH_HEIGHT {
        let y0 = (dst_y * PHASH_GRID_SIZE) / DHASH_HEIGHT;
        let y1 = ((dst_y + 1) * PHASH_GRID_SIZE) / DHASH_HEIGHT;
        for dst_x in 0..DHASH_WIDTH {
            let x0 = (dst_x * PHASH_GRID_SIZE) / DHASH_WIDTH;
            let x1 = (((dst_x + 1) * PHASH_GRID_SIZE) / DHASH_WIDTH).max(x0 + 1);
            out[dst_y * DHASH_WIDTH + dst_x] = average_luma_rect(luma, x0, x1, y0, y1);
        }
    }
    out
}

/// 计算 32x32 灰度网格内指定矩形区域的平均亮度值。
fn average_luma_rect(luma: &[u8; 1024], x0: usize, x1: usize, y0: usize, y1: usize) -> u8 {
    let mut sum: u32 = 0;
    let mut count: u32 = 0;
    for y in y0..y1.min(PHASH_GRID_SIZE) {
        let row = y * PHASH_GRID_SIZE;
        for x in x0..x1.min(PHASH_GRID_SIZE) {
            sum += u32::from(luma[row + x]);
            count += 1;
        }
    }
    (sum + count / 2).checked_div(count).unwrap_or(0) as u8
}

/// 从 32x32 灰度亮度网格通过分离式 2D DCT 左上角 8x8 低频交流系数计算 64 位感知哈希（pHash）。
pub fn compute_phash_from_32x32_luma(luma: &[u8; 1024]) -> u64 {
    let cos_table = dct_cosine_table();
    let mut row_dct = [[0.0f64; PHASH_LOW_FREQ_SIZE]; PHASH_GRID_SIZE];

    for (y, row_out) in row_dct.iter_mut().enumerate() {
        let row_start = y * PHASH_GRID_SIZE;
        for (u, slot) in row_out.iter_mut().enumerate() {
            let mut acc = 0.0f64;
            for x in 0..PHASH_GRID_SIZE {
                acc += f64::from(luma[row_start + x]) * cos_table[u][x];
            }
            *slot = acc;
        }
    }

    let mut coeffs = [0.0f64; 64];
    for v in 0..PHASH_LOW_FREQ_SIZE {
        for u in 0..PHASH_LOW_FREQ_SIZE {
            let mut acc = 0.0f64;
            for (y, row_vals) in row_dct.iter().enumerate() {
                acc += row_vals[u] * cos_table[v][y];
            }
            coeffs[v * PHASH_LOW_FREQ_SIZE + u] = acc;
        }
    }

    let mut ac_sorted = [0.0f64; 63];
    ac_sorted.copy_from_slice(&coeffs[1..64]);
    ac_sorted.sort_by(|lhs, rhs| lhs.total_cmp(rhs));
    let median = ac_sorted[31];

    let mut hash: u64 = 0;
    for (idx, &coeff) in coeffs.iter().enumerate().skip(1) {
        if coeff > median {
            hash |= 1u64 << idx;
        }
    }
    hash
}

/// 从 32x32 灰度图像一次性计算并返回对应的 64 位 dHash 与 pHash 指纹对。
pub fn compute_dhash_and_phash(luma_32x32: &[u8; 1024]) -> (u64, u64) {
    let luma_9x8 = downsample_32x32_to_9x8(luma_32x32);
    let dhash = compute_dhash_from_9x8_luma(&luma_9x8);
    let phash = compute_phash_from_32x32_luma(luma_32x32);
    (dhash, phash)
}

/// 获取并缓存包含正交归一化直流因子的 8x32 离散余弦变换基函数矩阵。
fn dct_cosine_table() -> &'static [[f64; PHASH_GRID_SIZE]; PHASH_LOW_FREQ_SIZE] {
    DCT_COSINE_TABLE.get_or_init(|| {
        let mut table = [[0.0f64; PHASH_GRID_SIZE]; PHASH_LOW_FREQ_SIZE];
        let denom = (2 * PHASH_GRID_SIZE) as f64;
        for (freq, row) in table.iter_mut().enumerate() {
            let alpha = if freq == 0 { FRAC_1_SQRT_2 } else { 1.0 };
            for (pos, cell) in row.iter_mut().enumerate() {
                let angle = ((2 * pos + 1) as f64) * (freq as f64) * PI / denom;
                *cell = alpha * angle.cos();
            }
        }
        table
    })
}

/// 根据文件扩展名识别并返回受支持的归一化大写图片格式名称。
pub fn canonical_image_format(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        Some("JPEG")
    } else if ext.eq_ignore_ascii_case("png") {
        Some("PNG")
    } else if ext.eq_ignore_ascii_case("heic") || ext.eq_ignore_ascii_case("heif") {
        Some("HEIC")
    } else if ext.eq_ignore_ascii_case("webp") {
        Some("WEBP")
    } else if ext.eq_ignore_ascii_case("tif") || ext.eq_ignore_ascii_case("tiff") {
        Some("TIFF")
    } else {
        None
    }
}

/// 按本地墙钟时区解析真实相机 EXIF 拍摄时间（`YYYY:MM:DD HH:MM:SS`）为 Unix UTC 秒级时间戳。
pub fn parse_exif_datetime_to_local_epoch(raw: &str) -> Option<i64> {
    let utc_wall = parse_exif_datetime_to_epoch(raw)?;
    #[cfg(unix)]
    {
        let trimmed = raw.trim();
        let year: i32 = trimmed.get(0..4)?.parse().ok()?;
        let month: i32 = trimmed.get(5..7)?.parse().ok()?;
        let day: i32 = trimmed.get(8..10)?.parse().ok()?;
        let hour: i32 = trimmed.get(11..13)?.parse().ok()?;
        let minute: i32 = trimmed.get(14..16)?.parse().ok()?;
        let second: i32 = trimmed.get(17..19)?.parse().ok()?;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = year - 1900;
        tm.tm_mon = month - 1;
        tm.tm_mday = day;
        tm.tm_hour = hour;
        tm.tm_min = minute;
        tm.tm_sec = second;
        tm.tm_isdst = -1;
        let local_epoch = unsafe { libc::mktime(&mut tm) };
        if local_epoch != -1 {
            return Some(local_epoch);
        }
    }
    Some(utc_wall)
}

/// 解析 EXIF 标准拍摄日期时间字符串（YYYY:MM:DD HH:MM:SS）为确定性 UTC Unix 秒级时间戳。
pub fn parse_exif_datetime_to_epoch(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let sep_ok = (bytes[4] == b':' || bytes[4] == b'-')
        && (bytes[7] == b':' || bytes[7] == b'-')
        && (bytes[10] == b' ' || bytes[10] == b'T')
        && bytes[13] == b':'
        && bytes[16] == b':';
    if !sep_ok {
        return None;
    }
    let year: i64 = trimmed.get(0..4)?.parse().ok()?;
    let month: u32 = trimmed.get(5..7)?.parse().ok()?;
    let day: u32 = trimmed.get(8..10)?.parse().ok()?;
    let hour: u32 = trimmed.get(11..13)?.parse().ok()?;
    let minute: u32 = trimmed.get(14..16)?.parse().ok()?;
    let second: u32 = trimmed.get(17..19)?.parse().ok()?;
    if !(1970..=2200).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > max_days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(SECONDS_PER_DAY)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    Some(secs)
}

/// 返回指定公历年份与月份对应的真实最大天数（含闰年规则校验）。
fn max_days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// 使用公历线性历法换算公式将年月日转换为距离 1970-01-01 的天数。
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = (adjusted_year - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// 基于规范绝对路径生成确定性 128 位 FNV-1a 候选图片唯一标识。
pub fn stable_candidate_id(canonical_path: &str) -> String {
    let mut hash = FNV1A_128_OFFSET;
    for &byte in canonical_path.as_bytes() {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
    }
    format!("simimg:{hash:032x}")
}
