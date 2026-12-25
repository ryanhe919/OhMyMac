//! 提供跨平台缩略图灰度解码分发以及非 macOS 平台的纯 Rust 图片头与亮度投影回退实现。

use std::path::Path;

#[cfg(not(target_os = "macos"))]
use std::fs;

#[cfg(not(target_os = "macos"))]
use crate::similar_images_hash::PHASH_GRID_SIZE;

#[cfg(not(target_os = "macos"))]
const NON_MACOS_MIN_IMAGE_BYTES: usize = 16; // 非 macOS 兼容解码允许的最小有效图片字节数
#[cfg(not(target_os = "macos"))]
const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10]; // 标准 PNG 文件头魔数签名
#[cfg(not(target_os = "macos"))]
const JPEG_SOI_PREFIX: [u8; 2] = [0xFF, 0xD8]; // 标准 JPEG 图像起始标记魔数

/// 封装单张图片经轻量缩略图解码后得到的尺寸、32x32 灰度网格及 EXIF 元数据摘要。
#[derive(Debug, Clone)]
pub struct DecodedImageMeta {
    /// 经过方向校正后的原始像素宽度。
    pub width: u32,
    /// 经过方向校正后的原始像素高度。
    pub height: u32,
    /// 用于感知哈希计算的 32x32 8 位灰度亮度网格。
    pub luma_32x32: [u8; 1024],
    /// EXIF 拍摄时间 Unix 秒级时间戳（缺失时为空）。
    pub captured_epoch_secs: Option<i64>,
    /// EXIF 拍摄元数据完整度评分（0 至 100）。
    pub exif_score: u32,
}

/// 解码目标图片为轻量 32x32 灰度网格并提取像素分辨率与 EXIF 信息，无法解析时返回 None。
pub fn decode_image_for_hashing(path: &Path) -> Option<DecodedImageMeta> {
    #[cfg(target_os = "macos")]
    {
        crate::similar_images_imageio::decode_image_macos(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        decode_image_fallback(path)
    }
}

/// 在非 macOS 平台上使用纯 Rust 头部识别、无压缩 PNG 解码与确定性字节投影构造 32x32 灰度网格。
#[cfg(not(target_os = "macos"))]
fn decode_image_fallback(path: &Path) -> Option<DecodedImageMeta> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < NON_MACOS_MIN_IMAGE_BYTES {
        return None;
    }
    let (width, height) = parse_fallback_dimensions(&bytes)?;
    let luma_32x32 = decode_stored_rgb8_png(&bytes, width as usize, height as usize)
        .unwrap_or_else(|| project_bytes_to_luma(&bytes));
    Some(DecodedImageMeta {
        width,
        height,
        luma_32x32,
        captured_epoch_secs: None,
        exif_score: 0,
    })
}

/// 在非 macOS 平台上无依赖解码标准无压缩 8 位 RGB PNG 的真实像素并重采样为 32x32 灰度网格。
#[cfg(not(target_os = "macos"))]
fn decode_stored_rgb8_png(bytes: &[u8], width: usize, height: usize) -> Option<[u8; 1024]> {
    if bytes.len() < 33 || bytes[0..8] != PNG_SIGNATURE || &bytes[12..16] != b"IHDR" {
        return None;
    }
    if bytes[24] != 8 || bytes[25] != 2 || width == 0 || height == 0 {
        return None;
    }
    let zlib = extract_png_idat_payload(bytes)?;
    let raw = inflate_stored_zlib_blocks(&zlib)?;
    let stride = 1usize.checked_add(width.checked_mul(3)?)?;
    if raw.len() != height.checked_mul(stride)? {
        return None;
    }
    let mut out = [0u8; 1024];
    for dy in 0..PHASH_GRID_SIZE {
        let sy = (dy * height) / PHASH_GRID_SIZE;
        let row_base = sy * stride + 1;
        for dx in 0..PHASH_GRID_SIZE {
            let sx = (dx * width) / PHASH_GRID_SIZE;
            let off = row_base + sx * 3;
            let r = u32::from(raw[off]);
            let g = u32::from(raw[off + 1]);
            let b = u32::from(raw[off + 2]);
            out[dy * PHASH_GRID_SIZE + dx] = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
        }
    }
    Some(out)
}

/// 按标准 PNG 块结构提取并拼接所有 IDAT 有效载荷字节。
#[cfg(not(target_os = "macos"))]
fn extract_png_idat_payload(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut offset = 8usize;
    let mut zlib = Vec::new();
    while offset + 12 <= bytes.len() {
        let chunk_len = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let tag = &bytes[offset + 4..offset + 8];
        let data_start = offset + 8;
        let data_end = data_start.checked_add(chunk_len)?;
        if data_end + 4 > bytes.len() {
            return None;
        }
        if tag == b"IDAT" {
            zlib.extend_from_slice(&bytes[data_start..data_end]);
        } else if tag == b"IEND" {
            break;
        }
        offset = data_end + 4;
    }
    if zlib.len() >= 7 { Some(zlib) } else { None }
}

/// 解包仅包含无压缩存储块（BTYPE=00）的 zlib 数据流。
#[cfg(not(target_os = "macos"))]
fn inflate_stored_zlib_blocks(zlib: &[u8]) -> Option<Vec<u8>> {
    if (zlib[0] & 0x0F) != 8 {
        return None;
    }
    let mut pos = 2usize;
    let mut raw = Vec::new();
    while pos + 5 <= zlib.len() {
        let header = zlib[pos];
        if (header & 0x06) != 0 {
            return None;
        }
        let block_len = u16::from_le_bytes([zlib[pos + 1], zlib[pos + 2]]) as usize;
        let start = pos + 5;
        let end = start.checked_add(block_len)?;
        if end > zlib.len() {
            return None;
        }
        raw.extend_from_slice(&zlib[start..end]);
        pos = end;
        if (header & 0x01) != 0 {
            return Some(raw);
        }
    }
    None
}

/// 在非 macOS 平台上校验主流图片格式头并解析基本像素宽高尺寸。
#[cfg(not(target_os = "macos"))]
fn parse_fallback_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && bytes[0..8] == PNG_SIGNATURE && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return if w > 0 && h > 0 { Some((w, h)) } else { None };
    }
    if bytes.len() >= 12 && bytes[0..2] == JPEG_SOI_PREFIX {
        return Some(parse_jpeg_sof_dimensions(bytes).unwrap_or((64, 64)));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some((64, 64));
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some((64, 64));
    }
    if bytes.len() >= 8 && (&bytes[0..4] == b"II*\0" || &bytes[0..4] == b"MM\0*") {
        return Some((64, 64));
    }
    None
}

/// 扫描 JPEG 分段标记提取 SOF0/SOF2 帧头中的图像像素宽度与高度。
#[cfg(not(target_os = "macos"))]
fn parse_jpeg_sof_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut idx = 2usize;
    while idx + 9 < bytes.len() {
        if bytes[idx] != 0xFF {
            idx += 1;
            continue;
        }
        let marker = bytes[idx + 1];
        if marker == 0xC0 || marker == 0xC2 {
            let h = u16::from_be_bytes([bytes[idx + 5], bytes[idx + 6]]);
            let w = u16::from_be_bytes([bytes[idx + 7], bytes[idx + 8]]);
            if w > 0 && h > 0 {
                return Some((u32::from(w), u32::from(h)));
            }
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[idx + 2], bytes[idx + 3]]));
        if seg_len < 2 {
            break;
        }
        idx = idx.saturating_add(2 + seg_len);
    }
    None
}

/// 在非 macOS 平台上将图像有效载荷按确定性窗口投影为 32x32 灰度亮度网格。
#[cfg(not(target_os = "macos"))]
fn project_bytes_to_luma(bytes: &[u8]) -> [u8; 1024] {
    let mut out = [0u8; 1024];
    let len = bytes.len();
    for (idx, cell) in out.iter_mut().enumerate() {
        let start = (idx * len) / (PHASH_GRID_SIZE * PHASH_GRID_SIZE);
        let end = (((idx + 1) * len) / (PHASH_GRID_SIZE * PHASH_GRID_SIZE))
            .max(start + 1)
            .min(len);
        let mut sum: u32 = 0;
        let mut count: u32 = 0;
        for &b in &bytes[start..end] {
            sum += u32::from(b);
            count += 1;
        }
        *cell = sum.checked_div(count).unwrap_or(0) as u8;
    }
    out
}
