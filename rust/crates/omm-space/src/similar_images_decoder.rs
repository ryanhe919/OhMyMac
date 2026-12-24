//! 提供跨平台缩略图灰度解码分发、光栅重采样工具以及非 macOS 平台的纯 Rust 头部与亮度回退实现。

use std::path::Path;

#[cfg(not(target_os = "macos"))]
use std::fs;

use crate::similar_images_hash::PHASH_GRID_SIZE;

#[cfg(target_os = "macos")]
const CG_BITMAP_ALPHA_MASK: u32 = 0x1F; // CoreGraphics 像素透明通道掩码
#[cfg(target_os = "macos")]
const CG_BITMAP_BYTE_ORDER_MASK: u32 = 0x7000; // CoreGraphics 字节序标志掩码
#[cfg(target_os = "macos")]
const CG_BITMAP_BYTE_ORDER_32_LITTLE: u32 = 2 << 12; // CoreGraphics 32 位小端像素字节序标志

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

#[cfg(target_os = "macos")]
/// 封装从 CGImage 光栅数据提取灰度所需的步幅与像素布局参数。
pub(crate) struct RasterLayout {
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) bytes_per_row: usize,
    pub(crate) bytes_per_pixel: usize,
    pub(crate) bits_per_component: usize,
    pub(crate) bitmap_info: u32,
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

/// 将任意尺寸的解码光栅缓冲区按区域平均下采样为 32x32 BT.601 灰度亮度网格。
#[cfg(target_os = "macos")]
pub(crate) fn resample_raster_to_32x32_luma(raw: &[u8], layout: &RasterLayout) -> [u8; 1024] {
    let mut out = [0u8; 1024];
    for dst_y in 0..PHASH_GRID_SIZE {
        let y0 = (dst_y * layout.height) / PHASH_GRID_SIZE;
        let y1 = (((dst_y + 1) * layout.height) / PHASH_GRID_SIZE)
            .max(y0 + 1)
            .min(layout.height);
        for dst_x in 0..PHASH_GRID_SIZE {
            let x0 = (dst_x * layout.width) / PHASH_GRID_SIZE;
            let x1 = (((dst_x + 1) * layout.width) / PHASH_GRID_SIZE)
                .max(x0 + 1)
                .min(layout.width);
            out[dst_y * PHASH_GRID_SIZE + dst_x] =
                average_raster_cell_luma(raw, layout, x0, x1, y0, y1);
        }
    }
    out
}

/// 计算光栅矩形区域内的平均灰度亮度值。
#[cfg(target_os = "macos")]
fn average_raster_cell_luma(
    raw: &[u8],
    layout: &RasterLayout,
    x0: usize,
    x1: usize,
    y0: usize,
    y1: usize,
) -> u8 {
    let mut sum: u32 = 0;
    let mut count: u32 = 0;
    for y in y0..y1 {
        let row_start = y * layout.bytes_per_row;
        for x in x0..x1 {
            let px_start = row_start + x * layout.bytes_per_pixel;
            if let Some(pixel) = raw.get(px_start..px_start + layout.bytes_per_pixel) {
                sum += u32::from(pixel_bytes_to_luma(pixel, layout));
                count += 1;
            }
        }
    }
    (sum + count / 2).checked_div(count).unwrap_or(0) as u8
}

/// 按像素分量宽度、字节序与透明通道排布提取单像素 BT.601 灰度亮度。
#[cfg(target_os = "macos")]
fn pixel_bytes_to_luma(pixel: &[u8], layout: &RasterLayout) -> u8 {
    let stride = layout.bits_per_component / 8;
    let channels = pixel.len() / stride;
    if channels == 0 {
        return 0;
    }
    if channels <= 2 {
        return pixel[0];
    }
    let alpha_info = layout.bitmap_info & CG_BITMAP_ALPHA_MASK;
    let alpha_first = matches!(alpha_info, 2 | 4 | 6);
    let is_32_little = (layout.bitmap_info & CG_BITMAP_BYTE_ORDER_MASK)
        == CG_BITMAP_BYTE_ORDER_32_LITTLE
        && stride == 1
        && channels == 4;

    let (r, g, b) = if is_32_little {
        if alpha_first {
            (pixel[2], pixel[1], pixel[0])
        } else {
            (pixel[3], pixel[2], pixel[1])
        }
    } else {
        let base = if alpha_first && channels >= 4 {
            stride
        } else {
            0
        };
        let r = pixel.get(base).copied().unwrap_or(0);
        let g = pixel.get(base + stride).copied().unwrap_or(r);
        let b = pixel.get(base + 2 * stride).copied().unwrap_or(g);
        (r, g, b)
    };
    ((77u32 * u32::from(r) + 150u32 * u32::from(g) + 29u32 * u32::from(b)) >> 8) as u8
}

/// 在非 macOS 平台上使用纯 Rust 头部识别与确定性字节投影构造 32x32 灰度网格。
#[cfg(not(target_os = "macos"))]
fn decode_image_fallback(path: &Path) -> Option<DecodedImageMeta> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < NON_MACOS_MIN_IMAGE_BYTES {
        return None;
    }
    let (width, height) = parse_fallback_dimensions(&bytes)?;
    let luma_32x32 = project_bytes_to_luma(&bytes);
    Some(DecodedImageMeta {
        width,
        height,
        luma_32x32,
        captured_epoch_secs: None,
        exif_score: 0,
    })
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
