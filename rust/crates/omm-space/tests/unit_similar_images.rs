//! 验证相似图片第一阶段感知哈希召回率、不同场景区分度、拍摄时间窗口分桶及损坏图片优雅跳过能力。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use omm_space::{
    SimilarImagesScanOptions, SimilarImagesService, canonical_image_format,
    compute_dhash_and_phash, decode_image_for_hashing, hamming_distance,
    parse_exif_datetime_to_epoch,
};

type TestResult = Result<(), Box<dyn Error>>;

const BASE_IMG_DIM: usize = 64; // 合成测试标准 PNG 图像像素边长

/// 生成含复杂斜向波纹与圆斑特征的场景灰度图以模拟真实自然照片纹理。
fn render_scenic_rgb(
    width: usize,
    height: usize,
    brightness_delta: i16,
    crop_margin: usize,
) -> Vec<u8> {
    let full_w = width + crop_margin * 2;
    let full_h = height + crop_margin * 2;
    let mut rgb = Vec::with_capacity(width * height * 3);
    for y in 0..height {
        let fy = (y + crop_margin) as f64 / full_h as f64;
        for x in 0..width {
            let fx = (x + crop_margin) as f64 / full_w as f64;
            let sky = (1.0 - fy) * 140.0 + fx * 65.0;
            let dx = fx - 0.32;
            let dy = fy - 0.28;
            let sun = if dx * dx + dy * dy < 0.032 { 95.0 } else { 0.0 };
            let ridge = if fy > 0.52 + 0.14 * (fx * 5.2).sin() {
                -70.0
            } else {
                0.0
            };
            let base = (sky + sun + ridge).round() as i16 + brightness_delta;
            let r = base.clamp(0, 255) as u8;
            let g = (base - 12).clamp(0, 255) as u8;
            let b = (base - 24).clamp(0, 255) as u8;
            rgb.push(r);
            rgb.push(g);
            rgb.push(b);
        }
    }
    rgb
}

/// 生成与自然风景完全不同的强反转几何网格图像用于验证非相似图像绝不误聚。
fn render_distinct_rgb(width: usize, height: usize) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(width * height * 3);
    for y in 0..height {
        for x in 0..width {
            let cell = ((x / 8) + (y / 8)) % 2;
            let val: u8 = if cell == 0 {
                235u8.saturating_sub(((x * 2) % 60) as u8)
            } else {
                25u8.saturating_add(((y * 2) % 50) as u8)
            };
            rgb.push(val);
            rgb.push(255 - val);
            rgb.push(val / 2);
        }
    }
    rgb
}

/// 将 RGB 缓冲区采样为 32x32 灰度数组供纯算法感知哈希单元测试直接验证。
fn rgb_to_32x32_luma(rgb: &[u8], width: usize, height: usize) -> [u8; 1024] {
    let mut out = [0u8; 1024];
    for dy in 0..32 {
        let sy = (dy * height) / 32;
        for dx in 0..32 {
            let sx = (dx * width) / 32;
            let offset = (sy * width + sx) * 3;
            let r = u32::from(rgb[offset]);
            let g = u32::from(rgb[offset + 1]);
            let b = u32::from(rgb[offset + 2]);
            out[dy * 32 + dx] = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
        }
    }
    out
}

/// 计算标准 IEEE CRC-32 校验和用于构造合法 PNG 文件块。
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// 计算 zlib 数据流尾部所需的 Adler-32 校验和。
fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &byte in data {
        s1 = (s1 + u32::from(byte)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

/// 向 PNG 输出缓冲区追加带长度头与 CRC-32 校验尾的标准数据块。
fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let checksum = crc32(&out[crc_start..]);
    out.extend_from_slice(&checksum.to_be_bytes());
}

/// 将 RGB8 像素数据无依赖编码为标准 PNG 文件并写入目标路径。
fn write_rgb_png(path: &Path, width: usize, height: usize, rgb: &[u8]) -> TestResult {
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for y in 0..height {
        raw.push(0);
        let row_start = y * width * 3;
        raw.extend_from_slice(&rgb[row_start..row_start + width * 3]);
    }
    let mut zlib = Vec::with_capacity(raw.len() + 16);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut offset = 0usize;
    while offset < raw.len() {
        let end = (offset + 65_535).min(raw.len());
        let is_final = u8::from(end == raw.len());
        let block_len = (end - offset) as u16;
        zlib.push(is_final);
        zlib.extend_from_slice(&block_len.to_le_bytes());
        zlib.extend_from_slice(&(!block_len).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..end]);
        offset = end;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zlib);
    push_png_chunk(&mut png, b"IEND", &[]);
    fs::write(path, png)?;
    Ok(())
}

/// 验证纯 Rust dHash 与 pHash 对相同、轻微裁剪及亮度偏移图像的召回率以及对异构图像的区分度。
#[test]
fn perceptual_hashes_recall_similar_variants_and_separate_distinct_images() {
    let orig_rgb = render_scenic_rgb(BASE_IMG_DIM, BASE_IMG_DIM, 0, 0);
    let bright_rgb = render_scenic_rgb(BASE_IMG_DIM, BASE_IMG_DIM, 32, 0);
    let cropped_rgb = render_scenic_rgb(BASE_IMG_DIM - 4, BASE_IMG_DIM - 4, 0, 2);
    let distinct_rgb = render_distinct_rgb(BASE_IMG_DIM, BASE_IMG_DIM);

    let (orig_d, orig_p) = compute_dhash_and_phash(&rgb_to_32x32_luma(&orig_rgb, 64, 64));
    let (copy_d, copy_p) = compute_dhash_and_phash(&rgb_to_32x32_luma(&orig_rgb, 64, 64));
    let (bright_d, bright_p) = compute_dhash_and_phash(&rgb_to_32x32_luma(&bright_rgb, 64, 64));
    let (crop_d, crop_p) = compute_dhash_and_phash(&rgb_to_32x32_luma(&cropped_rgb, 60, 60));
    let (dist_d, dist_p) = compute_dhash_and_phash(&rgb_to_32x32_luma(&distinct_rgb, 64, 64));

    assert_eq!(hamming_distance(orig_d, copy_d), 0);
    assert_eq!(hamming_distance(orig_p, copy_p), 0);
    assert!(hamming_distance(orig_d, bright_d).min(hamming_distance(orig_p, bright_p)) <= 8);
    assert!(hamming_distance(orig_d, crop_d).min(hamming_distance(orig_p, crop_p)) <= 10);
    assert!(hamming_distance(orig_d, dist_d).min(hamming_distance(orig_p, dist_p)) >= 16);
}

/// 验证真实 PNG 文件扫描、尺寸解析、相似分桶、损坏图片优雅跳过与时间窗口切分行为。
#[test]
fn prescan_groups_similar_pngs_extracts_dimensions_and_honors_time_window() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let orig = root.join("sunset_original.png");
    let bright = root.join("sunset_bright.png");
    let cropped = root.join("sunset_crop.png");
    let distinct = root.join("checkerboard.png");
    let corrupt = root.join("broken_corrupt.png");

    write_rgb_png(
        &orig,
        BASE_IMG_DIM,
        BASE_IMG_DIM,
        &render_scenic_rgb(BASE_IMG_DIM, BASE_IMG_DIM, 0, 0),
    )?;
    write_rgb_png(
        &bright,
        BASE_IMG_DIM,
        BASE_IMG_DIM,
        &render_scenic_rgb(BASE_IMG_DIM, BASE_IMG_DIM, 28, 0),
    )?;
    write_rgb_png(
        &cropped,
        BASE_IMG_DIM - 4,
        BASE_IMG_DIM - 4,
        &render_scenic_rgb(BASE_IMG_DIM - 4, BASE_IMG_DIM - 4, 0, 2),
    )?;
    write_rgb_png(
        &distinct,
        BASE_IMG_DIM,
        BASE_IMG_DIM,
        &render_distinct_rgb(BASE_IMG_DIM, BASE_IMG_DIM),
    )?;
    fs::write(&corrupt, b"not-a-valid-png")?;

    let decoded = decode_image_for_hashing(&orig).ok_or("expected valid PNG decode")?;
    assert_eq!(decoded.width, BASE_IMG_DIM as u32);
    assert_eq!(decoded.height, BASE_IMG_DIM as u32);

    let report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![root.clone()],
            time_window_secs: 86_400,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;

    assert_eq!(report.total_images_scanned, 4);
    assert_eq!(report.skipped_unreadable_count, 1);
    assert_eq!(report.buckets.len(), 1);
    assert_eq!(report.buckets[0].candidates.len(), 3);
    assert!(
        report.buckets[0]
            .candidates
            .iter()
            .all(|c| c.format == "PNG" && c.file_name != "checkerboard.png")
    );

    let old_time = SystemTime::now() - Duration::from_secs(10 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&bright)?
        .set_modified(old_time)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&cropped)?
        .set_modified(old_time)?;

    let split_report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![root.clone()],
            time_window_secs: 3_600,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;
    assert_eq!(split_report.buckets.len(), 1);
    assert_eq!(split_report.buckets[0].candidates.len(), 2);

    let merged_no_window = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![root],
            time_window_secs: 0,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;
    assert_eq!(merged_no_window.buckets.len(), 1);
    assert_eq!(merged_no_window.buckets[0].candidates.len(), 3);
    Ok(())
}

/// 验证图片格式扩展名识别与 EXIF 日期时间字符串解析的边界行为。
#[test]
fn format_detection_and_exif_datetime_parsing() {
    assert_eq!(
        canonical_image_format(Path::new("IMG_0001.HEIC")),
        Some("HEIC")
    );
    assert_eq!(
        canonical_image_format(Path::new("photo.jpeg")),
        Some("JPEG")
    );
    assert_eq!(canonical_image_format(Path::new("clip.webp")), Some("WEBP"));
    assert_eq!(canonical_image_format(Path::new("scan.TIFF")), Some("TIFF"));
    assert_eq!(canonical_image_format(Path::new("notes.txt")), None);

    assert_eq!(parse_exif_datetime_to_epoch("1970:01:01 00:00:00"), Some(0));
    assert_eq!(
        parse_exif_datetime_to_epoch("2024:03:01 12:30:45"),
        Some(1_709_296_245)
    );
    assert_eq!(parse_exif_datetime_to_epoch("invalid-date"), None);
    assert_eq!(parse_exif_datetime_to_epoch("2024:13:01 00:00:00"), None);
}
