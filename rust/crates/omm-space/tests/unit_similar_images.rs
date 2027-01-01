//! 验证相似图片第一阶段感知哈希召回率、多格式与 16 位 PNG/EXIF 原生解码、时间窗口分桶及损坏图片跳过。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use omm_domain::SimilarImageCandidate;
#[cfg(target_os = "macos")]
use omm_space::parse_exif_datetime_to_local_epoch;
use omm_space::{
    SimilarImagesScanOptions, SimilarImagesService, canonical_image_format,
    compute_dhash_and_phash, decode_image_for_hashing, hamming_distance,
    parse_exif_datetime_to_epoch,
};

type TestResult = Result<(), Box<dyn Error>>;

const BASE_IMG_DIM: usize = 64; // 合成测试标准 PNG 图像像素边长

/// 生成含复杂斜向波纹与圆斑特征的场景 RGB 图像以模拟真实自然照片纹理。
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
            rgb.push(base.clamp(0, 255) as u8);
            rgb.push((base - 12).clamp(0, 255) as u8);
            rgb.push((base - 24).clamp(0, 255) as u8);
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

/// 将指定位深（8 位或 16 位）的 RGB 扫描行封装为无依赖标准 PNG 文件。
fn write_png_raw(
    path: &Path,
    width: usize,
    height: usize,
    bit_depth: u8,
    raw: &[u8],
) -> TestResult {
    let mut zlib = Vec::with_capacity(raw.len() + 32);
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
    zlib.extend_from_slice(&adler32(raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[bit_depth, 2, 0, 0, 0]);
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zlib);
    push_png_chunk(&mut png, b"IEND", &[]);
    fs::write(path, png)?;
    Ok(())
}

/// 将 8 位 RGB 像素数据编码为标准 PNG 文件写入目标路径。
fn write_rgb_png(path: &Path, width: usize, height: usize, rgb: &[u8]) -> TestResult {
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for y in 0..height {
        raw.push(0);
        let row_start = y * width * 3;
        raw.extend_from_slice(&rgb[row_start..row_start + width * 3]);
    }
    write_png_raw(path, width, height, 8, &raw)
}

/// 将 8 位 RGB 场景扩展为 16 位高精度 RGB PNG 以验证 CGBitmapContext 对 16 位端序的精确归一化。
#[cfg(target_os = "macos")]
fn write_rgb16_png(path: &Path, width: usize, height: usize, rgb: &[u8]) -> TestResult {
    let mut raw = Vec::with_capacity(height * (1 + width * 6));
    for y in 0..height {
        raw.push(0);
        let row_start = y * width * 3;
        for &ch in &rgb[row_start..row_start + width * 3] {
            let val16 = (u16::from(ch) << 8) | u16::from(ch ^ 0x5A);
            raw.extend_from_slice(&val16.to_be_bytes());
        }
    }
    write_png_raw(path, width, height, 16, &raw)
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

/// 构造包含 TIFF 厂商/型号与 EXIF 原始拍摄时间的标准大端 JPEG APP1 EXIF 分段字节。
#[cfg(target_os = "macos")]
fn build_jpeg_exif_app1_segment() -> Vec<u8> {
    let make = b"Apple\0";
    let model = b"iPhone 16\0";
    let dt = b"2025:06:15 14:30:00\0";
    let ifd0_offset = 8u32;
    let ifd0_size = 2u32 + 3 * 12 + 4;
    let make_offset = ifd0_offset + ifd0_size;
    let model_offset = make_offset + make.len() as u32;
    let exif_ifd_offset = model_offset + model.len() as u32;
    let exif_ifd_size = 2u32 + 12 + 4;
    let dt_offset = exif_ifd_offset + exif_ifd_size;

    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"MM\x00\x2A");
    tiff.extend_from_slice(&ifd0_offset.to_be_bytes());
    tiff.extend_from_slice(&3u16.to_be_bytes());
    push_tiff_entry(&mut tiff, 0x010F, 2, make.len() as u32, make_offset);
    push_tiff_entry(&mut tiff, 0x0110, 2, model.len() as u32, model_offset);
    push_tiff_entry(&mut tiff, 0x8769, 4, 1, exif_ifd_offset);
    tiff.extend_from_slice(&0u32.to_be_bytes());
    tiff.extend_from_slice(make);
    tiff.extend_from_slice(model);
    tiff.extend_from_slice(&1u16.to_be_bytes());
    push_tiff_entry(&mut tiff, 0x9003, 2, dt.len() as u32, dt_offset);
    tiff.extend_from_slice(&0u32.to_be_bytes());
    tiff.extend_from_slice(dt);

    let mut app1 = Vec::with_capacity(10 + tiff.len());
    app1.extend_from_slice(&[0xFF, 0xE1]);
    let seg_len = (2 + 6 + tiff.len()) as u16;
    app1.extend_from_slice(&seg_len.to_be_bytes());
    app1.extend_from_slice(b"Exif\0\0");
    app1.extend_from_slice(&tiff);
    app1
}

/// 向大端 TIFF IFD 追加一条 12 字节标准标签目录项。
#[cfg(target_os = "macos")]
fn push_tiff_entry(out: &mut Vec<u8>, tag: u16, field_type: u16, count: u32, value_or_offset: u32) {
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&field_type.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&value_or_offset.to_be_bytes());
}

/// 在 macOS 上验证 16 位高精度 PNG、真实 JPEG/TIFF 与真实 EXIF 元数据准确解码及分桶一致。
#[cfg(target_os = "macos")]
#[test]
fn macos_imageio_decodes_16bit_png_jpeg_tiff_and_extracts_exif() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let rgb = render_scenic_rgb(BASE_IMG_DIM, BASE_IMG_DIM, 0, 0);

    let png8 = root.join("scene_8bit.png");
    let png16 = root.join("scene_16bit.png");
    let jpeg_raw = root.join("scene_raw.jpg");
    let jpeg_exif = root.join("scene_photo.jpg");
    let tiff = root.join("scene_raw.tiff");
    write_rgb_png(&png8, BASE_IMG_DIM, BASE_IMG_DIM, &rgb)?;
    write_rgb16_png(&png16, BASE_IMG_DIM, BASE_IMG_DIM, &rgb)?;

    let jpeg_status = std::process::Command::new("/usr/bin/sips")
        .args(["-s", "format", "jpeg"])
        .arg(&png8)
        .arg("--out")
        .arg(&jpeg_raw)
        .output()?;
    assert!(jpeg_status.status.success());

    let raw_jpg_bytes = fs::read(&jpeg_raw)?;
    assert!(raw_jpg_bytes.len() > 2 && raw_jpg_bytes[0..2] == [0xFF, 0xD8]);
    let app1 = build_jpeg_exif_app1_segment();
    let mut with_exif = Vec::with_capacity(raw_jpg_bytes.len() + app1.len());
    with_exif.extend_from_slice(&raw_jpg_bytes[0..2]);
    with_exif.extend_from_slice(&app1);
    with_exif.extend_from_slice(&raw_jpg_bytes[2..]);
    fs::write(&jpeg_exif, with_exif)?;

    let tiff_status = std::process::Command::new("/usr/bin/sips")
        .args(["-s", "format", "tiff"])
        .arg(&png8)
        .arg("--out")
        .arg(&tiff)
        .output()?;
    assert!(tiff_status.status.success());

    let meta8 = decode_image_for_hashing(&png8).ok_or("decode 8-bit png failed")?;
    let meta16 = decode_image_for_hashing(&png16).ok_or("decode 16-bit png failed")?;
    let meta_jpg = decode_image_for_hashing(&jpeg_exif).ok_or("decode jpeg failed")?;
    let meta_tif = decode_image_for_hashing(&tiff).ok_or("decode tiff failed")?;

    let (d8, p8) = compute_dhash_and_phash(&meta8.luma_32x32);
    let (d16, p16) = compute_dhash_and_phash(&meta16.luma_32x32);
    let (dj, pj) = compute_dhash_and_phash(&meta_jpg.luma_32x32);
    let (dt, pt) = compute_dhash_and_phash(&meta_tif.luma_32x32);

    assert!(hamming_distance(d8, d16).min(hamming_distance(p8, p16)) <= 2);
    assert!(hamming_distance(d8, dj).min(hamming_distance(p8, pj)) <= 6);
    assert!(hamming_distance(d8, dt).min(hamming_distance(p8, pt)) <= 2);
    assert_eq!(meta_jpg.width, BASE_IMG_DIM as u32);
    assert_eq!(meta_jpg.height, BASE_IMG_DIM as u32);
    assert_eq!(
        meta_jpg.captured_epoch_secs,
        parse_exif_datetime_to_local_epoch("2025:06:15 14:30:00")
    );
    assert!(meta_jpg.exif_score >= 45);
    Ok(())
}

/// 验证图片格式识别、真实公历闰年月份天数校验及极短与多字节 UTF-8 标识分桶零 panic。
#[test]
fn format_detection_calendar_validation_and_utf8_bucket_id_safety() -> TestResult {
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
        parse_exif_datetime_to_epoch("2024:02:29 12:00:00"),
        Some(1_709_208_000)
    );
    assert_eq!(parse_exif_datetime_to_epoch("2023:02:29 12:00:00"), None);
    assert_eq!(parse_exif_datetime_to_epoch("2024:04:31 12:00:00"), None);
    assert_eq!(parse_exif_datetime_to_epoch("invalid-date"), None);

    let short_utf8 = vec![
        SimilarImageCandidate {
            id: "图1".to_string(),
            path: "/tmp/a.png".to_string(),
            file_name: "a.png".to_string(),
            size_bytes: 100,
            width: 32,
            height: 32,
            dhash: 0xAA,
            phash: 0xBB,
            captured_epoch_secs: None,
            modified_epoch_secs: 100,
            exif_score: 0,
            format: "PNG".to_string(),
        },
        SimilarImageCandidate {
            id: "x".to_string(),
            path: "/tmp/b.png".to_string(),
            file_name: "b.png".to_string(),
            size_bytes: 100,
            width: 32,
            height: 32,
            dhash: 0xAA,
            phash: 0xBB,
            captured_epoch_secs: None,
            modified_epoch_secs: 101,
            exif_score: 0,
            format: "PNG".to_string(),
        },
    ];
    let buckets =
        SimilarImagesService::cluster_candidates(short_utf8, 86_400, 12, &AtomicBool::new(false))?;
    assert_eq!(buckets.len(), 1);
    assert!(buckets[0].bucket_id.starts_with("bucket:0000:"));
    Ok(())
}
