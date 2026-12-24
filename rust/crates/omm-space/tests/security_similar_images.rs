//! 验证相似图片第一阶段扫描对符号链接环、系统保护目录、路径穿越及敏感包的严格安全免疫能力。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use omm_domain::MacOsSafetyGuard;
use omm_space::{SimilarImagesScanOptions, SimilarImagesService, validate_similar_scan_root};

type TestResult = Result<(), Box<dyn Error>>;

/// 写入最小有效 16x16 PNG 文件用于安全遍历边界测试。
fn write_minimal_png(path: &Path) -> TestResult {
    let width = 16usize;
    let height = 16usize;
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for y in 0..height {
        raw.push(0);
        for x in 0..width {
            raw.push((x * 15) as u8);
            raw.push((y * 15) as u8);
            raw.push(120);
        }
    }
    let mut zlib = Vec::with_capacity(raw.len() + 16);
    zlib.extend_from_slice(&[0x78, 0x01, 0x01]);
    let block_len = raw.len() as u16;
    zlib.extend_from_slice(&block_len.to_le_bytes());
    zlib.extend_from_slice(&(!block_len).to_le_bytes());
    zlib.extend_from_slice(&raw);
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in &raw {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    append_chunk(&mut png, b"IHDR", &ihdr);
    append_chunk(&mut png, b"IDAT", &zlib);
    append_chunk(&mut png, b"IEND", &[]);
    fs::write(path, png)?;
    Ok(())
}

/// 向 PNG 字节流写入带标准 CRC-32 校验和的单个数据块。
fn append_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in &out[start..] {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

/// 验证目录符号链接环与外部图片符号链接绝不会被跟随也不会引发无限递归。
#[test]
fn prescan_is_immune_to_symlink_loops_and_never_follows_symlinks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let outside_tmp = tempfile::tempdir()?;
    let outside_root = fs::canonicalize(outside_tmp.path())?;

    let nested = root.join("album");
    fs::create_dir_all(&nested)?;
    let img_a = nested.join("a.png");
    let img_b = nested.join("b.png");
    write_minimal_png(&img_a)?;
    write_minimal_png(&img_b)?;

    let outside_img = outside_root.join("secret.png");
    write_minimal_png(&outside_img)?;

    symlink(&root, nested.join("loop_to_root"))?;
    symlink(&outside_img, nested.join("escaped_link.png"))?;

    let report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![root],
            time_window_secs: 86_400,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;

    assert_eq!(report.total_images_scanned, 2);
    assert_eq!(report.buckets.len(), 1);
    assert!(
        report.buckets[0]
            .candidates
            .iter()
            .all(|c| !c.file_name.contains("escaped") && !c.file_name.contains("secret"))
    );
    Ok(())
}

/// 验证 SIP 系统目录、相对路径、路径穿越及敏感凭据根目录均被安全校验拒绝。
#[test]
fn scan_root_validation_blocks_system_traversal_and_symlink_roots() -> TestResult {
    let guard = MacOsSafetyGuard;
    let blocked = [
        "/",
        "/System",
        "/System/Library",
        "/Applications",
        "/etc",
        "/private/etc",
        "/Volumes",
        "relative/photos",
        "/tmp/../System",
        "/tmp/bad\0path",
    ];
    for raw in blocked {
        assert!(
            validate_similar_scan_root(Path::new(raw), &guard).is_err(),
            "expected blocked root: {raw}"
        );
    }

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        assert!(validate_similar_scan_root(&home, &guard).is_err());
        let ssh = home.join(".ssh");
        if ssh.exists() {
            assert!(validate_similar_scan_root(&ssh, &guard).is_err());
        }
    }

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let real_dir = root.join("real");
    fs::create_dir_all(&real_dir)?;
    let link_root = root.join("link_root");
    symlink(&real_dir, &link_root)?;
    assert!(validate_similar_scan_root(&link_root, &guard).is_err());

    let report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![PathBuf::from("/System"), PathBuf::from("/tmp/../etc")],
            time_window_secs: 86_400,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;
    assert_eq!(report.total_images_scanned, 0);
    assert!(report.buckets.is_empty());
    assert!(!report.warnings.is_empty());
    Ok(())
}

/// 验证扫描过程会自动跳过用户目录内的 .git、.photoslibrary 与 .app 托管包内部图片。
#[test]
fn prescan_skips_git_photoslibrary_and_app_bundle_internals() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let git_dir = root.join(".git/objects");
    let photos_lib = root.join("Photos Library.photoslibrary/originals");
    let app_dir = root.join("Demo.app/Contents/Resources");
    let normal_dir = root.join("CameraRoll");
    fs::create_dir_all(&git_dir)?;
    fs::create_dir_all(&photos_lib)?;
    fs::create_dir_all(&app_dir)?;
    fs::create_dir_all(&normal_dir)?;

    write_minimal_png(&git_dir.join("g1.png"))?;
    write_minimal_png(&git_dir.join("g2.png"))?;
    write_minimal_png(&photos_lib.join("p1.png"))?;
    write_minimal_png(&photos_lib.join("p2.png"))?;
    write_minimal_png(&app_dir.join("a1.png"))?;
    write_minimal_png(&app_dir.join("a2.png"))?;
    write_minimal_png(&normal_dir.join("n1.png"))?;
    write_minimal_png(&normal_dir.join("n2.png"))?;

    let report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![root],
            time_window_secs: 86_400,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;

    assert_eq!(report.total_images_scanned, 2);
    assert_eq!(report.buckets.len(), 1);
    assert_eq!(report.buckets[0].candidates.len(), 2);
    Ok(())
}
