//! 端到端黑盒验证 omm similar-images 命令行子命令的 JSON 与表格输出契约。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command;

use omm_domain::SimilarImagePreScanReport;

type TestResult = Result<(), Box<dyn Error>>;

/// 写入最小有效 32x32 RGB PNG 图片用于 CLI 黑盒测试。
fn write_cli_test_png(path: &Path, brightness_delta: i16) -> TestResult {
    let width = 32usize;
    let height = 32usize;
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for y in 0..height {
        raw.push(0);
        for x in 0..width {
            let v = (((x * 6 + y * 2) as i16) + brightness_delta).clamp(0, 255) as u8;
            raw.push(v);
            raw.push(v.saturating_sub(8));
            raw.push(v.saturating_sub(16));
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

/// 向 PNG 字节流写入带 CRC-32 校验和的区块。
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

/// 验证 omm similar-images 在 JSON 与表格模式下均可成功扫描相似图片并输出结构化候选桶。
#[test]
fn cli_similar_images_json_and_table_e2e() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    write_cli_test_png(&root.join("burst_1.png"), 0)?;
    write_cli_test_png(&root.join("burst_2.png"), 12)?;

    let bin = env!("CARGO_BIN_EXE_omm");
    let json_output = Command::new(bin)
        .env("HOME", isolated_home.path())
        .args([
            "similar-images",
            &root.to_string_lossy(),
            "--max-distance",
            "12",
            "--window-hours",
            "24",
            "--json",
        ])
        .output()?;

    assert!(
        json_output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let report: SimilarImagePreScanReport = serde_json::from_slice(&json_output.stdout)?;
    assert_eq!(report.total_images_scanned, 2);
    assert_eq!(report.buckets.len(), 1);
    assert_eq!(report.buckets[0].candidates.len(), 2);

    let table_output = Command::new(bin)
        .env("HOME", isolated_home.path())
        .args(["similar-images", &root.to_string_lossy()])
        .output()?;
    assert!(table_output.status.success());
    let stdout = String::from_utf8_lossy(&table_output.stdout);
    assert!(stdout.contains("Similar Images Pre-Scan"));
    assert!(stdout.contains("burst_1.png"));
    Ok(())
}
