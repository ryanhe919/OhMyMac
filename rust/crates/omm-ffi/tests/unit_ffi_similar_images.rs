//! 验证 FFI 核心引擎句柄的相似图片第一阶段异步预扫描、进度监听器与忽略规则桥接契约。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use omm_ffi::{
    FfiIgnoreMatchKind, FfiIgnoreScope, FfiNewIgnoreRule, FfiScanProgressEvent,
    FfiSimilarImageScanRequest, OhMyMacCoreHandle, ScanProgressListener,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 记录 FFI 相似图片预扫描过程中回调进度事件次数的测试监听器。
struct CountingSimilarProgressListener {
    events: Arc<AtomicUsize>,
}

impl ScanProgressListener for CountingSimilarProgressListener {
    /// 递增记录收到的每次扫描进度事件。
    fn on_progress(&self, _event: FfiScanProgressEvent) {
        self.events.fetch_add(1, Ordering::SeqCst);
    }
}

/// 生成标准 RGB8 测试 PNG 文件用于验证 FFI 跨语言相似图片扫描链路。
fn write_test_png(path: &Path, bright_delta: i16, distinct: bool) -> TestResult {
    let width = 32usize;
    let height = 32usize;
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for y in 0..height {
        raw.push(0);
        for x in 0..width {
            let (r, g, b) = if distinct {
                let c = if ((x / 4) + (y / 4)) % 2 == 0 {
                    240u8
                } else {
                    15u8
                };
                (c, 255 - c, c / 2)
            } else {
                let base = (((x * 5 + (32 - y) * 3) as i16) + bright_delta).clamp(0, 255) as u8;
                (base, base.saturating_sub(10), base.saturating_sub(20))
            };
            raw.push(r);
            raw.push(g);
            raw.push(b);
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
    for &byte in &raw {
        s1 = (s1 + u32::from(byte)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    append_png_chunk(&mut png, b"IHDR", &ihdr);
    append_png_chunk(&mut png, b"IDAT", &zlib);
    append_png_chunk(&mut png, b"IEND", &[]);
    fs::write(path, png)?;
    Ok(())
}

/// 向 PNG 字节流写入带 CRC-32 校验和的区块。
fn append_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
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

/// 验证 FFI 句柄能完成相似图片第一阶段扫描、回传进度并在配置忽略规则后裁剪目标候选。
#[tokio::test]
async fn handle_prescan_similar_images_round_trip_and_ignore_filter() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let shot1 = root.join("vacation_01.png");
    let shot2 = root.join("vacation_02.png");
    let distinct = root.join("diagram_grid.png");
    write_test_png(&shot1, 0, false)?;
    write_test_png(&shot2, 18, false)?;
    write_test_png(&distinct, 0, true)?;

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let counter = Arc::new(AtomicUsize::new(0));
    let listener: Box<dyn ScanProgressListener> = Box::new(CountingSimilarProgressListener {
        events: Arc::clone(&counter),
    });

    let request = FfiSimilarImageScanRequest {
        scan_roots: vec![root.to_string_lossy().to_string()],
        time_window_secs: 86_400,
        max_hamming_distance: 12,
        operation_id: Some("ffi-similar-test".to_string()),
    };

    let report = handle
        .prescan_similar_images(request.clone(), Some(listener))
        .await?;
    assert!(counter.load(Ordering::SeqCst) >= 3);
    assert_eq!(report.total_images_scanned, 3);
    assert_eq!(report.buckets.len(), 1);
    assert_eq!(report.buckets[0].candidates.len(), 2);

    handle.add_ignore_rule(FfiNewIgnoreRule {
        scope: FfiIgnoreScope::Clutter,
        match_kind: FfiIgnoreMatchKind::PathPrefix,
        target: shot2.to_string_lossy().to_string(),
        note: Some("ignore shot2".to_string()),
    })?;

    let filtered = handle.prescan_similar_images(request, None).await?;
    assert!(filtered.buckets.is_empty());
    Ok(())
}
