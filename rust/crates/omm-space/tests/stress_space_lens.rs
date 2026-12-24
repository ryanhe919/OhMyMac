//! 压力测试：验证 100,000+ 合成文件目录树并行扫描、精确总占用统计与有界时间单层 Top-N 查询。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use omm_domain::SpaceNodeKind;
use omm_scanner::file_disk_bytes;
use omm_space::{SpaceLensScanOptions, SpaceLensService};

type TestResult = Result<(), Box<dyn Error>>;

const DIR_BUCKET_COUNT: usize = 200; // 压力测试顶层子目录数量
const ZERO_FILES_PER_DIR: usize = 500; // 每个子目录创建的轻量合成文件数量
const PAYLOAD_BYTES_PER_DIR: usize = 4_096; // 每个子目录主载荷文件字节数
const TOP_LEVEL_QUERY_LIMIT: usize = 25; // 单层 Top-N 查询上限
const MAX_SCAN_DURATION_MS: u128 = 30_000; // 10 万文件并行扫描允许的最大耗时上限毫秒
const MAX_QUERY_DURATION_MS: u128 = 500; // 单层 Top-N 懒加载查询允许的最大耗时上限毫秒

/// 并行创建指定目录分桶内的全部合成文件并返回该分桶总磁盘占用字节数。
fn populate_bucket_dir(bucket_dir: &Path, bucket_idx: usize) -> Result<u64, String> {
    fs::create_dir_all(bucket_dir).map_err(|err| err.to_string())?;
    let payload_path = bucket_dir.join(format!("payload_{bucket_idx:03}.bin"));
    let payload_len = PAYLOAD_BYTES_PER_DIR + (bucket_idx % 8) * 512;
    fs::write(&payload_path, vec![0xA5u8; payload_len]).map_err(|err| err.to_string())?;
    let meta = fs::symlink_metadata(&payload_path).map_err(|err| err.to_string())?;
    let bytes = file_disk_bytes(&meta);

    for file_idx in 0..ZERO_FILES_PER_DIR {
        let p = bucket_dir.join(format!("f_{file_idx:03}.tmp"));
        let _ = fs::File::create(&p).map_err(|err| err.to_string())?;
    }
    Ok(bytes)
}

/// 在临时目录下多线程构建 100,200 个真实合成文件并返回精确物理字节总计。
fn build_hundred_thousand_file_tree(root: &Path) -> Result<u64, Box<dyn Error>> {
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let chunk_size = DIR_BUCKET_COUNT.div_ceil(worker_count);
    let mut totals: Vec<Result<u64, String>> = Vec::with_capacity(worker_count);

    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk_idx in 0..worker_count {
            let start = chunk_idx * chunk_size;
            let end = ((chunk_idx + 1) * chunk_size).min(DIR_BUCKET_COUNT);
            if start >= end {
                continue;
            }
            handles.push(scope.spawn(move || -> Result<u64, String> {
                let mut sum: u64 = 0;
                for idx in start..end {
                    let dir = root.join(format!("bucket_{idx:03}"));
                    sum = sum.saturating_add(populate_bucket_dir(&dir, idx)?);
                }
                Ok(sum)
            }));
        }
        for handle in handles {
            match handle.join() {
                Ok(res) => totals.push(res),
                Err(_) => totals.push(Err("stress generator thread panicked".to_string())),
            }
        }
    });

    let mut grand_total: u64 = 0;
    for res in totals {
        grand_total = grand_total.saturating_add(res?);
    }
    Ok(grand_total)
}

/// 验证 100,200 文件目录树的并行索引、精确字节总计、低内存连续数组及毫秒级单层 Top-N 查询。
#[tokio::test]
async fn stress_scan_100k_files_and_query_top_n_in_bounded_time() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let expected_bytes = build_hundred_thousand_file_tree(&root)?;
    let expected_files = (DIR_BUCKET_COUNT * (ZERO_FILES_PER_DIR + 1)) as u64;
    let expected_dirs = (DIR_BUCKET_COUNT + 1) as u64;

    let scan_start = Instant::now();
    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "stress-100k".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;
    let scan_elapsed_ms = scan_start.elapsed().as_millis();

    assert!(
        scan_elapsed_ms < MAX_SCAN_DURATION_MS,
        "100k scan took {scan_elapsed_ms}ms, exceeding {MAX_SCAN_DURATION_MS}ms"
    );
    assert_eq!(index.summary().total_files, expected_files);
    assert_eq!(index.summary().total_directories, expected_dirs);
    assert_eq!(index.summary().total_scanned_bytes, expected_bytes);
    assert_eq!(index.node_count() as u64, expected_files + expected_dirs);

    let query_start = Instant::now();
    let level = index.query_level(&root, TOP_LEVEL_QUERY_LIMIT)?;
    let query_elapsed_ms = query_start.elapsed().as_millis();

    assert!(
        query_elapsed_ms < MAX_QUERY_DURATION_MS,
        "Top-N query took {query_elapsed_ms}ms, exceeding {MAX_QUERY_DURATION_MS}ms"
    );
    assert_eq!(level.nodes.len(), TOP_LEVEL_QUERY_LIMIT + 1);
    assert_eq!(level.total_bytes, expected_bytes);
    let other_node = &level.nodes[TOP_LEVEL_QUERY_LIMIT];
    assert_eq!(other_node.kind, SpaceNodeKind::OtherAggregated);
    assert_eq!(
        other_node.item_count,
        (DIR_BUCKET_COUNT - TOP_LEVEL_QUERY_LIMIT) as u64
    );
    let summed: u64 = level.nodes.iter().map(|n| n.size_bytes).sum();
    assert_eq!(summed, expected_bytes);
    Ok(())
}
