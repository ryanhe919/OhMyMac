//! 压力测试：验证 100,000+ 合成文件目录树并行扫描、精确总占用统计与有界时间单层 Top-N 查询。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use omm_domain::SpaceNodeKind;
use omm_scanner::file_disk_bytes;
use omm_space::{MAX_RETAINED_FILES_PER_DIR, SpaceLensScanOptions, SpaceLensService};

type TestResult = Result<(), Box<dyn Error>>;

const DIR_BUCKET_COUNT: usize = 200; // 压力测试顶层子目录数量
const ZERO_FILES_PER_DIR: usize = 500; // 每个子目录创建的轻量合成文件数量
const PAYLOAD_BYTES_PER_DIR: usize = 4_096; // 每个子目录主载荷文件字节数
const TOP_LEVEL_QUERY_LIMIT: usize = 25; // 单层 Top-N 查询上限
const MAX_SCAN_DURATION_MS: u128 = 30_000; // 10 万文件并行扫描允许的最大耗时上限毫秒
const MAX_QUERY_DURATION_MS: u128 = 500; // 单层 Top-N 懒加载查询允许的最大耗时上限毫秒
const MAX_100K_INDEX_MEMORY_BYTES: usize = 4 * 1024 * 1024; // 10 万文件索引允许的最大常驻内存估算字节上限
const SINGLE_DIR_TINY_FILES: usize = 20_000; // 单目录压力测试生成的海量极小文件数量
const SINGLE_DIR_LARGE_FILES: usize = 5; // 单目录压力测试生成的顶部大文件数量
const SUBDIR_FOLDED_FILES: usize = 1_000; // 嵌套子目录用于验证折叠剪枝的文件数量
const MAX_SINGLE_DIR_INDEX_MEMORY_BYTES: usize = 64 * 1024; // 2 万文件折叠后允许的最大索引内存字节上限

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
    let max_retained_nodes = expected_dirs + (DIR_BUCKET_COUNT * MAX_RETAINED_FILES_PER_DIR) as u64;
    assert!(index.node_count() as u64 <= max_retained_nodes);
    assert!((index.node_count() as u64) < expected_files + expected_dirs);
    let expected_folded =
        (DIR_BUCKET_COUNT * (ZERO_FILES_PER_DIR + 1 - MAX_RETAINED_FILES_PER_DIR)) as u64;
    assert_eq!(index.folded_file_count(), expected_folded);
    assert!(
        index.estimated_memory_bytes() < MAX_100K_INDEX_MEMORY_BYTES,
        "100k index memory {} exceeded {} bytes",
        index.estimated_memory_bytes(),
        MAX_100K_INDEX_MEMORY_BYTES
    );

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

    let bucket_zero = root.join("bucket_000");
    let bucket_level = index.query_level(&bucket_zero, 10)?;
    assert_eq!(bucket_level.nodes.len(), 11);
    assert_eq!(bucket_level.nodes[0].name, "payload_000.bin");
    let bucket_other = &bucket_level.nodes[10];
    assert_eq!(bucket_other.kind, SpaceNodeKind::OtherAggregated);
    assert_eq!(
        bucket_other.item_count,
        (ZERO_FILES_PER_DIR + 1 - 10) as u64
    );
    let bucket_sum: u64 = bucket_level.nodes.iter().map(|n| n.size_bytes).sum();
    assert_eq!(bucket_sum, bucket_level.total_bytes);
    Ok(())
}

/// 验证单目录两万极小文件与嵌套折叠子目录在扫描与剪枝后节点数、内存占用严格有界且统计精确。
#[tokio::test]
async fn stress_single_dir_20k_small_files_bounds_nodes_and_memory_with_exact_stats() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let nested = root.join("nested_dense");
    fs::create_dir_all(&nested)?;

    let mut expected_root_large: u64 = 0;
    let mut largest_file_path = root.join("large_05.bin");
    let mut largest_file_bytes: u64 = 0;
    for idx in 1..=SINGLE_DIR_LARGE_FILES {
        let p = root.join(format!("large_{idx:02}.bin"));
        fs::write(&p, vec![0x7Au8; idx * 16_384])?;
        let bytes = file_disk_bytes(&fs::symlink_metadata(&p)?);
        expected_root_large = expected_root_large.saturating_add(bytes);
        if idx == SINGLE_DIR_LARGE_FILES {
            largest_file_path = p;
            largest_file_bytes = bytes;
        }
    }
    for idx in 0..SINGLE_DIR_TINY_FILES {
        let _ = fs::File::create(root.join(format!("tiny_{idx:05}.tmp")))?;
    }
    let nested_payload = nested.join("nested_big.bin");
    fs::write(&nested_payload, vec![0x3Cu8; 32_768])?;
    let nested_bytes = file_disk_bytes(&fs::symlink_metadata(&nested_payload)?);
    for idx in 0..(SUBDIR_FOLDED_FILES - 1) {
        let _ = fs::File::create(nested.join(format!("n_{idx:04}.tmp")))?;
    }

    let expected_files =
        (SINGLE_DIR_TINY_FILES + SINGLE_DIR_LARGE_FILES + SUBDIR_FOLDED_FILES) as u64;
    let expected_bytes = expected_root_large.saturating_add(nested_bytes);

    let mut index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "stress-single-20k".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    assert_eq!(index.summary().total_files, expected_files);
    assert_eq!(index.summary().total_directories, 2);
    assert_eq!(index.summary().total_scanned_bytes, expected_bytes);
    let max_nodes = 2 + 2 * MAX_RETAINED_FILES_PER_DIR;
    assert!(index.node_count() <= max_nodes);
    assert_eq!(
        index.folded_file_count() + (index.node_count() as u64 - 2),
        expected_files
    );
    assert!(
        index.estimated_memory_bytes() < MAX_SINGLE_DIR_INDEX_MEMORY_BYTES,
        "20k single-dir index memory {} exceeded {} bytes",
        index.estimated_memory_bytes(),
        MAX_SINGLE_DIR_INDEX_MEMORY_BYTES
    );

    let root_level = index.query_level(&root, 10)?;
    assert_eq!(root_level.total_bytes, expected_bytes);
    assert_eq!(root_level.nodes[0].name, "large_05.bin");
    let root_other = root_level
        .nodes
        .last()
        .ok_or("missing OtherAggregated node")?;
    assert_eq!(root_other.kind, SpaceNodeKind::OtherAggregated);
    assert_eq!(
        root_other.item_count,
        (SINGLE_DIR_TINY_FILES + SINGLE_DIR_LARGE_FILES + 1 - 10) as u64
    );
    let root_sum: u64 = root_level.nodes.iter().map(|n| n.size_bytes).sum();
    assert_eq!(root_sum, expected_bytes);

    let after_file_prune = index.prune_paths(&[largest_file_path.to_string_lossy().to_string()])?;
    assert_eq!(after_file_prune.pruned_bytes, largest_file_bytes);
    assert_eq!(after_file_prune.summary.total_files, expected_files - 1);

    let after_dir_prune = index.prune_paths(&[nested.to_string_lossy().to_string()])?;
    assert_eq!(after_dir_prune.pruned_bytes, nested_bytes);
    assert_eq!(
        after_dir_prune.summary.total_files,
        expected_files - 1 - SUBDIR_FOLDED_FILES as u64
    );
    assert_eq!(after_dir_prune.summary.total_directories, 1);
    assert_eq!(
        index.folded_file_count(),
        (SINGLE_DIR_TINY_FILES + SINGLE_DIR_LARGE_FILES - MAX_RETAINED_FILES_PER_DIR) as u64
    );
    Ok(())
}
