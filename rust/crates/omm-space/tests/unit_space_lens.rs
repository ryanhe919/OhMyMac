//! 验证空间透镜硬链接去重、单层 Top-N 聚合、面包屑下钻、剪枝重算、取消控制与受限目录统计。

use std::error::Error;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use omm_domain::SpaceNodeKind;
use omm_space::{
    MAX_RETAINED_FILES_PER_DIR, ScannedVolumeHints, SpaceLensScanOptions, SpaceLensService,
    compute_volume_breakdown,
};

type TestResult = Result<(), Box<dyn Error>>;

const APFS_BLOCK_BYTES: u64 = 512; // 磁盘分配块字节大小基准

/// 写入指定字节数的合成文件并返回其磁盘实际块占用字节数。
fn write_payload_file(path: &Path, byte_len: usize) -> Result<u64, Box<dyn Error>> {
    fs::write(path, vec![0x5Au8; byte_len])?;
    let meta = fs::symlink_metadata(path)?;
    Ok(meta.blocks().saturating_mul(APFS_BLOCK_BYTES))
}

/// 验证同一文件创建多个硬链接时仅计费一次并准确累计硬链接去重次数。
#[tokio::test]
async fn hardlink_deduplication_counts_shared_blocks_once() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let dir_a = root.join("alpha");
    let dir_b = root.join("beta");
    fs::create_dir_all(&dir_a)?;
    fs::create_dir_all(&dir_b)?;

    let primary = dir_a.join("shared.bin");
    let single_size = write_payload_file(&primary, 65_536)?;
    fs::hard_link(&primary, dir_a.join("shared-copy-1.bin"))?;
    fs::hard_link(&primary, dir_b.join("shared-copy-2.bin"))?;

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-hardlink".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    assert_eq!(index.summary().total_files, 3);
    assert_eq!(index.summary().hardlink_dedup_count, 2);
    assert_eq!(index.summary().total_scanned_bytes, single_size);
    Ok(())
}

/// 验证单层 Top-N 查询按大小降序返回并将尾部合并为精确的聚合节点。
#[tokio::test]
async fn query_level_returns_top_n_plus_other_aggregated_bucket() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mut expected_total: u64 = 0;

    for idx in 1..=15usize {
        let size = write_payload_file(&root.join(format!("item_{idx:02}.dat")), idx * 4_096)?;
        expected_total = expected_total.saturating_add(size);
    }

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-top-n".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let level = index.query_level(&root, 5)?;
    assert_eq!(level.total_bytes, expected_total);
    assert_eq!(level.nodes.len(), 6);
    assert_eq!(level.nodes[0].name, "item_15.dat");
    assert_eq!(level.nodes[4].name, "item_11.dat");
    assert_eq!(level.nodes[5].kind, SpaceNodeKind::OtherAggregated);
    assert_eq!(level.nodes[5].item_count, 10);

    let summed: u64 = level.nodes.iter().map(|node| node.size_bytes).sum();
    assert_eq!(summed, level.total_bytes);
    for pair in level.nodes[..5].windows(2) {
        assert!(pair[0].size_bytes >= pair[1].size_bytes);
    }
    Ok(())
}

/// 验证多级目录懒加载的面包屑路径链、父目录回退与应用包节点识别。
#[tokio::test]
async fn breadcrumbs_app_bundle_detection_and_drill_down() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let nested = root.join("Projects").join("Media");
    let app_dir = root.join("Demo.app").join("Contents");
    fs::create_dir_all(&nested)?;
    fs::create_dir_all(&app_dir)?;

    let video_size = write_payload_file(&nested.join("clip.mov"), 32_768)?;
    let app_bin_size = write_payload_file(&app_dir.join("binary"), 16_384)?;

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-breadcrumbs".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let root_view = index.query_level(&root, 20)?;
    assert!(root_view.parent_path.is_none());
    assert_eq!(root_view.breadcrumbs.len(), 1);
    let app_node = root_view
        .nodes
        .iter()
        .find(|n| n.name == "Demo.app")
        .ok_or("missing Demo.app node")?;
    assert_eq!(app_node.kind, SpaceNodeKind::AppBundle);
    assert_eq!(app_node.size_bytes, app_bin_size);

    let nested_view = index.query_level(&nested, 20)?;
    assert_eq!(nested_view.breadcrumbs.len(), 3);
    assert_eq!(nested_view.breadcrumbs[1].name, "Projects");
    assert_eq!(nested_view.breadcrumbs[2].name, "Media");
    assert_eq!(
        nested_view.parent_path.as_deref(),
        Some(root.join("Projects").to_string_lossy().as_ref())
    );
    assert_eq!(nested_view.total_bytes, video_size);
    Ok(())
}

/// 验证剪枝移除多级路径时即时向上重算父目录与汇总大小且不重复扣减重叠祖先子孙。
#[tokio::test]
async fn prune_paths_updates_sizes_without_double_subtracting_nested_targets() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let folder = root.join("Archives");
    fs::create_dir_all(&folder)?;

    let file_a = folder.join("a.bin");
    let file_b = folder.join("b.bin");
    let keep_file = root.join("keep.bin");
    let size_a = write_payload_file(&file_a, 24_576)?;
    let size_b = write_payload_file(&file_b, 16_384)?;
    let size_keep = write_payload_file(&keep_file, 8_192)?;

    let mut index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-prune".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let outcome = index.prune_paths(&[
        folder.to_string_lossy().to_string(),
        file_a.to_string_lossy().to_string(),
    ])?;

    assert_eq!(outcome.pruned_count, 1);
    assert_eq!(outcome.pruned_bytes, size_a + size_b);
    assert_eq!(outcome.summary.total_scanned_bytes, size_keep);
    assert_eq!(outcome.summary.total_files, 1);

    let refreshed = index.query_level(&root, 20)?;
    assert_eq!(refreshed.total_bytes, size_keep);
    assert_eq!(refreshed.nodes.len(), 1);
    assert_eq!(refreshed.nodes[0].name, "keep.bin");
    Ok(())
}

/// 验证提前触发取消标志时扫描立即终止并返回取消错误。
#[tokio::test]
async fn pre_cancelled_scan_aborts_immediately() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    write_payload_file(&root.join("sample.bin"), 4_096)?;

    let cancel_flag = Arc::new(AtomicBool::new(true));
    let result = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root,
            session_id: "unit-cancel".to_string(),
            cancel_flag,
        },
        |_| {},
    )
    .await;

    assert!(result.is_err());
    Ok(())
}

/// 验证遇到无权限读取目录时记录受限目录计数而不中断整体扫描流程。
#[tokio::test]
async fn permission_denied_directory_is_recorded_without_aborting_scan() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let readable = root.join("public");
    let locked = root.join("locked");
    fs::create_dir_all(&readable)?;
    fs::create_dir_all(&locked)?;
    let expected = write_payload_file(&readable.join("visible.bin"), 8_192)?;

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
    let actually_denied = fs::read_dir(&locked).is_err();

    let scan_result = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-restricted".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await;

    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
    let index = scan_result?;
    assert_eq!(index.summary().total_scanned_bytes, expected);
    if actually_denied {
        assert_eq!(index.summary().restricted_dir_count, 1);
        let level = index.query_level(&root, 20)?;
        let locked_node = level
            .nodes
            .iter()
            .find(|n| n.name == "locked")
            .ok_or("missing locked dir node")?;
        assert!(locked_node.is_restricted);
    }
    Ok(())
}

/// 验证 8 MiB 空洞稀疏文件按真实块分配计费而不回退为膨胀的逻辑文件长度。
#[tokio::test]
async fn sparse_file_reports_allocated_blocks_below_apparent_size() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let sparse_path = root.join("virtual-disk.raw");
    let apparent_len: u64 = 8 * 1024 * 1024;
    let file = fs::File::create(&sparse_path)?;
    file.set_len(apparent_len)?;
    drop(file);

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-sparse".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let level = index.query_level(&root, 20)?;
    let node = level
        .nodes
        .iter()
        .find(|n| n.name == "virtual-disk.raw")
        .ok_or("missing sparse file node")?;
    assert_eq!(node.apparent_size_bytes, apparent_len);
    assert!(node.size_bytes < node.apparent_size_bytes);
    assert_eq!(index.summary().total_scanned_bytes, node.size_bytes);
    Ok(())
}

/// 验证超深层嵌套目录（120 层）通过显式堆栈扫描完整通过且无线程栈溢出风险。
#[tokio::test]
async fn deeply_nested_directory_tree_scans_iteratively_without_stack_overflow() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mut deep = root.clone();
    for depth in 0..120usize {
        deep.push(format!("d{depth}"));
    }
    fs::create_dir_all(&deep)?;
    let leaf_bytes = write_payload_file(&deep.join("leaf.bin"), 8_192)?;

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-deep".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    assert_eq!(index.summary().total_files, 1);
    assert_eq!(index.summary().total_directories, 121);
    assert_eq!(index.summary().total_scanned_bytes, leaf_bytes);
    let deep_level = index.query_level(&deep, 10)?;
    assert_eq!(deep_level.breadcrumbs.len(), 121);
    assert_eq!(deep_level.total_bytes, leaf_bytes);
    Ok(())
}

/// 验证剪枝包含嵌套子应用包的外层 `.app` 时仅扣减一次 `apps_bytes` 而不重复扣减。
#[tokio::test]
async fn pruning_nested_app_bundles_never_double_subtracts_app_bytes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let outer_bin_dir = root.join("Outer.app/Contents/MacOS");
    let inner_bin_dir = root.join("Outer.app/Contents/Helpers/Inner.app/Contents/MacOS");
    let peer_app_dir = root.join("Peer.app/Contents/MacOS");
    fs::create_dir_all(&outer_bin_dir)?;
    fs::create_dir_all(&inner_bin_dir)?;
    fs::create_dir_all(&peer_app_dir)?;

    let outer_bin = write_payload_file(&outer_bin_dir.join("outer"), 16_384)?;
    let inner_bin = write_payload_file(&inner_bin_dir.join("inner"), 32_768)?;
    let peer_bin = write_payload_file(&peer_app_dir.join("peer"), 24_576)?;

    let mut index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-nested-app".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let expected_outer = outer_bin + inner_bin;
    assert_eq!(
        index.summary().volume_breakdown.apps_bytes,
        expected_outer + peer_bin
    );

    let outcome = index.prune_paths(&[root.join("Outer.app").to_string_lossy().to_string()])?;
    assert_eq!(outcome.pruned_bytes, expected_outer);
    assert_eq!(outcome.summary.volume_breakdown.apps_bytes, peer_bin);
    Ok(())
}

/// 验证卷空间构成按 `/`、`/Applications`、`/System` 与用户路径诚实归类且总和守恒。
#[test]
fn compute_volume_breakdown_classifies_scopes_honestly_and_conserves_totals() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let user_breakdown = compute_volume_breakdown(
        &root,
        ScannedVolumeHints {
            total_scanned_bytes: 120_000,
            scanned_app_bytes: 40_000,
            root_users_bytes: None,
            root_applications_bytes: None,
        },
    );
    assert!(user_breakdown.total_bytes > 0);
    assert_eq!(
        user_breakdown.used_bytes + user_breakdown.available_bytes,
        user_breakdown.total_bytes
    );
    assert_eq!(
        user_breakdown.apps_bytes
            + user_breakdown.user_bytes
            + user_breakdown.system_bytes
            + user_breakdown.purgeable_bytes,
        user_breakdown.used_bytes
    );

    let apps_breakdown = compute_volume_breakdown(
        Path::new("/Applications"),
        ScannedVolumeHints {
            total_scanned_bytes: 500_000,
            scanned_app_bytes: 450_000,
            root_users_bytes: None,
            root_applications_bytes: None,
        },
    );
    assert_eq!(apps_breakdown.user_bytes, 0);
    assert_eq!(apps_breakdown.apps_bytes, 500_000);

    let root_breakdown = compute_volume_breakdown(
        Path::new("/"),
        ScannedVolumeHints {
            total_scanned_bytes: 900_000,
            scanned_app_bytes: 200_000,
            root_users_bytes: Some(500_000),
            root_applications_bytes: Some(250_000),
        },
    );
    assert_eq!(root_breakdown.apps_bytes, 250_000);
    assert_eq!(root_breakdown.user_bytes, 500_000);
    Ok(())
}

/// 验证超出单目录上限的密集文件目录在折叠后保持精确总字节、准确 Top-N 聚合与完整剪枝扣减。
#[tokio::test]
async fn folded_dense_directory_preserves_exact_totals_query_and_prune_semantics() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let dense = root.join("dense");
    fs::create_dir_all(&dense)?;

    let keep_size = write_payload_file(&root.join("keep.bin"), 8_192)?;
    let mut dense_total: u64 = 0;
    let mut top_file_size: u64 = 0;
    for idx in 1..=10usize {
        let sz = write_payload_file(&dense.join(format!("big_{idx:02}.bin")), idx * 8_192)?;
        dense_total = dense_total.saturating_add(sz);
        if idx == 10 {
            top_file_size = sz;
        }
    }
    let small_count = MAX_RETAINED_FILES_PER_DIR + 110;
    for idx in 0..small_count {
        let sz = write_payload_file(&dense.join(format!("small_{idx:03}.txt")), 512)?;
        dense_total = dense_total.saturating_add(sz);
    }

    let dense_file_count = (10 + small_count) as u64;
    let mut index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "unit-folded-dense".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    assert_eq!(index.summary().total_files, dense_file_count + 1);
    assert_eq!(index.summary().total_directories, 2);
    assert_eq!(index.summary().total_scanned_bytes, dense_total + keep_size);
    assert_eq!(index.node_count(), 3 + MAX_RETAINED_FILES_PER_DIR);
    assert_eq!(
        index.folded_file_count(),
        dense_file_count - MAX_RETAINED_FILES_PER_DIR as u64
    );

    let dense_view = index.query_level(&dense, 15)?;
    assert_eq!(dense_view.total_bytes, dense_total);
    assert_eq!(dense_view.nodes.len(), 16);
    assert_eq!(dense_view.nodes[0].name, "big_10.bin");
    assert_eq!(dense_view.nodes[9].name, "big_01.bin");
    let other = &dense_view.nodes[15];
    assert_eq!(other.kind, SpaceNodeKind::OtherAggregated);
    assert_eq!(other.item_count, dense_file_count - 15);
    let view_sum: u64 = dense_view.nodes.iter().map(|n| n.size_bytes).sum();
    assert_eq!(view_sum, dense_total);

    let prune_top = index.prune_paths(&[dense.join("big_10.bin").to_string_lossy().to_string()])?;
    assert_eq!(prune_top.pruned_bytes, top_file_size);
    assert_eq!(prune_top.summary.total_files, dense_file_count);

    let prune_dir = index.prune_paths(&[dense.to_string_lossy().to_string()])?;
    assert_eq!(prune_dir.pruned_bytes, dense_total - top_file_size);
    assert_eq!(prune_dir.summary.total_files, 1);
    assert_eq!(prune_dir.summary.total_directories, 1);
    assert_eq!(prune_dir.summary.total_scanned_bytes, keep_size);
    assert_eq!(index.folded_file_count(), 0);
    Ok(())
}
