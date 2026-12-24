//! 验证空间透镜硬链接去重、单层 Top-N 聚合、面包屑下钻、剪枝重算、取消控制与受限目录统计。

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use omm_domain::SpaceNodeKind;
use omm_scanner::file_disk_bytes;
use omm_space::{SpaceLensScanOptions, SpaceLensService};

type TestResult = Result<(), Box<dyn Error>>;

/// 写入指定字节数的合成文件并返回其磁盘实际占用字节数。
fn write_payload_file(path: &Path, byte_len: usize) -> Result<u64, Box<dyn Error>> {
    fs::write(path, vec![0x5Au8; byte_len])?;
    let meta = fs::symlink_metadata(path)?;
    Ok(file_disk_bytes(&meta))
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
