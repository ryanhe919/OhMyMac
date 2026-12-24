//! 验证空间透镜目录符号链接闭环免疫、受保护系统节点只读标记及路径穿越拒绝护栏。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use omm_domain::DomainError;
use omm_scanner::file_disk_bytes;
use omm_space::{SpaceLensScanOptions, SpaceLensService, should_skip_macos_virtual_path};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证目录树包含指向自身与根节点的符号链接闭环时绝不死循环且不重复统计空间。
#[tokio::test]
async fn symlink_directory_cycles_never_loop_or_inflate_size() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let sub_a = root.join("a");
    let sub_b = sub_a.join("b");
    fs::create_dir_all(&sub_b)?;

    let payload_path = sub_b.join("data.bin");
    fs::write(&payload_path, vec![1u8; 16_384])?;
    let expected = file_disk_bytes(&fs::symlink_metadata(&payload_path)?);

    symlink(&root, sub_b.join("loop_to_root"))?;
    symlink(&sub_a, sub_b.join("loop_to_parent"))?;
    symlink(&payload_path, root.join("link_to_file"))?;

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "sec-symlink-cycle".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    assert_eq!(index.summary().total_scanned_bytes, expected);
    let level = index.query_level(&sub_b, 20)?;
    assert_eq!(level.total_bytes, expected);
    Ok(())
}

/// 验证受安全护栏保护的仓库元数据目录及敏感符号链接在层级查询中被标记为只读受保护节点。
#[tokio::test]
async fn protected_nodes_are_flagged_read_only_with_reason() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir)?;
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n")?;
    symlink(Path::new("/System"), root.join("system_escape"))?;
    fs::write(root.join("normal.txt"), b"ok")?;

    let index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "sec-protected".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let level = index.query_level(&root, 20)?;
    let git_node = level
        .nodes
        .iter()
        .find(|n| n.name == ".git")
        .ok_or("missing .git node")?;
    assert!(git_node.is_protected);
    assert!(git_node.protection_reason.is_some());

    let escape_node = level
        .nodes
        .iter()
        .find(|n| n.name == "system_escape")
        .ok_or("missing system_escape node")?;
    assert!(escape_node.is_protected);
    assert!(escape_node.protection_reason.is_some());

    let normal_node = level
        .nodes
        .iter()
        .find(|n| n.name == "normal.txt")
        .ok_or("missing normal.txt node")?;
    assert!(!normal_node.is_protected);
    assert!(normal_node.protection_reason.is_none());
    Ok(())
}

/// 验证扫描入口、层级查询与剪枝接口严格拦截相对路径、空字节与目录穿越载荷。
#[tokio::test]
async fn path_traversal_and_escape_attempts_are_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let child = root.join("safe");
    fs::create_dir_all(&child)?;
    fs::write(child.join("file.txt"), b"hello")?;

    let traversal_scan = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.join("safe/../../etc"),
            session_id: "sec-bad-scan".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await;
    assert!(matches!(
        traversal_scan,
        Err(DomainError::ProtectedPath { .. })
    ));

    let relative_scan = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: Path::new("relative/dir").to_path_buf(),
            session_id: "sec-rel-scan".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await;
    assert!(matches!(
        relative_scan,
        Err(DomainError::InvalidArgument(_))
    ));

    let mut index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "sec-query".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;

    let bad_query_traversal = index.query_level(&root.join("safe/.."), 20);
    assert!(matches!(
        bad_query_traversal,
        Err(DomainError::ProtectedPath { .. })
    ));

    let sibling_path = Path::new(&format!("{}2", root.to_string_lossy())).to_path_buf();
    let bad_query_sibling = index.query_level(&sibling_path, 20);
    assert!(matches!(
        bad_query_sibling,
        Err(DomainError::InvalidArgument(_))
    ));

    let bad_query_nul = index.query_level(Path::new("/tmp/bad\0path"), 20);
    assert!(matches!(
        bad_query_nul,
        Err(DomainError::InvalidArgument(_))
    ));

    let bad_prune = index.prune_paths(&[format!("{}/safe/../../etc/hosts", root.display())]);
    assert!(matches!(bad_prune, Err(DomainError::ProtectedPath { .. })));
    Ok(())
}

/// 验证扫描启动卷 `/` 时的 macOS Firmlink 与伪文件系统排除名单拦截全部重复挂载与虚拟目录。
#[test]
fn macos_virtual_and_firmlink_exclusions_block_duplicate_mounts() {
    for excluded in [
        "/System/Volumes",
        "/System/Volumes/Data",
        "/Volumes",
        "/dev",
        "/net",
        "/home",
    ] {
        assert!(
            should_skip_macos_virtual_path(Path::new(excluded)),
            "expected {excluded} to be excluded on root scan"
        );
    }
    for allowed in [
        "/Users",
        "/Applications",
        "/Library",
        "/System/Applications",
    ] {
        assert!(
            !should_skip_macos_virtual_path(Path::new(allowed)),
            "expected {allowed} to remain scannable"
        );
    }
}
