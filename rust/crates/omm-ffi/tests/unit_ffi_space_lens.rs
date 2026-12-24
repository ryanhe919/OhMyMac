//! 验证 FFI 句柄的空间透镜扫描、单层懒加载查询、路径剪枝活动落盘、取消及越界路径拦截契约。

use std::error::Error;
use std::fs;

use omm_ffi::{
    FfiActivityModule, FfiActivityStatus, FfiError, FfiSpaceNodeKind, OhMyMacCoreHandle,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证空间透镜 FFI 句柄完成扫描、Top-N 聚合查询、全成功与部分失败剪枝及活动历史落盘。
#[tokio::test]
async fn handle_space_lens_scan_query_and_prune_round_trip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let media_dir = root.join("Media");
    let git_dir = root.join(".git");
    fs::create_dir_all(&media_dir)?;
    fs::create_dir_all(&git_dir)?;
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n")?;

    for idx in 1..=6usize {
        fs::write(
            media_dir.join(format!("clip_{idx}.bin")),
            vec![0x33u8; idx * 4_096],
        )?;
    }
    let big_file = root.join("archive.tar");
    fs::write(&big_file, vec![0x77u8; 65_536])?;

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let summary = handle
        .scan_space_lens(
            root.to_string_lossy().to_string(),
            Some("ffi-space-op-1".to_string()),
            None,
        )
        .await?;
    assert_eq!(summary.root_path, root.to_string_lossy());
    assert!(summary.total_scanned_bytes >= 65_536);

    let root_level = handle.query_space_lens_level(
        summary.session_id.clone(),
        root.to_string_lossy().to_string(),
        20,
    )?;
    let git_node = root_level
        .nodes
        .iter()
        .find(|n| n.name == ".git")
        .ok_or("missing .git node in FFI level view")?;
    assert!(git_node.is_protected);

    let media_level = handle.query_space_lens_level(
        summary.session_id.clone(),
        media_dir.to_string_lossy().to_string(),
        3,
    )?;
    assert_eq!(media_level.breadcrumbs.len(), 2);
    assert_eq!(media_level.nodes.len(), 4);
    assert_eq!(media_level.nodes[3].kind, FfiSpaceNodeKind::OtherAggregated);

    let after_prune = handle.prune_space_lens_paths(
        summary.session_id.clone(),
        vec![big_file.to_string_lossy().to_string()],
        0,
    )?;
    assert!(after_prune.total_scanned_bytes < summary.total_scanned_bytes);

    let activities = handle.list_activities(10, Some(FfiActivityModule::SpaceLens))?;
    assert_eq!(activities.len(), 1);
    assert_eq!(activities[0].action, "space_lens_trash");
    assert_eq!(activities[0].status, FfiActivityStatus::Succeeded);
    assert!(activities[0].reclaimed_bytes >= 65_536);

    let partial_target = media_dir.join("clip_1.bin");
    let _ = handle.prune_space_lens_paths(
        summary.session_id.clone(),
        vec![partial_target.to_string_lossy().to_string()],
        1,
    )?;
    let partial_activities = handle.list_activities(10, Some(FfiActivityModule::SpaceLens))?;
    assert_eq!(partial_activities.len(), 2);
    assert_eq!(partial_activities[0].status, FfiActivityStatus::Partial);
    Ok(())
}

/// 验证空间透镜 FFI 句柄拒绝路径穿越、过期会话查询以及预先取消的扫描任务。
#[tokio::test]
async fn handle_space_lens_rejects_traversal_stale_session_and_precancel() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let media_dir = root.join("Media");
    fs::create_dir_all(&media_dir)?;
    fs::write(media_dir.join("clip.bin"), vec![0x11u8; 4_096])?;

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let summary = handle
        .scan_space_lens(
            root.to_string_lossy().to_string(),
            Some("ffi-space-guards".to_string()),
            None,
        )
        .await?;

    assert!(matches!(
        handle.query_space_lens_level(
            summary.session_id.clone(),
            format!("{}/Media/../../etc", root.display()),
            10,
        ),
        Err(FfiError::ProtectedPath { .. })
    ));

    assert!(matches!(
        handle.query_space_lens_level(
            "stale-session-id".to_string(),
            root.to_string_lossy().to_string(),
            10,
        ),
        Err(FfiError::InvalidArgument { .. })
    ));

    let pre_cancel_id = "ffi-space-precancel".to_string();
    let _ = handle.cancel_operation(pre_cancel_id.clone());
    assert!(
        handle
            .scan_space_lens(
                root.to_string_lossy().to_string(),
                Some(pre_cancel_id),
                None,
            )
            .await
            .is_err()
    );
    Ok(())
}
