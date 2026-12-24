//! 验证 FFI 句柄的文件粉碎预检、未确认拒绝、真实执行、部分失败活动落盘与预取消契约。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use omm_ffi::{
    FfiActivityModule, FfiActivityStatus, FfiError, FfiShredOverwriteMode, FfiShredTargetSafety,
    OhMyMacCoreHandle,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证文件粉碎 FFI 句柄完整闭环：预检分类、拒绝未确认、正式粉碎及 SQLite 活动历史记录。
#[tokio::test]
async fn handle_shredder_inspect_confirm_gate_execute_and_activity_logging() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let valid_one = root.join("secret_a.bin");
    let valid_two = root.join("secret_b.bin");
    let evil_link = root.join("evil_hosts");
    fs::write(&valid_one, vec![0x5Au8; 16_384])?;
    fs::write(&valid_two, vec![0xA5u8; 8_192])?;
    symlink(Path::new("/etc/hosts"), &evil_link)?;

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let plan = handle
        .inspect_shred_targets(vec![
            valid_one.to_string_lossy().to_string(),
            "/System".to_string(),
            evil_link.to_string_lossy().to_string(),
        ])
        .await?;
    assert_eq!(plan.allowed_count, 1);
    assert_eq!(plan.blocked_count, 2);
    assert_eq!(plan.total_allowed_bytes, 16_384);
    assert!(plan.apfs_cow_notice.contains("APFS"));
    assert_eq!(plan.targets[0].safety, FfiShredTargetSafety::Allowed);
    assert!(matches!(
        plan.targets[1].safety,
        FfiShredTargetSafety::Blocked { .. }
    ));
    assert!(matches!(
        plan.targets[2].safety,
        FfiShredTargetSafety::Blocked { .. }
    ));

    let unconfirmed = handle
        .execute_shred_targets(
            vec![valid_one.to_string_lossy().to_string()],
            FfiShredOverwriteMode::SinglePassRandom,
            false,
            Some("ffi-shred-unconfirmed".to_string()),
            None,
        )
        .await;
    assert!(matches!(unconfirmed, Err(FfiError::InvalidArgument { .. })));
    assert!(valid_one.exists());

    let succeeded = handle
        .execute_shred_targets(
            vec![valid_one.to_string_lossy().to_string()],
            FfiShredOverwriteMode::ThreePassRandom,
            true,
            Some("ffi-shred-ok".to_string()),
            None,
        )
        .await?;
    assert!(!succeeded.dry_run);
    assert_eq!(succeeded.shredded_count, 1);
    assert_eq!(succeeded.failed_count, 0);
    assert_eq!(succeeded.total_shredded_bytes, 16_384);
    assert!(!valid_one.exists());

    let acts_ok = handle.list_activities(10, Some(FfiActivityModule::SpaceLens))?;
    assert_eq!(acts_ok.len(), 1);
    assert_eq!(acts_ok[0].action, "shred_files");
    assert_eq!(acts_ok[0].status, FfiActivityStatus::Succeeded);
    assert_eq!(acts_ok[0].reclaimed_bytes, 16_384);

    let partial = handle
        .execute_shred_targets(
            vec![
                valid_two.to_string_lossy().to_string(),
                "/System".to_string(),
            ],
            FfiShredOverwriteMode::SinglePassRandom,
            true,
            Some("ffi-shred-partial".to_string()),
            None,
        )
        .await?;
    assert_eq!(partial.shredded_count, 1);
    assert_eq!(partial.failed_count, 1);
    assert!(!valid_two.exists());

    let acts_partial = handle.list_activities(10, Some(FfiActivityModule::SpaceLens))?;
    assert_eq!(acts_partial.len(), 2);
    assert_eq!(acts_partial[0].action, "shred_files");
    assert_eq!(acts_partial[0].status, FfiActivityStatus::Partial);
    Ok(())
}

/// 验证当所有粉碎目标均被安全护栏拦截时记录状态为 `Failed` 的审计活动历史。
#[tokio::test]
async fn handle_shredder_records_failed_activity_when_all_targets_blocked() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let all_failed = handle
        .execute_shred_targets(
            vec!["/System".to_string()],
            FfiShredOverwriteMode::SinglePassRandom,
            true,
            Some("ffi-shred-all-failed".to_string()),
            None,
        )
        .await?;
    assert_eq!(all_failed.shredded_count, 0);
    assert_eq!(all_failed.failed_count, 1);

    let acts_failed = handle.list_activities(10, Some(FfiActivityModule::SpaceLens))?;
    assert_eq!(acts_failed.len(), 1);
    assert_eq!(acts_failed[0].action, "shred_files");
    assert_eq!(acts_failed[0].status, FfiActivityStatus::Failed);
    Ok(())
}

/// 验证预先取消的粉碎操作编号会立即中断任务且不修改磁盘上的原始目标文件。
#[tokio::test]
async fn handle_shredder_respects_precancelled_operation_id() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let file = root.join("cancel_me.bin");
    fs::write(&file, b"keep intact on cancel")?;

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let op_id = "ffi-shred-precancel".to_string();
    let _ = handle.cancel_operation(op_id.clone());

    let result = handle
        .execute_shred_targets(
            vec![file.to_string_lossy().to_string()],
            FfiShredOverwriteMode::SinglePassRandom,
            true,
            Some(op_id),
            None,
        )
        .await;
    assert!(result.is_err());
    assert!(file.exists());
    assert_eq!(fs::read(&file)?, b"keep intact on cancel");
    Ok(())
}
