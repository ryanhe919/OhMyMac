//! 验证文件粉碎底层防 TOCTOU 身份校验、取消信号识别及目录固定预检失败封闭路径。

use std::error::Error;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::AtomicBool;

use omm_domain::{DomainError, ShredOverwriteMode, ShredTargetKind};

use crate::shredder_dir::{dry_run_validate_pinned, shred_directory_at};
use crate::shredder_fd::pin_verified_dir;
use crate::shredder_guard::ValidatedShredTarget;

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证符号链接与常规文件防 TOCTOU 身份变更、硬链接拒止及覆写中途取消路径。
#[test]
fn unit_shredder_internal_toctou_hardlink_and_cancel_guards() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let parent_fd = pin_verified_dir(&root).map_err(|e| format!("pin failed: {e}"))?;

    let target_file = root.join("file.bin");
    let mut f = File::create(&target_file)?;
    f.write_all(&vec![0x11u8; 4096])?;
    f.sync_all()?;
    drop(f);

    let link = root.join("sym.lnk");
    std::os::unix::fs::symlink(&target_file, &link)?;
    let link_name = CString::new("sym.lnk")?;
    assert!(shred_symlink_at(parent_fd.raw(), &link_name, &link, (0, 0)).is_err());

    let missing_name = CString::new("absent.lnk")?;
    assert!(
        shred_symlink_at(
            parent_fd.raw(),
            &missing_name,
            &root.join("absent.lnk"),
            (0, 0)
        )
        .is_err()
    );

    let file_name = CString::new("file.bin")?;
    let cancel_false = AtomicBool::new(false);
    assert!(
        shred_regular_file_at(
            parent_fd.raw(),
            &file_name,
            &target_file,
            (0, 0),
            ShredOverwriteMode::SinglePassRandom,
            &cancel_false,
        )
        .is_err()
    );

    let meta = fs::symlink_metadata(&target_file)?;
    let real_dev_ino = (meta.dev(), meta.ino());
    fs::hard_link(&target_file, root.join("file_hl.bin"))?;
    assert!(
        shred_regular_file_at(
            parent_fd.raw(),
            &file_name,
            &target_file,
            real_dev_ino,
            ShredOverwriteMode::SinglePassRandom,
            &cancel_false,
        )
        .is_err()
    );
    fs::remove_file(root.join("file_hl.bin"))?;

    let cancel_true = AtomicBool::new(true);
    let cancelled_res = shred_regular_file_at(
        parent_fd.raw(),
        &file_name,
        &target_file,
        real_dev_ino,
        ShredOverwriteMode::SinglePassRandom,
        &cancel_true,
    );
    assert!(matches!(cancelled_res, Err(ref err) if is_cancelled_error(err)));
    assert!(!is_cancelled_error(&DomainError::InvalidArgument(
        "other".to_string()
    )));
    assert!(
        crate::shredder_lsof::detect_occupying_processes(&target_file, false, &cancel_true)
            .is_empty()
    );
    Ok(())
}

/// 验证目录固定预检与目录粉碎对缺失规范路径、缺失子目录、路径不匹配与身份变更的失败封闭拦截。
#[test]
fn unit_shredder_dir_internal_fail_closed_guards() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let sub = root.join("sub_dir");
    fs::create_dir_all(&sub)?;
    let parent_fd = pin_verified_dir(&root).map_err(|e| format!("pin failed: {e}"))?;
    let sub_name = CString::new("sub_dir")?;
    let missing_name = CString::new("missing_dir")?;
    let cancel = AtomicBool::new(false);

    let no_canon = ValidatedShredTarget {
        normalized_path: sub.clone(),
        canonical_parent: root.clone(),
        leaf_name: OsString::from("sub_dir"),
        canonical_path: None,
        expected_dev_ino: (0, 0),
        kind: ShredTargetKind::Directory,
        is_user_immutable: false,
        is_system_immutable: false,
    };
    let dry_no_canon = dry_run_validate_pinned(parent_fd.raw(), &sub_name, &no_canon, &cancel)?;
    assert!(!dry_no_canon.succeeded);
    assert!(
        shred_directory_at(
            parent_fd.raw(),
            &sub_name,
            &no_canon,
            ShredOverwriteMode::SinglePassRandom,
            &cancel,
        )
        .is_err()
    );

    let wrong_canon = ValidatedShredTarget {
        canonical_path: Some(root.join("other_dir")),
        ..no_canon.clone()
    };
    let dry_missing =
        dry_run_validate_pinned(parent_fd.raw(), &missing_name, &wrong_canon, &cancel)?;
    assert!(!dry_missing.succeeded);
    let dry_mismatch = dry_run_validate_pinned(parent_fd.raw(), &sub_name, &wrong_canon, &cancel)?;
    assert!(!dry_mismatch.succeeded);

    assert!(
        shred_directory_at(
            parent_fd.raw(),
            &missing_name,
            &wrong_canon,
            ShredOverwriteMode::SinglePassRandom,
            &cancel,
        )
        .is_err()
    );
    assert!(
        shred_directory_at(
            parent_fd.raw(),
            &sub_name,
            &wrong_canon,
            ShredOverwriteMode::SinglePassRandom,
            &cancel,
        )
        .is_err()
    );

    let wrong_dev_ino = ValidatedShredTarget {
        canonical_path: Some(sub.clone()),
        expected_dev_ino: (0, 0),
        ..no_canon
    };
    assert!(
        shred_directory_at(
            parent_fd.raw(),
            &sub_name,
            &wrong_dev_ino,
            ShredOverwriteMode::SinglePassRandom,
            &cancel,
        )
        .is_err()
    );
    Ok(())
}
