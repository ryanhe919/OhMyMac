//! 验证文件粉碎机单轮/三轮随机覆写、目录递归粉碎、dry-run 零变更及 macOS `uchg` 自动解锁。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::atomic::AtomicBool;

use omm_domain::{ShredOverwriteMode, ShredTargetKind};
use omm_space::{execute_shred, inspect_shred_targets};

type TestResult = Result<(), Box<dyn Error>>;

#[cfg(target_os = "macos")]
const UF_IMMUTABLE_TEST_FLAG: u32 = 0x0000_0002; // macOS 测试锁定标志位 (uchg / UF_IMMUTABLE)

/// 验证 1 轮与 3 轮随机覆写及 0 字节文件均可正确粉碎并准确累计覆写字节数。
#[test]
fn unit_shred_single_pass_three_pass_and_empty_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let one_pass = root.join("secret_1pass.bin");
    let three_pass = root.join("secret_3pass.bin");
    let zero_file = root.join("empty.txt");
    fs::write(&one_pass, vec![0xAAu8; 80_000])?;
    fs::write(&three_pass, vec![0x55u8; 40_960])?;
    fs::write(&zero_file, b"")?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(
        &[one_pass.clone(), three_pass.clone(), zero_file.clone()],
        &cancel,
    )?;
    assert_eq!(plan.allowed_count, 3);
    assert_eq!(plan.blocked_count, 0);
    assert_eq!(plan.total_allowed_bytes, 120_960);
    assert!(plan.apfs_cow_notice.contains("APFS"));

    let rep1 = execute_shred(
        &[one_pass.clone(), zero_file.clone()],
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert!(!rep1.dry_run);
    assert_eq!(rep1.shredded_count, 2);
    assert_eq!(rep1.failed_count, 0);
    assert_eq!(rep1.total_shredded_bytes, 80_000);
    assert!(!one_pass.exists());
    assert!(!zero_file.exists());

    let rep3 = execute_shred(
        std::slice::from_ref(&three_pass),
        ShredOverwriteMode::ThreePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(rep3.mode, ShredOverwriteMode::ThreePassRandom);
    assert_eq!(rep3.shredded_count, 1);
    assert_eq!(rep3.failed_count, 0);
    assert_eq!(rep3.total_shredded_bytes, 40_960);
    assert!(!three_pass.exists());
    Ok(())
}

/// 验证目录递归粉碎会彻底抹除嵌套子文件与目录，同时绝不跟随或破坏目录外部符号链接目标。
#[test]
fn unit_shred_directory_recursive_preserves_external_symlink_target() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let outside = root.join("keep_me.txt");
    fs::write(&outside, b"must remain intact")?;

    let victim_dir = root.join("victim_tree");
    let nested = victim_dir.join("level1/level2");
    fs::create_dir_all(&nested)?;
    fs::write(victim_dir.join("top.bin"), vec![0x11u8; 8_192])?;
    fs::write(nested.join("deep.bin"), vec![0x22u8; 12_288])?;
    symlink(&outside, nested.join("external_ref"))?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(std::slice::from_ref(&victim_dir), &cancel)?;
    assert_eq!(plan.allowed_count, 1);
    assert_eq!(plan.targets[0].kind, ShredTargetKind::Directory);
    assert!(plan.targets[0].size_bytes >= 20_480);

    let report = execute_shred(
        std::slice::from_ref(&victim_dir),
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(report.shredded_count, 1);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.total_shredded_bytes, 20_480);
    assert!(!victim_dir.exists());
    assert_eq!(fs::read(&outside)?, b"must remain intact");
    Ok(())
}

/// 验证 dry-run 预演模式不对磁盘产生任何修改并保持原始文件内容完全不变。
#[test]
fn unit_shred_dry_run_leaves_files_untouched() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let target = root.join("keep_dry_run.txt");
    let payload = b"sensitive content preserved during dry run";
    fs::write(&target, payload)?;

    let cancel = AtomicBool::new(false);
    let report = execute_shred(
        std::slice::from_ref(&target),
        ShredOverwriteMode::ThreePassRandom,
        true,
        false,
        &cancel,
        |_| {},
    )?;
    assert!(report.dry_run);
    assert_eq!(report.shredded_count, 0);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.total_shredded_bytes, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert!(report.outcomes[0].succeeded);
    assert!(target.exists());
    assert_eq!(fs::read(&target)?, payload);
    Ok(())
}

/// 在 macOS 上为目标路径设置 `UF_IMMUTABLE` (`uchg`) 锁定标志以模拟访达“已锁定”文件。
#[cfg(target_os = "macos")]
fn lock_user_immutable(path: &std::path::Path) -> TestResult {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let rc = unsafe { libc::chflags(c_path.as_ptr(), UF_IMMUTABLE_TEST_FLAG) };
    if rc != 0 {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// 验证 macOS 真实 `UF_IMMUTABLE` (`uchg`) 锁定文件与锁定目录均可被检测并自动解锁后彻底粉碎。
#[cfg(target_os = "macos")]
#[test]
fn unit_shred_macos_unlocks_uf_immutable_file_and_directory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let locked_file = root.join("finder_locked.secret");
    fs::write(&locked_file, vec![0x7Au8; 16_384])?;
    lock_user_immutable(&locked_file)?;
    assert!(fs::remove_file(&locked_file).is_err());

    let locked_dir = root.join("locked_folder");
    fs::create_dir_all(&locked_dir)?;
    let locked_child = locked_dir.join("inner_locked.dat");
    fs::write(&locked_child, vec![0x3Cu8; 4_096])?;
    lock_user_immutable(&locked_child)?;
    lock_user_immutable(&locked_dir)?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&[locked_file.clone(), locked_dir.clone()], &cancel)?;
    assert_eq!(plan.allowed_count, 2);
    assert_eq!(plan.blocked_count, 0);
    assert!(plan.targets[0].is_user_immutable);
    assert!(!plan.targets[0].is_system_immutable);
    assert!(plan.targets[1].is_user_immutable);

    let report = execute_shred(
        &[locked_file.clone(), locked_dir.clone()],
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(report.shredded_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.total_shredded_bytes, 20_480);
    assert!(report.outcomes[0].unlocked_immutable);
    assert!(report.outcomes[1].unlocked_immutable);
    assert!(!locked_file.exists());
    assert!(!locked_dir.exists());
    Ok(())
}

/// 验证用户拥有的只读文件 (`0444`/`0400`) 与只读子目录 (`0555`) 可自动通过 `fchmod` 提权并完整粉碎。
#[test]
fn unit_shred_readonly_0444_file_and_0555_subdir_succeed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let ro_file = root.join("private_key.pem");
    fs::write(&ro_file, vec![0x61u8; 8_192])?;
    fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444))?;

    let ro_parent = root.join("readonly_tree");
    let ro_sub = ro_parent.join("inner_0555");
    fs::create_dir_all(&ro_sub)?;
    let ro_nested_file = ro_sub.join("cert.key");
    fs::write(&ro_nested_file, vec![0x62u8; 4_096])?;
    fs::set_permissions(&ro_nested_file, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555))?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&[ro_file.clone(), ro_parent.clone()], &cancel)?;
    assert_eq!(plan.allowed_count, 2);
    assert_eq!(plan.blocked_count, 0);

    let report = execute_shred(
        &[ro_file.clone(), ro_parent.clone()],
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(report.shredded_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.total_shredded_bytes, 12_288);
    assert!(!ro_file.exists());
    assert!(!ro_parent.exists());
    Ok(())
}
