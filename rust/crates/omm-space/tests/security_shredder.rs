//! 验证文件粉碎机针对路径穿越、受保护系统路径、符号链接逃逸、目录环与未确认执行的不可绕过安全护栏。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use omm_domain::{DomainError, ShredOverwriteMode, ShredTargetKind};
use omm_space::{execute_shred, inspect_shred_targets};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证词法路径穿越、相对路径、空路径、空字节与尾部斜杠绕过均被严格拦截。
#[test]
fn security_shredder_rejects_traversal_relative_empty_and_trailing_slash_bypasses() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let sub = root.join("sub");
    fs::create_dir_all(&sub)?;

    let bad_paths = vec![
        PathBuf::from(""),
        PathBuf::from("   "),
        PathBuf::from("relative/secret.txt"),
        PathBuf::from("~"),
        PathBuf::from("~/Documents/a.txt"),
        root.join("sub/../../etc/hosts"),
        root.join("sub/./file.txt"),
        PathBuf::from("/tmp/bad\0null"),
        PathBuf::from("/System///"),
        PathBuf::from("/Library/"),
        PathBuf::from("/Applications/"),
    ];

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&bad_paths, &cancel)?;
    assert_eq!(plan.allowed_count, 0);
    assert_eq!(plan.blocked_count as usize, bad_paths.len());
    for target in &plan.targets {
        assert!(
            !target.safety.is_allowed(),
            "expected blocked target for {}",
            target.path
        );
    }

    let exec = execute_shred(
        &bad_paths,
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(exec.shredded_count, 0);
    assert_eq!(exec.failed_count as usize, bad_paths.len());
    Ok(())
}

/// 验证指向受保护系统文件与凭据目录的符号链接（含相对与悬空链接）及祖先符号链接逃逸均被阻断且目标毫发无损。
#[test]
fn security_shredder_blocks_symlinks_to_protected_paths_and_ancestor_escapes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let link_hosts = root.join("link_to_hosts");
    symlink(Path::new("/etc/hosts"), &link_hosts)?;

    let link_system = root.join("link_to_system");
    symlink(Path::new("/System"), &link_system)?;

    let link_relative_escape = root.join("link_relative_etc");
    symlink(
        Path::new("../../../../../../../../etc/hosts"),
        &link_relative_escape,
    )?;

    let link_dangling_sys = root.join("link_dangling_system");
    symlink(
        Path::new("/System/Library/NonExistentTarget"),
        &link_dangling_sys,
    )?;

    let ancestor_escape = root.join("escape_etc_dir");
    symlink(Path::new("/etc"), &ancestor_escape)?;
    let via_ancestor_escape = ancestor_escape.join("hosts");

    let mut targets = vec![
        link_hosts.clone(),
        link_system.clone(),
        link_relative_escape.clone(),
        link_dangling_sys.clone(),
        via_ancestor_escape,
    ];

    if let Some(home) = std::env::var_os("HOME") {
        let link_ssh = root.join("link_to_ssh");
        symlink(PathBuf::from(&home).join(".ssh"), &link_ssh)?;
        let link_claude = root.join("link_to_claude");
        symlink(
            PathBuf::from(&home).join(".claude/settings.json"),
            &link_claude,
        )?;
        targets.push(link_ssh);
        targets.push(link_claude);
    }

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&targets, &cancel)?;
    assert_eq!(plan.allowed_count, 0);
    assert_eq!(plan.blocked_count as usize, targets.len());

    let exec = execute_shred(
        &targets,
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(exec.shredded_count, 0);
    assert_eq!(exec.failed_count as usize, targets.len());
    assert!(Path::new("/etc/hosts").exists());
    assert!(fs::symlink_metadata(&link_hosts).is_ok());
    Ok(())
}

/// 验证指向普通同级文件的符号链接在允许时仅解除链接自身，绝不覆写或删改目标文件内容。
#[test]
fn security_shredder_unlinks_ordinary_symlink_without_touching_target() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let sibling = root.join("precious_sibling.txt");
    let content = b"ordinary target content must stay 100% intact";
    fs::write(&sibling, content)?;

    let safe_link = root.join("shortcut_to_sibling");
    symlink(&sibling, &safe_link)?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(std::slice::from_ref(&safe_link), &cancel)?;
    assert_eq!(plan.allowed_count, 1);
    assert_eq!(plan.targets[0].kind, ShredTargetKind::Symlink);

    let exec = execute_shred(
        std::slice::from_ref(&safe_link),
        ShredOverwriteMode::ThreePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(exec.shredded_count, 1);
    assert_eq!(exec.failed_count, 0);
    assert_eq!(exec.total_shredded_bytes, 0);
    assert!(fs::symlink_metadata(&safe_link).is_err());
    assert!(sibling.exists());
    assert_eq!(fs::read(&sibling)?, content);
    Ok(())
}

/// 验证包含指向自身与根目录符号链接环的目录在预检和粉碎时绝不无限递归或逃逸根目录。
#[test]
fn security_shredder_handles_directory_symlink_loops_safely() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let outside_keep = root.join("outside_anchor.txt");
    fs::write(&outside_keep, b"anchor stays safe")?;

    let loop_dir = root.join("cyclic_dir");
    let child_dir = loop_dir.join("nested");
    fs::create_dir_all(&child_dir)?;
    fs::write(child_dir.join("payload.bin"), vec![0x99u8; 4_096])?;
    symlink(&loop_dir, loop_dir.join("loop_self"))?;
    symlink(&loop_dir, child_dir.join("loop_parent"))?;
    symlink(&root, child_dir.join("escape_parent_root"))?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(std::slice::from_ref(&loop_dir), &cancel)?;
    assert_eq!(plan.allowed_count, 1);
    assert!(plan.targets[0].size_bytes >= 4_096);

    let exec = execute_shred(
        std::slice::from_ref(&loop_dir),
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(exec.shredded_count, 1);
    assert_eq!(exec.failed_count, 0);
    assert_eq!(exec.total_shredded_bytes, 4_096);
    assert!(!loop_dir.exists());
    assert_eq!(fs::read(&outside_keep)?, b"anchor stays safe");
    Ok(())
}

/// 验证未传入显式不可逆确认标志 (`confirmed_irreversible = false`) 时硬门控拒绝执行且原文件完好。
#[test]
fn security_shredder_hard_refuses_unconfirmed_execution() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let file = root.join("protected_by_gate.txt");
    fs::write(&file, b"untouched without explicit confirmation")?;

    let cancel = AtomicBool::new(false);
    let result = execute_shred(
        std::slice::from_ref(&file),
        ShredOverwriteMode::SinglePassRandom,
        false,
        false,
        &cancel,
        |_| {},
    );
    assert!(matches!(result, Err(DomainError::InvalidArgument(_))));
    assert!(file.exists());
    assert_eq!(fs::read(&file)?, b"untouched without explicit confirmation");
    Ok(())
}

/// 验证系统关键根目录、用户敏感/AI 目录及当前运行中的 OhMyMac 自身可执行文件均被严格拦截。
#[test]
fn security_shredder_blocks_system_user_ai_and_self_executable_paths() -> TestResult {
    let mut protected = vec![
        PathBuf::from("/"),
        PathBuf::from("/System"),
        PathBuf::from("/System/Library"),
        PathBuf::from("/Library"),
        PathBuf::from("/Applications"),
        PathBuf::from("/usr"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/etc"),
        PathBuf::from("/var"),
        PathBuf::from("/private"),
        PathBuf::from("/Volumes/.timemachine"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        protected.push(home_dir.clone());
        protected.push(home_dir.join("Library"));
        protected.push(home_dir.join(".ssh"));
        protected.push(home_dir.join(".ssh/id_ed25519"));
        protected.push(home_dir.join(".gnupg"));
        protected.push(home_dir.join(".claude"));
        protected.push(home_dir.join(".claude/credentials.json"));
        protected.push(home_dir.join(".codex"));
        protected.push(home_dir.join(".gemini"));
    }
    if let Ok(self_exe) = std::env::current_exe() {
        protected.push(self_exe);
    }

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&protected, &cancel)?;
    assert_eq!(plan.allowed_count, 0);
    assert_eq!(plan.blocked_count as usize, protected.len());
    for target in &plan.targets {
        assert!(
            !target.safety.is_allowed(),
            "expected protected path to be blocked: {}",
            target.path
        );
    }
    Ok(())
}

/// 验证同卷硬链接 (`nlink > 1`) 无论单独指定还是嵌套在目录中均被拦截且原文件 100% 完好无损。
#[test]
fn security_shredder_blocks_hardlinks_standalone_and_nested() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let original = root.join("protected_origin.key");
    let content = b"critical secret key content must never be overwritten via hardlink";
    fs::write(&original, content)?;

    let standalone_hl = root.join("alias_hardlink.key");
    fs::hard_link(&original, &standalone_hl)?;

    let nested_dir = root.join("dir_with_hardlink");
    fs::create_dir_all(&nested_dir)?;
    fs::write(nested_dir.join("normal.txt"), b"ordinary sibling")?;
    fs::hard_link(&original, nested_dir.join("nested_hl.key"))?;

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&[standalone_hl.clone(), nested_dir.clone()], &cancel)?;
    assert_eq!(plan.allowed_count, 0);
    assert_eq!(plan.blocked_count, 2);

    let dry_report = execute_shred(
        &[standalone_hl.clone(), nested_dir.clone()],
        ShredOverwriteMode::SinglePassRandom,
        true,
        false,
        &cancel,
        |_| {},
    )?;
    assert_eq!(dry_report.failed_count, 2);

    let exec_report = execute_shred(
        &[standalone_hl.clone(), nested_dir.clone()],
        ShredOverwriteMode::ThreePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(exec_report.shredded_count, 0);
    assert_eq!(exec_report.failed_count, 2);
    assert!(original.exists());
    assert_eq!(fs::read(&original)?, content);
    assert!(nested_dir.join("normal.txt").exists());
    Ok(())
}

/// 验证命名管道 (FIFO) 特殊文件不会阻塞线程且目录预检在发生任何标志/内容修改前即阻断整个目录。
#[test]
fn security_shredder_blocks_fifo_and_mutates_nothing_before_preflight() -> TestResult {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let standalone_fifo = root.join("standalone.fifo");
    let c_standalone = CString::new(standalone_fifo.as_os_str().as_bytes())?;
    assert_eq!(unsafe { libc::mkfifo(c_standalone.as_ptr(), 0o600) }, 0);

    let dir_with_fifo = root.join("dir_with_fifo");
    fs::create_dir_all(&dir_with_fifo)?;
    let sibling = dir_with_fifo.join("untouched.txt");
    fs::write(&sibling, b"untouched sibling payload")?;
    let nested_fifo = dir_with_fifo.join("pipe.fifo");
    let c_nested = CString::new(nested_fifo.as_os_str().as_bytes())?;
    assert_eq!(unsafe { libc::mkfifo(c_nested.as_ptr(), 0o600) }, 0);

    #[cfg(target_os = "macos")]
    {
        let c_dir = CString::new(dir_with_fifo.as_os_str().as_bytes())?;
        assert_eq!(unsafe { libc::chflags(c_dir.as_ptr(), 0x0000_0002) }, 0);
    }

    let cancel = AtomicBool::new(false);
    let plan = inspect_shred_targets(&[standalone_fifo.clone(), dir_with_fifo.clone()], &cancel)?;
    assert_eq!(plan.allowed_count, 0);
    assert_eq!(plan.blocked_count, 2);

    let dry = execute_shred(
        &[standalone_fifo.clone(), dir_with_fifo.clone()],
        ShredOverwriteMode::SinglePassRandom,
        true,
        false,
        &cancel,
        |_| {},
    )?;
    assert_eq!(dry.failed_count, 2);

    let exec = execute_shred(
        &[standalone_fifo.clone(), dir_with_fifo.clone()],
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(exec.shredded_count, 0);
    assert_eq!(exec.failed_count, 2);
    assert_eq!(fs::read(&sibling)?, b"untouched sibling payload");

    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        let dir_flags = fs::symlink_metadata(&dir_with_fifo)?.st_flags();
        assert_ne!(dir_flags & 0x0000_0002, 0);
        let c_dir = CString::new(dir_with_fifo.as_os_str().as_bytes())?;
        assert_eq!(unsafe { libc::chflags(c_dir.as_ptr(), 0) }, 0);
    }
    Ok(())
}
