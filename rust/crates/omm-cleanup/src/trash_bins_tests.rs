//! 全卷废纸篓检测与带规范路径护栏的清倒单元测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use omm_domain::{CleanupActionKind, CleanupConfig, CleanupRiskLevel};

use crate::trash_bins::{
    EmptyTrashResult, allowed_trash_roots, empty_trash_dir_checked, format_empty_trash_outcome,
    has_unsafe_path_syntax, matches_trash_lexical_contract, scan_trash_bins_in,
    strip_trailing_slashes,
};
use crate::trash_fd::{empty_pinned_dir_contents, pin_verified_dir};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证扫描能发现启动盘与外置卷非空废纸篓、跳过指向根目录的符号链接且绝不默认勾选。
#[test]
fn scans_startup_and_external_volume_trashes_never_preselected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let volumes = root.join("Volumes");
    let uid = 501u32;

    let startup_trash = home.join(".Trash");
    fs::create_dir_all(&startup_trash)?;
    fs::write(startup_trash.join("old-doc.pdf"), vec![1u8; 8192])?;
    fs::write(startup_trash.join(".DS_Store"), vec![0u8; 1024])?;

    let ext_trash = volumes.join("BackupSSD/.Trashes/501");
    fs::create_dir_all(&ext_trash)?;
    fs::write(ext_trash.join("movie.mov"), vec![2u8; 16384])?;

    let empty_ext = volumes.join("EmptyUSB/.Trashes/501");
    fs::create_dir_all(&empty_ext)?;
    fs::write(empty_ext.join(".DS_Store"), vec![0u8; 512])?;

    symlink(Path::new("/"), volumes.join("Macintosh HD"))?;

    let cfg = CleanupConfig::default_macos();
    let result = scan_trash_bins_in(&home, &volumes, uid, &cfg);

    assert_eq!(result.restricted_dirs, 0);
    assert!(result.warnings.is_empty());
    assert_eq!(result.items.len(), 2);

    for item in &result.items {
        assert_eq!(item.subcategory, "废纸篓清理");
        assert_eq!(item.action, CleanupActionKind::EmptyTrashVolume);
        assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(!item.recommended_selected);
        assert!(item.size_bytes > 0);
    }
    assert!(
        result
            .items
            .iter()
            .any(|i| i.id == "trash:volume:startup" && i.title.contains("1 项"))
    );
    assert!(
        result
            .items
            .iter()
            .any(|i| i.id == "trash:volume:BackupSSD" && i.title.contains("1 项"))
    );
    Ok(())
}

/// 验证安全清倒会保留废纸篓目录自身、精确统计释放字节并在局部受限时继续清理其余条目。
#[test]
fn empty_trash_dir_checked_keeps_trash_dir_and_reports_partial_failures() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let trash_dir = root.join(".Trash");
    let locked_sub = trash_dir.join("locked_folder");
    fs::create_dir_all(&locked_sub)?;

    fs::write(trash_dir.join("removable-a.bin"), vec![3u8; 8192])?;
    fs::write(locked_sub.join("stuck.bin"), vec![4u8; 4096])?;
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o500))?;

    let allowed = vec![trash_dir.clone()];
    let report = empty_trash_dir_checked(&trash_dir, &allowed)?;
    let _ = fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o700));

    assert!(trash_dir.is_dir());
    assert!(!trash_dir.join("removable-a.bin").exists());
    assert_eq!(report.removed_count, 1);
    assert!(report.reclaimed_bytes >= 8192);
    assert!(!report.failed_entries.is_empty());

    let second = empty_trash_dir_checked(&trash_dir, &allowed)?;
    assert!(trash_dir.is_dir());
    assert!(second.failed_entries.is_empty());
    assert_eq!(second.removed_count, 2);
    assert!(second.reclaimed_bytes >= 4096);
    Ok(())
}

/// 验证仅包含空子目录的废纸篓在清倒后会准确计入被移除目录数且保留废纸篓目录自身。
#[test]
fn empty_trash_dir_checked_counts_removed_empty_subdirectories() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let trash_dir = root.join(".Trash");
    fs::create_dir_all(trash_dir.join("empty_a/nested_empty"))?;
    fs::create_dir_all(trash_dir.join("empty_b"))?;

    let allowed = vec![trash_dir.clone()];
    let report = empty_trash_dir_checked(&trash_dir, &allowed)?;

    assert!(trash_dir.is_dir());
    assert!(report.failed_entries.is_empty());
    assert_eq!(report.removed_count, 3);
    assert_eq!(report.reclaimed_bytes, 0);
    assert!(fs::read_dir(&trash_dir)?.next().is_none());
    Ok(())
}

/// 验证废纸篓白名单、权限受限告警、嵌套子目录与符号链接统计及忽略规则边界。
#[test]
fn trash_bins_handles_permissions_nested_dirs_symlinks_ignores_and_allowlist() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let volumes = root.join("Volumes");
    let uid = 501u32;

    let startup = home.join(".Trash");
    fs::create_dir_all(startup.join("nested/sub"))?;
    fs::write(startup.join("nested/sub/big.bin"), vec![1u8; 8_192])?;
    symlink(startup.join("nested"), startup.join("sym_entry"))?;

    let ext_vol_no_trashes = volumes.join("PlainDrive");
    fs::create_dir_all(&ext_vol_no_trashes)?;
    let ext_trash = volumes.join("WorkSSD/.Trashes/501");
    fs::create_dir_all(&ext_trash)?;
    fs::write(ext_trash.join("item.bin"), vec![2u8; 8_192])?;

    let roots = allowed_trash_roots(&home, &volumes, uid);
    assert_eq!(roots.len(), 2);

    let mut cfg = CleanupConfig::default_macos();
    let res = scan_trash_bins_in(&home, &volumes, uid, &cfg);
    assert_eq!(res.items.len(), 2);

    cfg.ignored_paths.push("trash:volume:startup".to_string());
    let filtered = scan_trash_bins_in(&home, &volumes, uid, &cfg);
    assert_eq!(filtered.items.len(), 1);

    fs::set_permissions(&ext_trash, fs::Permissions::from_mode(0o000))?;
    let locked_res = scan_trash_bins_in(&home, &volumes, uid, &CleanupConfig::default_macos());
    fs::set_permissions(&ext_trash, fs::Permissions::from_mode(0o755))?;
    assert!(locked_res.restricted_dirs >= 1);
    assert!(!locked_res.warnings.is_empty());

    assert!(
        scan_trash_bins_in(&home, &root.join("MissingVols"), uid, &cfg)
            .items
            .is_empty()
    );
    Ok(())
}

/// 验证废纸篓词法契约、非法路径语法、白名单校验、清倒结果格式化与 FD 固定核验边界。
#[test]
fn trash_lexical_contract_outcome_formatting_and_pinned_fd_guards_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let volumes = root.join("Volumes");
    fs::create_dir_all(home.join(".Trash/sub"))?;
    fs::write(home.join(".Trash/file.txt"), b"hello")?;
    symlink(home.join(".Trash/file.txt"), home.join(".Trash/sym.txt"))?;
    symlink(home.join(".Trash"), home.join("SymTrash"))?;

    assert!(has_unsafe_path_syntax(Path::new("")));
    assert!(has_unsafe_path_syntax(Path::new("rel/path")));
    assert!(has_unsafe_path_syntax(Path::new("/tmp/../etc")));
    assert!(!has_unsafe_path_syntax(Path::new("/Users/demo/.Trash")));
    assert_eq!(strip_trailing_slashes(Path::new("///")), Path::new("/"));

    assert!(matches_trash_lexical_contract(
        &home.join(".Trash/"),
        &home,
        &volumes,
        501
    ));
    assert!(matches_trash_lexical_contract(
        &volumes.join("Disk/.Trashes/501/"),
        &home,
        &volumes,
        501
    ));
    assert!(!matches_trash_lexical_contract(
        &volumes.join("Disk/.Trashes/502"),
        &home,
        &volumes,
        501
    ));
    assert!(!matches_trash_lexical_contract(
        &home.join("Documents"),
        &home,
        &volumes,
        501
    ));

    let ok_outcome = format_empty_trash_outcome(
        "trash:1".to_string(),
        EmptyTrashResult {
            removed_count: 5,
            reclaimed_bytes: 1024,
            failed_entries: Vec::new(),
        },
    );
    assert!(ok_outcome.succeeded);
    assert!(ok_outcome.message.contains("共移除 5 项"));

    let partial = format_empty_trash_outcome(
        "trash:2".to_string(),
        EmptyTrashResult {
            removed_count: 1,
            reclaimed_bytes: 512,
            failed_entries: vec![
                "a: busy".to_string(),
                "b: denied".to_string(),
                "c: locked".to_string(),
                "d: extra".to_string(),
            ],
        },
    );
    assert!(!partial.succeeded);
    assert!(partial.message.contains("4 项"));
    assert!(!partial.message.contains("d: extra"));

    let allowed = vec![home.join(".Trash")];
    assert!(empty_trash_dir_checked(&home.join("Missing"), &allowed).is_err());
    assert!(empty_trash_dir_checked(&home.join("SymTrash"), &allowed).is_err());
    assert!(empty_trash_dir_checked(&home.join(".Trash/sub"), &allowed).is_err());
    assert!(empty_pinned_dir_contents(&home.join("SymTrash")).is_err());

    let pinned = pin_verified_dir(&home.join(".Trash")).map_err(|e| format!("pin failed: {e}"))?;
    assert!(pinned.fstatat_is_real_dir("sub").unwrap_or(false));
    assert!(!pinned.fstatat_is_real_dir("sym.txt").unwrap_or(true));
    assert!(pinned.fstatat_is_real_file("file.txt").unwrap_or(false));
    assert!(!pinned.fstatat_is_real_file("sym.txt").unwrap_or(true));
    assert!(pinned.fstatat_is_real_dir("bad\0name").is_err());
    assert!(pinned.fstatat_is_real_file("bad\0name").is_err());
    assert!(pinned.fstatat_is_real_dir("missing").is_err());
    assert!(pinned.fstatat_is_real_file("missing").is_err());

    let emptied = empty_pinned_dir_contents(&home.join(".Trash"))
        .map_err(|e| format!("empty failed: {e}"))?;
    assert_eq!(emptied.removed_count, 3);
    Ok(())
}
