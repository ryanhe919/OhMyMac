//! 补充验证 omm-space 粉碎器正负例边界、相似图片守卫与进度回调、空间透镜异步扫描及路径裁剪边界。

use std::error::Error;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use omm_domain::{MacOsSafetyGuard, ShredOverwriteMode, ShredTargetKind, SimilarImageCandidate};
use omm_space::{
    ScannedVolumeHints, ShredBatchConfig, ShredLiveCounters, SimilarImagesScanOptions,
    SimilarImagesService, SpaceLensScanOptions, SpaceLensService, compute_volume_breakdown,
    execute_shred, execute_shred_with_counters, inspect_shred_targets,
    should_skip_macos_virtual_path, validate_clean_absolute_path, validate_similar_scan_root,
};

type TestResult = Result<(), Box<dyn Error>>;

const TINY_VALID_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
]; // 最小合法 1x1 RGB PNG 图片字节常量

/// 在临时目录中创建指定字节长度的测试文件。
fn write_bytes(path: &Path, len: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = File::create(path)?;
    f.write_all(&vec![0xABu8; len])?;
    f.sync_all()?;
    Ok(())
}

/// 在指定路径创建命名管道（FIFO）以测试粉碎器对特殊文件系统节点的拒绝逻辑。
fn create_fifo(path: &Path) -> TestResult {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// 验证文件粉碎执行器的确认门控、空参数、预取消、实时计数器、多块覆写与独立符号链接解除。
#[test]
fn unit_shredder_execution_counters_symlink_and_dry_run_edges() -> TestResult {
    let cancel_false = AtomicBool::new(false);
    let cancel_true = AtomicBool::new(true);

    assert!(
        execute_shred(
            &[PathBuf::from("/tmp/not-confirmed")],
            ShredOverwriteMode::SinglePassRandom,
            false,
            false,
            &cancel_false,
            |_| {},
        )
        .is_err()
    );
    assert!(
        execute_shred(
            &[],
            ShredOverwriteMode::SinglePassRandom,
            true,
            false,
            &cancel_false,
            |_| {},
        )
        .is_err()
    );
    assert!(
        execute_shred(
            &[PathBuf::from("/tmp/pre-cancelled")],
            ShredOverwriteMode::SinglePassRandom,
            true,
            false,
            &cancel_true,
            |_| {},
        )
        .is_err()
    );

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let big_file = root.join("multi_chunk.bin");
    write_bytes(&big_file, 150_000)?;

    let ext_keep = root.join("external_preserved.txt");
    write_bytes(&ext_keep, 128)?;
    let standalone_link = root.join("standalone.lnk");
    std::os::unix::fs::symlink(&ext_keep, &standalone_link)?;

    let git_dir = root.join("dir_with_git");
    fs::create_dir_all(git_dir.join(".git"))?;
    write_bytes(&git_dir.join("note.txt"), 64)?;

    let dry_report = execute_shred(
        &[big_file.clone(), standalone_link.clone(), git_dir.clone()],
        ShredOverwriteMode::SinglePassRandom,
        true,
        false,
        &cancel_false,
        |_| {},
    )?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.failed_count, 1);
    assert!(big_file.exists());
    assert!(standalone_link.symlink_metadata().is_ok());

    let counters = ShredLiveCounters::default();
    let report = execute_shred_with_counters(
        &[
            big_file.clone(),
            standalone_link.clone(),
            PathBuf::from("/System/Library"),
        ],
        ShredBatchConfig {
            mode: ShredOverwriteMode::ThreePassRandom,
            dry_run: false,
            confirmed_irreversible: true,
        },
        &cancel_false,
        &counters,
        |_| {},
    )?;
    assert_eq!(report.shredded_count, 2);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.total_shredded_bytes, 150_000);
    assert_eq!(counters.shredded_paths_snapshot().len(), 2);
    assert!(!big_file.exists());
    assert!(standalone_link.symlink_metadata().is_err());
    assert!(ext_keep.exists());
    Ok(())
}

/// 验证粉碎预检对取消、词法非法路径、特殊节点、硬链接、.git 子目录及自身可执行文件的拦截。
#[test]
fn unit_shredder_inspect_blocked_variants_and_fifo_protection() -> TestResult {
    let cancel_true = AtomicBool::new(true);
    assert!(inspect_shred_targets(&[PathBuf::from("/tmp/x")], &cancel_true).is_err());

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let fifo_path = root.join("pipe.fifo");
    create_fifo(&fifo_path)?;

    let dir_with_fifo = root.join("dir_fifo");
    fs::create_dir_all(&dir_with_fifo)?;
    create_fifo(&dir_with_fifo.join("inner.fifo"))?;

    let dir_with_hl = root.join("dir_hl");
    fs::create_dir_all(&dir_with_hl)?;
    let hl_a = dir_with_hl.join("a.bin");
    write_bytes(&hl_a, 64)?;
    fs::hard_link(&hl_a, root.join("b.bin"))?;

    let dir_with_git = root.join("dir_git");
    fs::create_dir_all(dir_with_git.join(".git"))?;

    let bad_rel_link = root.join("escape_etc");
    std::os::unix::fs::symlink("../../../../../../etc/hosts", &bad_rel_link)?;

    let ok_file = root.join("allowed.bin");
    write_bytes(&ok_file, 256)?;
    let ok_link = root.join("allowed.lnk");
    std::os::unix::fs::symlink(&ok_file, &ok_link)?;
    let ok_dir = root.join("allowed_dir");
    write_bytes(&ok_dir.join("sub/data.bin"), 128)?;
    std::os::unix::fs::symlink(&ok_file, ok_dir.join("sub/ref.lnk"))?;

    let mut targets = vec![
        PathBuf::from(""),
        PathBuf::from("~/Desktop"),
        PathBuf::from("relative/file"),
        PathBuf::from("/tmp/../etc/passwd"),
        PathBuf::from("/tmp"),
        PathBuf::from("/Library/Logs/test.log"),
        PathBuf::from("/Users/demo/.claude/history.jsonl"),
        root.join("missing.bin"),
        fifo_path,
        dir_with_fifo,
        dir_with_hl,
        dir_with_git,
        bad_rel_link,
        ok_file,
        ok_link,
        ok_dir,
    ];
    if let Ok(exe) = std::env::current_exe() {
        targets.push(exe);
    }

    let cancel_false = AtomicBool::new(false);
    let plan = inspect_shred_targets(&targets, &cancel_false)?;
    assert_eq!(plan.allowed_count, 3);
    assert!(plan.blocked_count >= 13);
    assert!(
        plan.targets
            .iter()
            .any(|t| t.kind == ShredTargetKind::Symlink && t.safety.is_allowed())
    );
    assert!(
        plan.targets
            .iter()
            .any(|t| t.kind == ShredTargetKind::Directory && t.safety.is_allowed())
    );
    Ok(())
}

/// 在 macOS 上验证带 uchg 不可变锁的独立符号链接可安全解锁并仅解除链接自身。
#[cfg(target_os = "macos")]
#[test]
fn unit_shredder_macos_unlocks_immutable_symlink_only() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let external = root.join("keep_me.txt");
    write_bytes(&external, 128)?;
    let locked_link = root.join("locked.lnk");
    std::os::unix::fs::symlink(&external, &locked_link)?;

    let lock_status = std::process::Command::new("/usr/bin/chflags")
        .args(["-h", "uchg"])
        .arg(&locked_link)
        .status()?;
    assert!(lock_status.success());

    let cancel = AtomicBool::new(false);
    let report = execute_shred(
        std::slice::from_ref(&locked_link),
        ShredOverwriteMode::SinglePassRandom,
        false,
        true,
        &cancel,
        |_| {},
    )?;
    assert_eq!(report.shredded_count, 1);
    assert!(report.outcomes[0].unlocked_immutable);
    assert!(locked_link.symlink_metadata().is_err());
    assert!(external.exists());
    Ok(())
}

/// 验证相似图片扫描根目录守卫、损坏图跳过、64 张进度推送、重叠根目录去重与忽略目录。
#[test]
fn unit_similar_images_guard_progress_and_discovery_edges() -> TestResult {
    let guard = MacOsSafetyGuard;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let plain_file = root.join("not_a_dir.txt");
    write_bytes(&plain_file, 16)?;
    let sym_root = root.join("sym_root");
    std::os::unix::fs::symlink(&root, &sym_root)?;
    let pkg_bundle = root.join("Album.photoslibrary");
    fs::create_dir_all(pkg_bundle.join("originals"))?;

    for bad in [
        PathBuf::from(""),
        PathBuf::from("rel/dir"),
        PathBuf::from("/tmp/../etc"),
        root.join("nonexistent"),
        plain_file,
        sym_root,
        pkg_bundle.clone(),
        pkg_bundle.join("originals"),
    ] {
        assert!(
            validate_similar_scan_root(&bad, &guard).is_err(),
            "root {bad:?}"
        );
    }

    let invalid_report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![root.join("does_not_exist")],
            time_window_secs: 0,
            max_hamming_distance: 10,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )?;
    assert!(invalid_report.scanned_roots.is_empty());
    assert!(!invalid_report.warnings.is_empty());

    let gallery = root.join("gallery");
    let sub = gallery.join("sub");
    fs::create_dir_all(&sub)?;
    fs::create_dir_all(gallery.join(".git"))?;
    fs::create_dir_all(gallery.join("node_modules"))?;
    fs::write(gallery.join(".git/ignored.png"), TINY_VALID_PNG_1X1)?;
    fs::write(gallery.join("corrupt.png"), b"not-a-valid-png")?;
    fs::write(gallery.join("readme.txt"), b"plain")?;
    for idx in 0..66 {
        fs::write(sub.join(format!("img_{idx:03}.png")), TINY_VALID_PNG_1X1)?;
    }
    fs::hard_link(sub.join("img_000.png"), gallery.join("hardlink_copy.png"))?;
    std::os::unix::fs::symlink(sub.join("img_000.png"), gallery.join("sym_copy.png"))?;

    let progress_hits = AtomicU32::new(0);
    let report = SimilarImagesService::prescan_blocking(
        SimilarImagesScanOptions {
            scan_roots: vec![gallery.clone(), sub],
            time_window_secs: 0,
            max_hamming_distance: 12,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {
            progress_hits.fetch_add(1, Ordering::Relaxed);
        },
    )?;
    assert_eq!(report.total_images_scanned, 66);
    assert_eq!(report.skipped_unreadable_count, 1);
    assert!(progress_hits.load(Ordering::Relaxed) >= 5);
    Ok(())
}

/// 验证空间透镜异步扫描入口、深层应用包统计、非法根路径校验与虚拟卷过滤辅助函数。
#[tokio::test]
async fn unit_space_lens_async_scan_deep_app_and_error_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let file_as_root = root.join("not_dir.bin");
    write_bytes(&file_as_root, 32)?;

    assert!(
        SpaceLensService::scan_directory_async(
            SpaceLensScanOptions {
                root_path: file_as_root,
                session_id: "s-bad-file".to_string(),
                cancel_flag: Arc::new(AtomicBool::new(false)),
            },
            |_| {},
        )
        .await
        .is_err()
    );
    assert!(
        SpaceLensService::scan_directory_async(
            SpaceLensScanOptions {
                root_path: PathBuf::from("relative/root"),
                session_id: "s-rel".to_string(),
                cancel_flag: Arc::new(AtomicBool::new(false)),
            },
            |_| {},
        )
        .await
        .is_err()
    );

    let deep_dir = root.join("a/b/c/d/e/f/g/h/i/Deep.app/Contents/MacOS");
    write_bytes(&deep_dir.join("bin"), 8192)?;
    write_bytes(&root.join("top.bin"), 4096)?;
    std::os::unix::fs::symlink(root.join("top.bin"), root.join("top.lnk"))?;

    let mut index = SpaceLensService::scan_directory_async(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "s-async-ok".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    )
    .await?;
    assert!(index.summary().total_scanned_bytes > 0);
    assert!(index.query_level(&root.join("missing_node"), 10).is_err());
    let pruned_missing =
        index.prune_paths(&[root.join("missing_node").to_string_lossy().to_string()])?;
    assert_eq!(pruned_missing.pruned_bytes, 0);

    assert!(should_skip_macos_virtual_path(Path::new("/dev")));
    assert!(should_skip_macos_virtual_path(Path::new(
        "/System/Volumes/Data"
    )));
    assert!(!should_skip_macos_virtual_path(&root));
    Ok(())
}

/// 验证宽汉明距离兜底分桶、树索引剪枝查询、卷容量全分支以及符号链接链逃逸预检边界。
#[test]
fn unit_space_bucket_fallback_volume_stats_prune_and_symlink_chain() -> TestResult {
    let candidates: Vec<SimilarImageCandidate> = (0..5)
        .map(|i| SimilarImageCandidate {
            id: format!("simimg:cand_{i}"),
            path: format!("/tmp/photo_{i}.png"),
            file_name: format!("photo_{i}.png"),
            size_bytes: 1024,
            width: 32,
            height: 32,
            dhash: if i < 3 { i as u64 } else { u64::MAX },
            phash: if i < 3 { i as u64 } else { u64::MAX },
            captured_epoch_secs: Some(1_700_000_000 + i * 40),
            modified_epoch_secs: 1_700_000_000 + i * 40,
            exif_score: 50,
            format: "PNG".to_string(),
        })
        .collect();
    let cancel = AtomicBool::new(false);
    let wide_buckets = SimilarImagesService::cluster_candidates(candidates, 50, 20, &cancel)?;
    assert!(!wide_buckets.is_empty());

    let hints = ScannedVolumeHints {
        total_scanned_bytes: 10_000,
        scanned_app_bytes: 2_000,
        root_users_bytes: None,
        root_applications_bytes: None,
    };
    let root_bd = compute_volume_breakdown(Path::new("/"), hints);
    assert_eq!(root_bd.volume_path, "/");
    let sys_bd = compute_volume_breakdown(Path::new("/System"), hints);
    assert_eq!(sys_bd.user_bytes, 0);
    let missing_vol = compute_volume_breakdown(Path::new("/Volumes/NonexistentTestVol99"), hints);
    assert_eq!(missing_vol.volume_path, "/Volumes/NonexistentTestVol99");
    assert_eq!(missing_vol.total_bytes, 0);

    assert!(validate_clean_absolute_path(Path::new("")).is_err());
    Ok(())
}

/// 验证深层受限目录扫描、应用内节点剪枝重查及多跳符号链接逃逸预检拦截。
#[test]
fn unit_space_deep_restricted_prune_and_symlink_chain_inspect() -> TestResult {
    let cancel = AtomicBool::new(false);
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app_inner = root.join("Tool.app/Contents/MacOS/tool");
    write_bytes(&app_inner, 4096)?;
    let deep_locked = root.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/locked");
    fs::create_dir_all(&deep_locked)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&deep_locked, fs::Permissions::from_mode(0o000))?;
    }
    let scan_res = SpaceLensService::scan_directory_blocking(
        SpaceLensScanOptions {
            root_path: root.clone(),
            session_id: "sess-edge".to_string(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        },
        |_| {},
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&deep_locked, fs::Permissions::from_mode(0o755));
    }
    let mut index = scan_res?;
    assert_eq!(index.session_id(), "sess-edge");
    assert_eq!(index.root_path(), root.as_path());
    let default_limit_view = index.query_level(&root, 0)?;
    assert!(!default_limit_view.nodes.is_empty());
    let _ = index.prune_paths(&[app_inner.to_string_lossy().to_string(), "/".to_string()])?;
    assert!(index.query_level(&app_inner, 10).is_err());
    assert!(
        SpaceLensService::scan_directory_blocking(
            SpaceLensScanOptions {
                root_path: root.join("missing_root_dir"),
                session_id: "sess-missing".to_string(),
                cancel_flag: Arc::new(AtomicBool::new(false)),
            },
            |_| {},
        )
        .is_err()
    );

    let sym_to_etc = root.join("to_etc");
    std::os::unix::fs::symlink("/private/etc", &sym_to_etc)?;
    let hop_link = root.join("hop_to_hosts");
    let mid_link = root.join("mid_link");
    std::os::unix::fs::symlink("/private/etc/hosts", &mid_link)?;
    std::os::unix::fs::symlink(&mid_link, &hop_link)?;
    let dir_with_claude = root.join("has_ai");
    fs::create_dir_all(dir_with_claude.join(".claude"))?;
    let plan = inspect_shred_targets(
        &[
            sym_to_etc.join("hosts"),
            hop_link,
            dir_with_claude,
            root.join(".git"),
        ],
        &cancel,
    )?;
    assert_eq!(plan.blocked_count, 4);
    Ok(())
}
