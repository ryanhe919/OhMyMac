//! 补充覆盖应用瘦身语言规则、路径与 FD 安全护栏、整包备份回滚与执行器故障边界。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use omm_domain::{CleanupActionKind, CleanupActionRequest, CleanupConfig};
use omm_scanner::{CodeSignPosture, ResignableKind};

use crate::active_guard::ActiveUsageSnapshot;
use crate::binary_slimming::{
    BinarySlimmingScanOptions, check_app_running_protection, default_application_roots,
    scan_binary_slimming, scan_binary_slimming_with_inspector,
};
use crate::binary_slimming_backup::{
    SlimmingBackupSession, atomic_replace_file, copy_dir_recursive_preserving_symlinks,
};
use crate::binary_slimming_exec::{
    SlimmingCommandOutput, SlimmingCommandRunner, SlimmingExecContext,
    execute_remove_app_languages_with, execute_thin_universal_binary_with,
};
use crate::binary_slimming_guard::{
    parse_lproj_resource_id, parse_thin_resource_id, validate_app_bundle_path,
    validate_lproj_targets, validate_universal_targets,
};
use crate::binary_slimming_lang::{
    build_preserved_language_set, detect_system_preferred_languages_from, is_language_preserved,
    is_safe_bundle_relative_path, is_valid_lproj_dirname,
};

type TestResult = Result<(), Box<dyn Error>>;

const FAT_MAGIC: u32 = 0xCAFE_BABE; // 32 位 Fat Mach-O 头部魔数
const CPU_X86_64: u32 = 0x0100_0007; // x86_64 CPU 架构编码
const CPU_ARM64: u32 = 0x0100_000C; // arm64 CPU 架构编码

/// 可配置故障模式的模拟命令运行器，用于测试 lipo 与 codesign 各类异常分支。
struct FaultySlimmingRunner {
    lipo_mode: &'static str,
    sign_mode: &'static str,
}

impl SlimmingCommandRunner for FaultySlimmingRunner {
    /// 按预设模式模拟 lipo 产出空文件/失败输出或 codesign 重签失败。
    fn run<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SlimmingCommandOutput, String>> + Send + 'a>> {
        let prog = program.to_string_lossy().to_string();
        let args_owned = args.to_vec();
        let lipo_mode = self.lipo_mode;
        let sign_mode = self.sign_mode;
        Box::pin(async move {
            if prog.ends_with("/lipo") {
                return Ok(match lipo_mode {
                    "fail_stdout" => SlimmingCommandOutput {
                        success: false,
                        stdout: "lipo stdout failure".to_string(),
                        stderr: String::new(),
                    },
                    "fail_empty" => SlimmingCommandOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                    "missing_out" => SlimmingCommandOutput {
                        success: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                    "empty_out" => {
                        if let Some(pos) = args_owned.iter().position(|a| a == "-output")
                            && let Some(out) = args_owned.get(pos + 1)
                        {
                            let _ = fs::write(out, b"");
                        }
                        SlimmingCommandOutput {
                            success: true,
                            stdout: String::new(),
                            stderr: String::new(),
                        }
                    }
                    _ => {
                        if let Some(pos) = args_owned.iter().position(|a| a == "-output")
                            && let Some(out) = args_owned.get(pos + 1)
                        {
                            let _ = fs::write(out, vec![0xCFu8; 4_096]);
                        }
                        SlimmingCommandOutput {
                            success: true,
                            stdout: String::new(),
                            stderr: String::new(),
                        }
                    }
                });
            }
            if args_owned.iter().any(|a| a == "--sign") && sign_mode == "fail" {
                return Ok(SlimmingCommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "sign rejected".to_string(),
                });
            }
            Ok(SlimmingCommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        })
    }
}

/// 构造包含 x86_64 与 arm64 双架构切片的最小 Fat Mach-O 字节数据。
fn make_fat_bytes(x86_size: u32, arm_size: u32) -> Vec<u8> {
    let x86_off = 4096u32;
    let arm_off = x86_off + x86_size;
    let mut data = Vec::with_capacity((arm_off + arm_size) as usize);
    data.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    for (cpu, sub, off, sz) in [
        (CPU_X86_64, 3u32, x86_off, x86_size),
        (CPU_ARM64, 0u32, arm_off, arm_size),
    ] {
        data.extend_from_slice(&cpu.to_be_bytes());
        data.extend_from_slice(&sub.to_be_bytes());
        data.extend_from_slice(&off.to_be_bytes());
        data.extend_from_slice(&sz.to_be_bytes());
        data.extend_from_slice(&12u32.to_be_bytes());
    }
    data.resize((arm_off + arm_size) as usize, 0xCC);
    data
}

/// 验证语言标签规范化、.lproj 目录名校验与包内相对路径安全校验覆盖全部边界。
#[test]
fn lang_normalization_preservation_and_relative_path_guards_cover_all_variants() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert!(detect_system_preferred_languages_from(&tmp.path().join("missing.plist")).is_empty());
    let non_array = tmp.path().join("non_array.plist");
    fs::write(
        &non_array,
        "<plist version=\"1.0\"><dict><key>AppleLanguages</key><string>en</string></dict></plist>",
    )?;
    assert!(detect_system_preferred_languages_from(&non_array).is_empty());

    assert!(!is_valid_lproj_dirname("en"));
    assert!(!is_valid_lproj_dirname(".lproj"));
    assert!(!is_valid_lproj_dirname(&format!(
        "{}.lproj",
        "a".repeat(65)
    )));
    assert!(!is_valid_lproj_dirname("fr/../en.lproj"));
    assert!(is_valid_lproj_dirname("zh-Hans_CN.lproj"));

    let preserved = build_preserved_language_set(
        &[
            "zh".to_string(),
            "French".to_string(),
            "German".to_string(),
            "Japanese".to_string(),
            "Spanish".to_string(),
            "Italian".to_string(),
            "Dutch".to_string(),
            "Korean".to_string(),
            "Portuguese".to_string(),
            "Russian".to_string(),
            "pt-BR".to_string(),
            "".to_string(),
        ],
        &["zh_TW".to_string(), "zh-Hant-HK".to_string()],
    );
    assert!(is_language_preserved(".lproj", &preserved));
    assert!(is_language_preserved("English.lproj", &preserved));
    assert!(is_language_preserved("Chinese.lproj", &preserved));
    assert!(is_language_preserved("zh-Hans-SG.lproj", &preserved));
    assert!(is_language_preserved("zh-Hant.lproj", &preserved));
    assert!(is_language_preserved("zh.lproj", &preserved));
    assert!(is_language_preserved("pt-PT.lproj", &preserved));
    assert!(!is_language_preserved("sv.lproj", &preserved));

    let zh_only: HashSet<String> = ["zh".to_string()].into_iter().collect();
    assert!(is_language_preserved("zh-Hans.lproj", &zh_only));
    assert!(is_language_preserved("zh-Hant.lproj", &zh_only));

    assert!(is_safe_bundle_relative_path("Contents/MacOS/Demo"));
    assert!(!is_safe_bundle_relative_path("MacOS/Demo"));
    assert!(!is_safe_bundle_relative_path("Contents/MacOS/a\0b"));
    assert!(!is_safe_bundle_relative_path("Contents/MacOS/a;rm"));
    assert!(!is_safe_bundle_relative_path("Contents/../MacOS/Demo"));
    assert!(!is_safe_bundle_relative_path("Contents/"));
    Ok(())
}

/// 验证瘦身护栏拦截非法应用路径、资源标识格式错误、条目超限、符号链接与非通用二进制。
#[test]
fn slimming_guard_rejects_invalid_paths_ids_overflows_symlinks_and_non_fat_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    assert!(validate_app_bundle_path("").is_err());
    assert!(validate_app_bundle_path("relative/App.app").is_err());
    assert!(validate_app_bundle_path("/tmp/../App.app").is_err());
    assert!(validate_app_bundle_path(&root.join("NotApp").to_string_lossy()).is_err());
    assert!(validate_app_bundle_path(&root.join("Missing.app").to_string_lossy()).is_err());
    assert!(validate_app_bundle_path("/System/Applications/Safari.app").is_err());

    let file_app = root.join("File.app");
    fs::write(&file_app, b"not-a-dir")?;
    assert!(validate_app_bundle_path(&file_app.to_string_lossy()).is_err());

    let no_contents = root.join("NoContents.app");
    fs::create_dir_all(&no_contents)?;
    assert!(validate_app_bundle_path(&no_contents.to_string_lossy()).is_err());

    let sym_contents = root.join("SymContents.app");
    let ext_contents = root.join("ExtContents");
    fs::create_dir_all(&sym_contents)?;
    fs::create_dir_all(&ext_contents)?;
    symlink(&ext_contents, sym_contents.join("Contents"))?;
    assert!(validate_app_bundle_path(&sym_contents.to_string_lossy()).is_err());

    assert!(parse_lproj_resource_id("bad:fr.lproj", &[]).is_err());
    assert!(parse_lproj_resource_id("lproj:en.lproj", &[]).is_err());
    assert!(parse_lproj_resource_id("lproj:bad..lproj", &[]).is_err());
    let too_many_lproj = format!(
        "lproj:{}",
        (0..130)
            .map(|i| format!("lang{i}.lproj"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(parse_lproj_resource_id(&too_many_lproj, &[]).is_err());

    assert!(parse_thin_resource_id("bad:arm64:Contents/MacOS/A", "arm64").is_err());
    assert!(parse_thin_resource_id("thin:arm64", "arm64").is_err());
    assert!(parse_thin_resource_id("thin:x86_64:Contents/MacOS/A", "arm64").is_err());
    assert!(parse_thin_resource_id("thin:arm64:Contents/MacOS/a;id", "arm64").is_err());
    let too_many_bins = format!(
        "thin:arm64:{}",
        (0..130)
            .map(|i| format!("Contents/MacOS/bin{i}"))
            .collect::<Vec<_>>()
            .join("|")
    );
    assert!(parse_thin_resource_id(&too_many_bins, "arm64").is_err());

    let valid_app = root.join("GuardDemo.app");
    fs::create_dir_all(valid_app.join("Contents/MacOS"))?;
    assert!(validate_lproj_targets(&valid_app, &["fr.lproj".to_string()]).is_err());
    symlink(&ext_contents, valid_app.join("Contents/Resources"))?;
    assert!(validate_lproj_targets(&valid_app, &["fr.lproj".to_string()]).is_err());

    fs::write(valid_app.join("Contents/MacOS/Plain"), b"not-macho")?;
    assert!(
        validate_universal_targets(&valid_app, &["Contents/MacOS/Missing".to_string()], "arm64")
            .is_err()
    );
    assert!(
        validate_universal_targets(&valid_app, &["Contents/MacOS/Plain".to_string()], "arm64")
            .is_err()
    );
    symlink(
        valid_app.join("Contents/MacOS/Plain"),
        valid_app.join("Contents/MacOS/SymBin"),
    )?;
    assert!(
        validate_universal_targets(&valid_app, &["Contents/MacOS/SymBin".to_string()], "arm64")
            .is_err()
    );
    Ok(())
}

/// 验证整包快照备份在同卷父目录只读时回退 Contents 原地回滚、保留符号链接复制与原子替换边界。
#[test]
fn slimming_backup_covers_recursive_symlink_copy_inplace_restore_and_atomic_replace() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let parent = root.join("Apps");
    let app = parent.join("BackupDemo.app");
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Resources/fr.lproj"))?;
    fs::write(app.join("Contents/MacOS/BackupDemo"), b"original-bin")?;
    fs::write(
        app.join("Contents/Resources/fr.lproj/strings.txt"),
        b"bonjour",
    )?;
    symlink("MacOS", app.join("Contents/MacOSLink"))?;

    let copied = root.join("CopiedTree");
    copy_dir_recursive_preserving_symlinks(&app, &copied)?;
    assert_eq!(
        fs::read_link(copied.join("Contents/MacOSLink"))?,
        PathBuf::from("MacOS")
    );

    let session = SlimmingBackupSession::create(&app)?;
    fs::write(app.join("Contents/MacOS/BackupDemo"), b"corrupted-bin")?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o555))?;
    let restore_res = session.restore_full_bundle(&app);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755))?;
    assert!(
        restore_res.is_ok(),
        "in-place restore failed: {restore_res:?}"
    );
    assert_eq!(
        fs::read(app.join("Contents/MacOS/BackupDemo"))?,
        b"original-bin"
    );
    session
        .cleanup()
        .map_err(|e| format!("cleanup failed: {e}"))?;

    let missing_snap_session = SlimmingBackupSession::create(&app)?;
    fs::remove_dir_all(missing_snap_session.backup_root.join("app_snapshot.app"))?;
    assert!(missing_snap_session.restore_full_bundle(&app).is_err());
    let _ = missing_snap_session.cleanup();

    let src = root.join("new.bin");
    let dst = root.join("target.bin");
    fs::write(&src, b"replacement-bytes")?;
    fs::write(&dst, b"old-bytes")?;
    let perms = fs::Permissions::from_mode(0o755);
    atomic_replace_file(&src, &dst, &perms)?;
    assert_eq!(fs::read(&dst)?, b"replacement-bytes");
    assert!(!src.exists());
    assert!(atomic_replace_file(&dst, Path::new("/"), &perms).is_err());
    Ok(())
}

/// 验证瘦身扫描器预览截断、dylib 通用二进制发现、按 ID 忽略与运行中路径保护边界。
#[test]
fn slimming_scanner_handles_dylibs_preview_truncation_ignores_and_running_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = root.join("NoPlistApp.app");
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Frameworks"))?;
    fs::create_dir_all(app.join("Contents/_CodeSignature"))?;
    fs::write(app.join("Contents/_CodeSignature/CodeResources"), b"sig")?;
    fs::write(app.join("Contents/Resources.png"), b"img")?;

    for lang in ["fr", "de", "es", "it", "pt", "nl"] {
        let dir = app.join(format!("Contents/Resources/{lang}.lproj"));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("a.strings"), vec![b'a'; 4_096])?;
    }
    for idx in 0..4 {
        let dylib = app.join(format!("Contents/Frameworks/lib{idx}.dylib"));
        fs::write(&dylib, make_fat_bytes(16_384, 8_192))?;
    }

    let mut cfg = CleanupConfig::default_macos();
    assert!(
        scan_binary_slimming(&cfg, &ActiveUsageSnapshot::default())
            .items
            .is_empty()
    );
    assert!(!default_application_roots().is_empty());

    cfg.enable_binary_slimming = true;
    let empty_opts = BinarySlimmingScanOptions {
        app_roots: &[],
        config: &cfg,
        active_guard: &ActiveUsageSnapshot::default(),
        host_arch: "arm64",
        system_preferred_languages: &[],
        min_bytes: 1,
    };
    assert!(
        scan_binary_slimming_with_inspector(&empty_opts, &|_| CodeSignPosture::Resignable {
            kind: ResignableKind::Unsigned,
            summary: "unsigned".to_string(),
        })
        .items
        .is_empty()
    );

    let active = ActiveUsageSnapshot::from_references(vec![(
        app.join("Contents/MacOS/NoPlistApp"),
        "运行中进程 NoPlistApp (PID 77)".to_string(),
    )]);
    assert!(check_app_running_protection(&app, None, "NoPlistApp", &active).is_some());

    let opts = BinarySlimmingScanOptions {
        app_roots: std::slice::from_ref(&root),
        config: &cfg,
        active_guard: &ActiveUsageSnapshot::default(),
        host_arch: "arm64",
        system_preferred_languages: &[],
        min_bytes: 1,
    };
    let out = scan_binary_slimming_with_inspector(&opts, &|_| CodeSignPosture::Resignable {
        kind: ResignableKind::Unsigned,
        summary: "unsigned".to_string(),
    });
    assert_eq!(out.items.len(), 2);
    assert!(
        out.items
            .iter()
            .any(|i| { i.metadata_notes.iter().any(|n| n.contains("等共 6 项")) })
    );
    assert!(
        out.items
            .iter()
            .any(|i| { i.metadata_notes.iter().any(|n| n.contains("等共 4 项")) })
    );

    cfg.ignored_paths
        .push(format!("slimming:lproj:{}", app.display()));
    cfg.ignored_paths
        .push(format!("slimming:binary:{}", app.display()));
    let ignored_opts = BinarySlimmingScanOptions {
        app_roots: &[root],
        config: &cfg,
        active_guard: &ActiveUsageSnapshot::default(),
        host_arch: "arm64",
        system_preferred_languages: &[],
        min_bytes: 1,
    };
    assert!(
        scan_binary_slimming_with_inspector(&ignored_opts, &|_| CodeSignPosture::Resignable {
            kind: ResignableKind::Unsigned,
            summary: "unsigned".to_string(),
        })
        .items
        .is_empty()
    );
    Ok(())
}

/// 验证瘦身执行器在 lipo 各类失败、空输出、重签失败、运行态与受保护分级下安全拦截并回滚。
#[tokio::test]
async fn slimming_exec_handles_lipo_and_codesign_fault_modes_and_guards() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = root.join("FaultApp.app");
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Resources/fr.lproj"))?;
    fs::write(
        app.join("Contents/Resources/fr.lproj/s.strings"),
        vec![1u8; 4_096],
    )?;
    let bin = app.join("Contents/MacOS/FaultApp");
    let orig = make_fat_bytes(16_384, 8_192);
    fs::write(&bin, &orig)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;

    let active = ActiveUsageSnapshot::default();
    let ok_inspector = |_: &Path| CodeSignPosture::Resignable {
        kind: ResignableKind::AdHoc,
        summary: "adhoc".to_string(),
    };
    let prot_inspector = |_: &Path| CodeSignPosture::Protected {
        reason: "hardened".to_string(),
    };
    let thin_req = CleanupActionRequest {
        item_id: "thin:fault".to_string(),
        action: CleanupActionKind::ThinUniversalBinary,
        resource_id: "thin:arm64:Contents/MacOS/FaultApp".to_string(),
        target_path: app.to_string_lossy().to_string(),
    };

    for lipo_mode in ["fail_stdout", "fail_empty", "missing_out", "empty_out"] {
        let runner = FaultySlimmingRunner {
            lipo_mode,
            sign_mode: "ok",
        };
        let ctx = SlimmingExecContext {
            active_guard: &active,
            host_arch: "arm64",
            system_preferred_languages: &[],
            runner: &runner,
            codesign_inspector: &ok_inspector,
        };
        let res = execute_thin_universal_binary_with(&thin_req, &ctx).await;
        assert!(!res.succeeded, "expected failure for lipo_mode={lipo_mode}");
        assert_eq!(fs::read(&bin)?, orig);
    }

    let sign_fail_runner = FaultySlimmingRunner {
        lipo_mode: "ok",
        sign_mode: "fail",
    };
    let sign_fail_ctx = SlimmingExecContext {
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &sign_fail_runner,
        codesign_inspector: &ok_inspector,
    };
    let lproj_req = CleanupActionRequest {
        item_id: "lproj:fault".to_string(),
        action: CleanupActionKind::RemoveAppLanguages,
        resource_id: "lproj:fr.lproj".to_string(),
        target_path: app.to_string_lossy().to_string(),
    };
    assert!(
        !execute_remove_app_languages_with(&lproj_req, &sign_fail_ctx)
            .await
            .succeeded
    );
    assert!(app.join("Contents/Resources/fr.lproj/s.strings").is_file());

    let prot_ctx = SlimmingExecContext {
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &sign_fail_runner,
        codesign_inspector: &prot_inspector,
    };
    assert!(
        !execute_remove_app_languages_with(&lproj_req, &prot_ctx)
            .await
            .succeeded
    );
    Ok(())
}
