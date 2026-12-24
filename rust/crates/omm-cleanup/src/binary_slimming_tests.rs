//! 应用冗余语言包与通用二进制架构瘦身扫描与执行的单元测试。

use std::error::Error;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;

use omm_domain::{CleanupActionKind, CleanupActionRequest, CleanupConfig, CleanupRiskLevel};
use omm_scanner::{CodeSignPosture, ResignableKind};

use crate::active_guard::ActiveUsageSnapshot;
use crate::binary_slimming::{
    BinarySlimmingScanOptions, detect_system_preferred_languages_from,
    scan_binary_slimming_with_inspector,
};
use crate::binary_slimming_exec::{
    SlimmingCommandOutput, SlimmingCommandRunner, SlimmingExecContext,
    execute_remove_app_languages_with, execute_thin_universal_binary_with,
};

type TestResult = Result<(), Box<dyn Error>>;

const FAT_MAGIC: u32 = 0xCAFE_BABE; // 32位通用二进制头部魔数
const CPU_TYPE_X86_64: u32 = 0x0100_0007; // x86_64 架构类型常量
const CPU_TYPE_ARM64: u32 = 0x0100_000C; // arm64 架构类型常量

/// 记录命令调用历史、模拟 codesign 重写可执行文件并可注入故障的模拟运行器。
struct MockSlimmingRunner {
    fail_lipo: bool,
    fail_codesign_sign: bool,
    fail_codesign_verify: bool,
    mutate_executable_on_sign: bool,
    thinned_payload_len: usize,
    calls: Mutex<Vec<(PathBuf, Vec<String>)>>,
}

impl MockSlimmingRunner {
    /// 构造默认全部命令成功的模拟瘦身运行器。
    fn succeeding(thinned_payload_len: usize) -> Self {
        Self {
            fail_lipo: false,
            fail_codesign_sign: false,
            fail_codesign_verify: false,
            mutate_executable_on_sign: false,
            thinned_payload_len,
            calls: Mutex::new(Vec::new()),
        }
    }

    /// 返回迄今已记录的全部外部命令与参数数组快照。
    fn recorded_calls(&self) -> Vec<(PathBuf, Vec<String>)> {
        self.calls
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

/// 构造模拟命令执行结果以精简测试桩实现。
fn mock_cmd_result(success: bool, err: &str) -> SlimmingCommandOutput {
    SlimmingCommandOutput {
        success,
        stdout: String::new(),
        stderr: if success {
            String::new()
        } else {
            err.to_string()
        },
    }
}

impl SlimmingCommandRunner for MockSlimmingRunner {
    /// 模拟执行 lipo 与 codesign 命令并在成功时写出模拟产物。
    fn run<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SlimmingCommandOutput, String>> + Send + 'a>> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((program.to_path_buf(), args.to_vec()));
        }
        let program_str = program.to_string_lossy().to_string();
        let args_owned = args.to_vec();
        let (fail_lipo, fail_sign, fail_verify, mutate_exec, thinned_len) = (
            self.fail_lipo,
            self.fail_codesign_sign,
            self.fail_codesign_verify,
            self.mutate_executable_on_sign,
            self.thinned_payload_len,
        );

        Box::pin(async move {
            if program_str.ends_with("/lipo") {
                if fail_lipo {
                    return Ok(mock_cmd_result(false, "mock lipo failure"));
                }
                if let Some(pos) = args_owned.iter().position(|a| a == "-output")
                    && let Some(out_path) = args_owned.get(pos + 1)
                {
                    fs::write(out_path, vec![0xCFu8; thinned_len])
                        .map_err(|err| format!("mock write thin output failed: {err}"))?;
                }
                return Ok(mock_cmd_result(true, ""));
            }

            if args_owned.iter().any(|a| a == "--sign") {
                if let Some(app_arg) = args_owned.last() {
                    let app_path = Path::new(app_arg);
                    let sig_dir = app_path.join("Contents/_CodeSignature");
                    let _ = fs::create_dir_all(&sig_dir);
                    let _ = fs::write(sig_dir.join("CodeResources"), b"new-resigned-seal");
                    if mutate_exec {
                        mutate_macos_executables_for_test(app_path);
                    }
                }
                return Ok(mock_cmd_result(!fail_sign, "mock codesign sign failure"));
            }

            if args_owned.iter().any(|a| a == "--verify") {
                return Ok(mock_cmd_result(
                    !fail_verify,
                    "mock codesign verify failure",
                ));
            }

            Ok(mock_cmd_result(
                false,
                &format!("unexpected command: {program_str}"),
            ))
        })
    }
}

/// 构造包含 x86_64 与 arm64 双架构切片的合成通用二进制字节数组。
fn build_synthetic_universal_binary(x86_size: u32, arm_size: u32) -> Vec<u8> {
    let x86_offset = 4096u32;
    let arm_offset = x86_offset + x86_size;
    let total_size = (arm_offset + arm_size) as usize;
    let mut data = Vec::with_capacity(total_size);
    data.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    for (cpu, sub, off, size, align) in [
        (CPU_TYPE_X86_64, 3u32, x86_offset, x86_size, 12u32),
        (CPU_TYPE_ARM64, 0u32, arm_offset, arm_size, 12u32),
    ] {
        data.extend_from_slice(&cpu.to_be_bytes());
        data.extend_from_slice(&sub.to_be_bytes());
        data.extend_from_slice(&off.to_be_bytes());
        data.extend_from_slice(&size.to_be_bytes());
        data.extend_from_slice(&align.to_be_bytes());
    }
    data.resize(total_size, 0xAB);
    data
}

/// 在指定根目录创建带有 Info.plist、语言包和通用二进制的合成应用包。
fn create_synthetic_app(
    root: &Path,
    name: &str,
    bundle_id: &str,
    lprojs: &[&str],
    universal_sizes: Option<(u32, u32)>,
) -> Result<PathBuf, Box<dyn Error>> {
    let app = root.join(format!("{name}.app"));
    let macos = app.join("Contents/MacOS");
    let resources = app.join("Contents/Resources");
    fs::create_dir_all(&macos)?;
    fs::create_dir_all(&resources)?;

    let plist_body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
         <key>CFBundleName</key><string>{name}</string>\
         <key>CFBundleExecutable</key><string>{name}</string>\
         </dict></plist>"
    );
    fs::write(app.join("Contents/Info.plist"), plist_body)?;

    for lproj in lprojs {
        let dir = resources.join(lproj);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("Localizable.strings"), vec![b'x'; 8192])?;
    }

    if let Some((x86_size, arm_size)) = universal_sizes {
        let bin = macos.join(name);
        fs::write(&bin, build_synthetic_universal_binary(x86_size, arm_size))?;
        let mut perms = fs::metadata(&bin)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin, perms)?;
    }

    Ok(app)
}

/// 验证默认关闭配置下不会扫描任何应用语言包或通用二进制条目。
#[test]
fn default_config_disables_binary_slimming_scan() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    create_synthetic_app(
        &root,
        "DemoTool",
        "com.example.demotool",
        &["Base.lproj", "en.lproj", "fr.lproj", "de.lproj"],
        Some((16_384, 12_288)),
    )?;

    let cfg = CleanupConfig::default_macos();
    assert!(!cfg.enable_binary_slimming);
    let active = ActiveUsageSnapshot::default();
    let options = BinarySlimmingScanOptions {
        app_roots: &[root],
        config: &cfg,
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        min_bytes: 1,
    };
    let output = scan_binary_slimming_with_inspector(&options, &|_| CodeSignPosture::Resignable {
        kind: ResignableKind::Unsigned,
        summary: "unsigned".to_string(),
    });
    assert!(output.items.is_empty());
    Ok(())
}

/// 验证语言包扫描会严格保留基础语言、系统首选语言与自定义保留语言列表。
#[test]
fn lproj_scan_preserves_base_en_zh_system_and_custom_languages() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let prefs_path = root.join("GlobalPreferences.plist");
    fs::write(
        &prefs_path,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict>\
         <key>AppleLanguages</key><array><string>ja-JP</string><string>en-US</string></array>\
         </dict></plist>",
    )?;
    let preferred = detect_system_preferred_languages_from(&prefs_path);
    assert_eq!(preferred, vec!["ja-JP".to_string(), "en-US".to_string()]);

    create_synthetic_app(
        &root,
        "MultiLang",
        "com.example.multilang",
        &[
            "Base.lproj",
            "en.lproj",
            "en_US.lproj",
            "zh.lproj",
            "zh-Hans.lproj",
            "zh_CN.lproj",
            "ja.lproj",
            "ko.lproj",
            "fr.lproj",
            "de.lproj",
        ],
        None,
    )?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.enable_binary_slimming = true;
    cfg.preserved_languages = vec!["ko".to_string()];
    let active = ActiveUsageSnapshot::default();
    let options = BinarySlimmingScanOptions {
        app_roots: &[root],
        config: &cfg,
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &preferred,
        min_bytes: 1,
    };
    let output = scan_binary_slimming_with_inspector(&options, &|_| CodeSignPosture::Resignable {
        kind: ResignableKind::AdHoc,
        summary: "adhoc".to_string(),
    });

    assert_eq!(output.items.len(), 1);
    let item = &output.items[0];
    assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
    assert_eq!(item.action, CleanupActionKind::RemoveAppLanguages);
    assert!(!item.recommended_selected);
    assert_eq!(item.resource_id, "lproj:de.lproj,fr.lproj");
    Ok(())
}

/// 验证受保护应用、运行中应用与可重签应用在分级、动作类型、忽略规则与永不自动勾选上的行为。
#[test]
fn scan_grades_protected_running_ignored_and_resignable_apps() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let resignable = create_synthetic_app(
        &root,
        "OpenTool",
        "com.example.opentool",
        &["Base.lproj", "fr.lproj"],
        Some((20_480, 12_288)),
    )?;
    let protected = create_synthetic_app(
        &root,
        "SignedApp",
        "com.example.signed",
        &["Base.lproj", "es.lproj"],
        Some((16_384, 12_288)),
    )?;
    let running = create_synthetic_app(
        &root,
        "RunningApp",
        "com.example.running",
        &["Base.lproj", "it.lproj"],
        None,
    )?;
    let ignored = create_synthetic_app(
        &root,
        "IgnoredApp",
        "com.example.ignored",
        &["Base.lproj", "ru.lproj"],
        None,
    )?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.enable_binary_slimming = true;
    cfg.ignored_paths
        .push(ignored.to_string_lossy().to_string());
    let active = ActiveUsageSnapshot::default().with_running_apps(vec![(
        Some("com.example.running".to_string()),
        "RunningApp".to_string(),
    )]);
    let options = BinarySlimmingScanOptions {
        app_roots: &[root],
        config: &cfg,
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        min_bytes: 1,
    };

    let output = scan_binary_slimming_with_inspector(&options, &|path| {
        if path == resignable.as_path() {
            CodeSignPosture::Resignable {
                kind: ResignableKind::Unsigned,
                summary: "未签名第三方应用".to_string(),
            }
        } else {
            CodeSignPosture::Protected {
                reason: "已启用 Hardened Runtime，禁止修改".to_string(),
            }
        }
    });

    assert_eq!(output.items.len(), 5);
    assert!(output.items.iter().all(|item| !item.recommended_selected));
    assert!(
        !output
            .items
            .iter()
            .any(|item| item.target_path == ignored.to_string_lossy())
    );
    assert_resignable_and_locked_items(&output.items, &resignable, &[&protected, &running])?;
    Ok(())
}

/// 断言扫描结果中可重签应用与受保护应用条目的风险等级、动作与保护说明符合预期。
fn assert_resignable_and_locked_items(
    items: &[omm_domain::CleanupItem],
    resignable: &Path,
    locked_paths: &[&PathBuf],
) -> TestResult {
    let resignable_str = resignable.to_string_lossy();
    let open_lproj = items
        .iter()
        .find(|i| {
            i.target_path == resignable_str && i.action == CleanupActionKind::RemoveAppLanguages
        })
        .ok_or("missing resignable lproj item")?;
    assert_eq!(open_lproj.risk, CleanupRiskLevel::ReviewRequired);
    assert!(open_lproj.protection_reason.is_none());

    let open_bin = items
        .iter()
        .find(|i| {
            i.target_path == resignable_str && i.action == CleanupActionKind::ThinUniversalBinary
        })
        .ok_or("missing resignable binary item")?;
    assert_eq!(open_bin.risk, CleanupRiskLevel::ReviewRequired);
    assert_eq!(open_bin.size_bytes, 20_480);
    assert_eq!(open_bin.resource_id, "thin:arm64:Contents/MacOS/OpenTool");

    for locked_path in locked_paths {
        let locked_str = locked_path.to_string_lossy();
        let locked_items: Vec<_> = items
            .iter()
            .filter(|i| i.target_path == locked_str)
            .collect();
        assert!(!locked_items.is_empty());
        for item in locked_items {
            assert_eq!(item.risk, CleanupRiskLevel::Protected);
            assert_eq!(item.action, CleanupActionKind::AdvisoryOnly);
            assert!(item.protection_reason.is_some());
        }
    }
    Ok(())
}

/// 返回用于执行单元测试的普通 ad-hoc 可重签分级结果。
fn adhoc_inspector(_: &Path) -> CodeSignPosture {
    CodeSignPosture::Resignable {
        kind: ResignableKind::AdHoc,
        summary: "adhoc".to_string(),
    }
}

/// 构造指向普通 ad-hoc 检签器与指定模拟运行器的测试执行上下文。
fn build_exec_ctx<'a>(
    active: &'a ActiveUsageSnapshot,
    runner: &'a dyn SlimmingCommandRunner,
    inspector: &'a dyn crate::binary_slimming_exec::SlimmingCodesignInspector,
) -> SlimmingExecContext<'a> {
    SlimmingExecContext {
        active_guard: active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner,
        codesign_inspector: inspector,
    }
}

/// 验证语言包清理成功执行时移除冗余目录、调用重签验证、精确回报回收字节且不残留备份。
#[tokio::test]
async fn execute_remove_app_languages_succeeds_and_cleans_backup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = create_synthetic_app(
        &root,
        "LangApp",
        "com.example.langapp",
        &["Base.lproj", "en.lproj", "fr.lproj", "de.lproj"],
        None,
    )?;

    let runner = MockSlimmingRunner::succeeding(4096);
    let active = ActiveUsageSnapshot::default();
    let ctx = build_exec_ctx(&active, &runner, &adhoc_inspector);
    let req = CleanupActionRequest {
        item_id: "slimming:lproj:test".to_string(),
        action: CleanupActionKind::RemoveAppLanguages,
        resource_id: "lproj:de.lproj,fr.lproj".to_string(),
        target_path: app.to_string_lossy().to_string(),
    };

    let outcome = execute_remove_app_languages_with(&req, &ctx).await;
    assert!(outcome.succeeded, "unexpected failure: {}", outcome.message);
    assert!(outcome.reclaimed_bytes > 0);
    assert!(app.join("Contents/Resources/Base.lproj").is_dir());
    assert!(app.join("Contents/Resources/en.lproj").is_dir());
    assert!(!app.join("Contents/Resources/fr.lproj").exists());
    assert!(!app.join("Contents/Resources/de.lproj").exists());

    let calls = runner.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, PathBuf::from("/usr/bin/codesign"));
    assert_eq!(calls[0].1[..4], ["--force", "--deep", "--sign", "-"]);
    assert_eq!(calls[1].0, PathBuf::from("/usr/bin/codesign"));
    assert_eq!(calls[1].1[..3], ["--verify", "--deep", "--strict"]);
    assert_no_leftover_backups(&root)?;
    Ok(())
}

/// 验证语言包清理后重签完整性校验失败时能完整回滚可执行文件字节、语言包、符号链接与原始签名。
#[tokio::test]
async fn execute_remove_app_languages_rolls_back_on_verify_failure() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = create_synthetic_app(
        &root,
        "RollbackLang",
        "com.example.rollbacklang",
        &["Base.lproj", "fr.lproj"],
        Some((12_288, 8192)),
    )?;
    let exec_path = app.join("Contents/MacOS/RollbackLang");
    let original_exec = fs::read(&exec_path)?;
    let frameworks = app.join("Contents/Frameworks/Sample.framework");
    fs::create_dir_all(frameworks.join("Versions/A"))?;
    fs::write(frameworks.join("Versions/A/Sample"), b"framework-bin")?;
    std::os::unix::fs::symlink("A", frameworks.join("Versions/Current"))?;
    let sig_dir = app.join("Contents/_CodeSignature");
    fs::create_dir_all(&sig_dir)?;
    fs::write(sig_dir.join("CodeResources"), b"original-seal")?;

    let mut runner = MockSlimmingRunner::succeeding(4096);
    runner.fail_codesign_verify = true;
    runner.mutate_executable_on_sign = true;
    let active = ActiveUsageSnapshot::default();
    let ctx = build_exec_ctx(&active, &runner, &adhoc_inspector);
    let req = CleanupActionRequest {
        item_id: "slimming:lproj:rollback".to_string(),
        action: CleanupActionKind::RemoveAppLanguages,
        resource_id: "lproj:fr.lproj".to_string(),
        target_path: app.to_string_lossy().to_string(),
    };

    let outcome = execute_remove_app_languages_with(&req, &ctx).await;
    assert!(!outcome.succeeded);
    assert_eq!(outcome.reclaimed_bytes, 0);
    assert_eq!(fs::read(&exec_path)?, original_exec);
    assert!(
        app.join("Contents/Resources/fr.lproj/Localizable.strings")
            .is_file()
    );
    assert_eq!(
        fs::read_link(frameworks.join("Versions/Current"))?,
        PathBuf::from("A")
    );
    assert_eq!(fs::read(sig_dir.join("CodeResources"))?, b"original-seal");
    assert_no_leftover_backups(&root)?;
    Ok(())
}

/// 验证通用二进制瘦身成功时精确统计回收字节，且在 lipo 或校验失败时完整恢复原文件。
#[tokio::test]
async fn execute_thin_universal_binary_succeeds_and_rolls_back_on_failures() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = create_synthetic_app(
        &root,
        "FatTool",
        "com.example.fattool",
        &["Base.lproj"],
        Some((24_576, 12_288)),
    )?;
    let bin_path = app.join("Contents/MacOS/FatTool");
    let orig_bytes = fs::read(&bin_path)?;
    let orig_len = orig_bytes.len() as u64;

    let active = ActiveUsageSnapshot::default();
    let req = CleanupActionRequest {
        item_id: "slimming:bin:test".to_string(),
        action: CleanupActionKind::ThinUniversalBinary,
        resource_id: "thin:arm64:Contents/MacOS/FatTool".to_string(),
        target_path: app.to_string_lossy().to_string(),
    };

    let mut verify_fail_runner = MockSlimmingRunner::succeeding(12_288);
    verify_fail_runner.fail_codesign_verify = true;
    let fail_ctx = build_exec_ctx(&active, &verify_fail_runner, &adhoc_inspector);
    let failed = execute_thin_universal_binary_with(&req, &fail_ctx).await;
    assert!(!failed.succeeded);
    assert_eq!(failed.reclaimed_bytes, 0);
    assert_eq!(fs::read(&bin_path)?, orig_bytes);
    assert!(!app.join("Contents/_CodeSignature").exists());
    assert_no_leftover_backups(&root)?;

    let ok_runner = MockSlimmingRunner::succeeding(12_288);
    let ok_ctx = build_exec_ctx(&active, &ok_runner, &adhoc_inspector);
    let succeeded = execute_thin_universal_binary_with(&req, &ok_ctx).await;
    assert!(
        succeeded.succeeded,
        "unexpected failure: {}",
        succeeded.message
    );
    assert_eq!(succeeded.reclaimed_bytes, orig_len - 12_288);
    assert_eq!(fs::metadata(&bin_path)?.len(), 12_288);
    assert_no_leftover_backups(&root)?;
    Ok(())
}

/// 模拟 codesign --force --deep 重写应用 Contents/MacOS 下可执行文件的嵌入式签名载荷。
fn mutate_macos_executables_for_test(app_path: &Path) {
    let macos_dir = app_path.join("Contents/MacOS");
    let Ok(entries) = fs::read_dir(macos_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let _ = fs::write(&path, b"MUTATED_LC_CODE_SIGNATURE_PAYLOAD");
        }
    }
}

/// 断言测试父目录中不存在任何未清理的临时备份目录。
fn assert_no_leftover_backups(dir: &Path) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with(".ohmymac-slimming-backup-"),
            "unexpected leftover backup directory: {name}"
        );
    }
    Ok(())
}
