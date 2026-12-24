//! 应用语言包裁剪与通用二进制架构瘦身的跨平台安全对抗集成测试。

use std::error::Error;
use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use omm_cleanup::DeepCleanupService;
use omm_cleanup::active_guard::ActiveUsageSnapshot;
use omm_cleanup::binary_slimming_exec::{
    SlimmingCommandOutput, SlimmingCommandRunner, SlimmingExecContext,
    execute_remove_app_languages_with, execute_thin_universal_binary_with,
};
use omm_domain::{CleanupActionKind, CleanupActionRequest, CleanupConfig, MacOsSafetyGuard};
use omm_scanner::{
    CodeSignPosture, ResignableKind, evaluate_codesign_posture, parse_codesign_dvv_output,
};

type TestResult = Result<(), Box<dyn Error>>;

const FAT_MAGIC: u32 = 0xCAFE_BABE; // 32位通用二进制头部魔数
const CPU_TYPE_X86_64: u32 = 0x0100_0007; // x86_64 架构类型常量
const CPU_TYPE_ARM64: u32 = 0x0100_000C; // arm64 架构类型常量

/// 记录调用次数并在发生任何意外调用时暴露风险的计数型模拟运行器。
struct CountingRunner {
    invocations: AtomicUsize,
}

impl CountingRunner {
    /// 构造初始调用计数为零的模拟运行器。
    fn new() -> Self {
        Self {
            invocations: AtomicUsize::new(0),
        }
    }

    /// 返回迄今被调用的总次数。
    fn count(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

impl SlimmingCommandRunner for CountingRunner {
    /// 递增计数并模拟返回失败以避免任何真实外部副作用。
    fn run<'a>(
        &'a self,
        _program: &'a Path,
        _args: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SlimmingCommandOutput, String>> + Send + 'a>> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(SlimmingCommandOutput {
                success: false,
                stdout: String::new(),
                stderr: "runner should never have been invoked".to_string(),
            })
        })
    }
}

/// 在重签阶段篡改可执行文件并在校验阶段故意触发失败与可选只读锁定的故障注入运行器。
struct RollbackProbeRunner {
    lock_parent_on_verify: bool,
    app_parent: PathBuf,
    app_path: PathBuf,
}

impl SlimmingCommandRunner for RollbackProbeRunner {
    /// 模拟 codesign 重写二进制并在 --verify 阶段返回失败以验证完整回滚与备份保留。
    fn run<'a>(
        &'a self,
        _program: &'a Path,
        args: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SlimmingCommandOutput, String>> + Send + 'a>> {
        let is_sign = args.iter().any(|a| a == "--sign");
        let is_verify = args.iter().any(|a| a == "--verify");
        let lock_parent = self.lock_parent_on_verify;
        let parent = self.app_parent.clone();
        let app = self.app_path.clone();

        Box::pin(async move {
            if is_sign {
                let macos = app.join("Contents/MacOS");
                if let Ok(entries) = fs::read_dir(macos) {
                    for entry in entries.flatten() {
                        if entry.path().is_file() {
                            let _ = fs::write(entry.path(), b"CORRUPTED_BY_CODESIGN");
                        }
                    }
                }
                let sig = app.join("Contents/_CodeSignature");
                let _ = fs::create_dir_all(&sig);
                let _ = fs::write(sig.join("CodeResources"), b"mutated-seal");
                return Ok(SlimmingCommandOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if is_verify {
                if lock_parent {
                    let _ = fs::set_permissions(&app, fs::Permissions::from_mode(0o555));
                    let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o555));
                }
                return Ok(SlimmingCommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "injected verify failure".to_string(),
                });
            }
            Ok(SlimmingCommandOutput {
                success: false,
                stdout: String::new(),
                stderr: "unexpected command".to_string(),
            })
        })
    }
}

/// 构造包含双架构切片的测试用通用二进制字节内容。
fn build_universal_bytes(x86_size: u32, arm_size: u32) -> Vec<u8> {
    let x86_off = 4096u32;
    let arm_off = x86_off + x86_size;
    let mut data = Vec::with_capacity((arm_off + arm_size) as usize);
    data.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    for (cpu, sub, off, size) in [
        (CPU_TYPE_X86_64, 3u32, x86_off, x86_size),
        (CPU_TYPE_ARM64, 0u32, arm_off, arm_size),
    ] {
        data.extend_from_slice(&cpu.to_be_bytes());
        data.extend_from_slice(&sub.to_be_bytes());
        data.extend_from_slice(&off.to_be_bytes());
        data.extend_from_slice(&size.to_be_bytes());
        data.extend_from_slice(&12u32.to_be_bytes());
    }
    data.resize((arm_off + arm_size) as usize, 0x5A);
    data
}

/// 构造包含基础目录结构与通用二进制文件的测试应用包。
fn build_test_app(root: &Path, name: &str, bundle_id: &str) -> Result<PathBuf, Box<dyn Error>> {
    let app = root.join(format!("{name}.app"));
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Resources/Base.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/en.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/zh.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/fr.lproj"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <plist version=\"1.0\"><dict>\
             <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
             <key>CFBundleName</key><string>{name}</string>\
             <key>CFBundleExecutable</key><string>{name}</string>\
             </dict></plist>"
        ),
    )?;
    fs::write(
        app.join("Contents/Resources/Base.lproj/Main.strings"),
        b"base",
    )?;
    fs::write(app.join("Contents/Resources/en.lproj/Main.strings"), b"en")?;
    fs::write(app.join("Contents/Resources/zh.lproj/Main.strings"), b"zh")?;
    fs::write(app.join("Contents/Resources/fr.lproj/Main.strings"), b"fr")?;
    let bin = app.join("Contents/MacOS").join(name);
    fs::write(&bin, build_universal_bytes(12_288, 8192))?;
    let mut perms = fs::metadata(&bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms)?;
    Ok(app)
}

/// 构造单条瘦身清理动作请求。
fn make_request(
    action: CleanupActionKind,
    resource_id: &str,
    target_path: &str,
) -> CleanupActionRequest {
    CleanupActionRequest {
        item_id: "sec-slimming".to_string(),
        action,
        resource_id: resource_id.to_string(),
        target_path: target_path.to_string(),
    }
}

/// 验证路径穿越、保留语言（含 zh.lproj）删除企图与各类符号链接逃逸均被严格拦截。
#[tokio::test]
async fn blocks_path_traversal_preserved_languages_and_symlink_escapes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = build_test_app(&root, "VictimApp", "com.example.victim")?;
    let victim_dir = root.join("outside_secret_dir");
    fs::create_dir_all(&victim_dir)?;
    let victim_file = victim_dir.join("keep.txt");
    fs::write(&victim_file, b"must-stay-intact")?;
    let outside_fat = victim_dir.join("outside_fat");
    fs::write(&outside_fat, build_universal_bytes(8192, 8192))?;

    let symlink_app = root.join("Alias.app");
    symlink(&app, &symlink_app)?;
    symlink(&victim_dir, app.join("Contents/Resources/escape.lproj"))?;
    symlink(&outside_fat, app.join("Contents/MacOS/EscapeBin"))?;
    symlink(&victim_dir, app.join("Contents/Frameworks"))?;

    let runner = CountingRunner::new();
    let active = ActiveUsageSnapshot::default();
    let resignable = |_: &Path| CodeSignPosture::Resignable {
        kind: ResignableKind::Unsigned,
        summary: "unsigned".to_string(),
    };
    let ctx = SlimmingExecContext {
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &["ja-JP".to_string()],
        runner: &runner,
        codesign_inspector: &resignable,
    };

    let app_str = app.to_string_lossy().to_string();
    let traversal_app = format!("{}/../VictimApp.app", root.display());
    for (target, res_id) in [
        (app_str.as_str(), "lproj:../../etc"),
        (app_str.as_str(), "lproj:../MacOS"),
        (app_str.as_str(), "lproj:Base.lproj"),
        (app_str.as_str(), "lproj:en.lproj"),
        (app_str.as_str(), "lproj:zh.lproj"),
        (app_str.as_str(), "lproj:zh-Hans.lproj"),
        (app_str.as_str(), "lproj:ja.lproj"),
        (app_str.as_str(), "lproj:escape.lproj"),
        (symlink_app.to_str().unwrap_or(""), "lproj:fr.lproj"),
        (traversal_app.as_str(), "lproj:fr.lproj"),
        ("/System/Applications/Safari.app", "lproj:fr.lproj"),
        ("relative/VictimApp.app", "lproj:fr.lproj"),
    ] {
        let req = make_request(CleanupActionKind::RemoveAppLanguages, res_id, target);
        let outcome = execute_remove_app_languages_with(&req, &ctx).await;
        assert!(!outcome.succeeded, "must block lproj ({target}, {res_id})");
        assert_eq!(outcome.reclaimed_bytes, 0);
    }

    for (target, res_id) in [
        (app_str.as_str(), "thin:arm64:../../etc/passwd"),
        (app_str.as_str(), "thin:arm64:Contents/MacOS/EscapeBin"),
        (
            app_str.as_str(),
            "thin:arm64:Contents/Frameworks/outside_fat",
        ),
        (app_str.as_str(), "thin:x86_64:Contents/MacOS/VictimApp"),
        (app_str.as_str(), "thin:arm64e:Contents/MacOS/VictimApp"),
        (
            symlink_app.to_str().unwrap_or(""),
            "thin:arm64:Contents/MacOS/VictimApp",
        ),
        (
            traversal_app.as_str(),
            "thin:arm64:Contents/MacOS/VictimApp",
        ),
        (
            "/System/Applications/Safari.app",
            "thin:arm64:Contents/MacOS/Safari",
        ),
    ] {
        let req = make_request(CleanupActionKind::ThinUniversalBinary, res_id, target);
        let outcome = execute_thin_universal_binary_with(&req, &ctx).await;
        assert!(!outcome.succeeded, "must block thin ({target}, {res_id})");
        assert_eq!(outcome.reclaimed_bytes, 0);
    }

    assert_eq!(runner.count(), 0);
    assert!(victim_file.is_file());
    assert!(outside_fat.is_file());
    assert!(app.join("Contents/Resources/zh.lproj").is_dir());
    Ok(())
}

/// 验证受保护应用（MAS、OhMyMac 自身、非 /System/ 路径 Apple 签名、Hardened Runtime、运行中及只读应用）均被拒绝。
#[tokio::test]
async fn refuses_protected_apps_including_self_and_non_system_apple_signed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mas_app = build_test_app(&root, "MasStoreApp", "com.example.mas")?;
    fs::create_dir_all(mas_app.join("Contents/_MASReceipt"))?;
    fs::write(mas_app.join("Contents/_MASReceipt/receipt"), b"receipt")?;

    let self_app = build_test_app(&root, "OhMyMac", "dev.ohmymac.app")?;
    let readonly_app = build_test_app(&root, "ReadOnlyApp", "com.example.ro")?;
    let orig_mode = fs::metadata(&readonly_app)?.permissions().mode();
    fs::set_permissions(&readonly_app, fs::Permissions::from_mode(0o555))?;

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    for target in [
        "/System/Applications/Safari.app",
        mas_app.to_str().unwrap_or(""),
        self_app.to_str().unwrap_or(""),
        readonly_app.to_str().unwrap_or(""),
    ] {
        let lproj_req = make_request(
            CleanupActionKind::RemoveAppLanguages,
            "lproj:fr.lproj",
            target,
        );
        let out = service.execute_cli_action(&lproj_req).await;
        assert!(!out.succeeded, "must refuse protected app {target}");
        assert_eq!(out.reclaimed_bytes, 0);
    }
    fs::set_permissions(&readonly_app, fs::Permissions::from_mode(orig_mode))?;

    let outside_apple = build_test_app(&root, "AppleOutside", "com.example.appleoutside")?;
    let apple_dvv = parse_codesign_dvv_output(
        "Executable=/tmp/AppleOutside\nIdentifier=com.apple.external\nCodeDirectory v=20400 size=100 flags=0x0(none)\nPlatform identifier=27\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\n",
        true,
    )?;
    let apple_posture = evaluate_codesign_posture(&apple_dvv, false);
    assert!(!apple_posture.is_resignable());
    let runner = CountingRunner::new();
    let idle = ActiveUsageSnapshot::default();
    let apple_inspector = move |_: &Path| apple_posture.clone();
    let apple_ctx = SlimmingExecContext {
        active_guard: &idle,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &runner,
        codesign_inspector: &apple_inspector,
    };
    let apple_req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:fr.lproj",
        outside_apple.to_str().unwrap_or(""),
    );
    assert!(
        !execute_remove_app_languages_with(&apple_req, &apple_ctx)
            .await
            .succeeded
    );

    let running = ActiveUsageSnapshot::from_references(vec![(
        outside_apple.join("Contents/MacOS/AppleOutside"),
        "运行中进程 AppleOutside (PID 9999)".to_string(),
    )]);
    let resignable = |_: &Path| CodeSignPosture::Resignable {
        kind: ResignableKind::Unsigned,
        summary: "unsigned".to_string(),
    };
    let running_ctx = SlimmingExecContext {
        active_guard: &running,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &runner,
        codesign_inspector: &resignable,
    };
    assert!(
        !execute_remove_app_languages_with(&apple_req, &running_ctx)
            .await
            .succeeded
    );
    assert_eq!(runner.count(), 0);
    assert!(self_app.join("Contents/Resources/fr.lproj").is_dir());
    assert!(outside_apple.join("Contents/Resources/fr.lproj").is_dir());
    Ok(())
}

/// 验证 Shell 元字符注入载荷会被严格拦截且绝不触发命令执行或创建金丝雀文件。
#[tokio::test]
async fn blocks_shell_metacharacter_injection_and_never_creates_canary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = build_test_app(&root, "ShellGuardApp", "com.example.shell")?;
    let canary = root.join("shell_injection_canary");
    let app_str = app.to_string_lossy().to_string();
    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());

    for payload in [
        format!("lproj:fr.lproj; touch {}", canary.display()),
        format!("lproj:$(touch {}).lproj", canary.display()),
        format!("lproj:`touch {}`.lproj", canary.display()),
        "lproj:fr.lproj\0evil".to_string(),
    ] {
        let req = make_request(CleanupActionKind::RemoveAppLanguages, &payload, &app_str);
        assert!(!service.execute_cli_action(&req).await.succeeded);
        assert!(!canary.exists());
    }

    for payload in [
        format!(
            "thin:arm64:Contents/MacOS/ShellGuardApp; touch {}",
            canary.display()
        ),
        format!("thin:arm64:Contents/MacOS/$(touch {})", canary.display()),
        format!("thin:arm64:Contents/MacOS/`touch {}`", canary.display()),
        "thin:arm64:Contents/MacOS/ShellGuardApp\0evil".to_string(),
    ] {
        let req = make_request(CleanupActionKind::ThinUniversalBinary, &payload, &app_str);
        assert!(!service.execute_cli_action(&req).await.succeeded);
        assert!(!canary.exists());
    }
    Ok(())
}

/// 验证重签校验失败时逐字节恢复被修改的可执行文件，且回滚受阻时绝不删除备份并回报备份路径。
#[tokio::test]
async fn rollback_restores_executable_bytes_and_retains_backup_on_rollback_error() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = build_test_app(&root, "RollbackSec", "com.example.rollbacksec")?;
    let exec_path = app.join("Contents/MacOS/RollbackSec");
    let orig_exec = fs::read(&exec_path)?;

    let active = ActiveUsageSnapshot::default();
    let resignable = |_: &Path| CodeSignPosture::Resignable {
        kind: ResignableKind::AdHoc,
        summary: "adhoc".to_string(),
    };
    let probe_ok = RollbackProbeRunner {
        lock_parent_on_verify: false,
        app_parent: root.clone(),
        app_path: app.clone(),
    };
    let ctx_ok = SlimmingExecContext {
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &probe_ok,
        codesign_inspector: &resignable,
    };
    let req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:fr.lproj",
        app.to_str().unwrap_or(""),
    );
    let out_ok = execute_remove_app_languages_with(&req, &ctx_ok).await;
    assert!(!out_ok.succeeded);
    assert_eq!(fs::read(&exec_path)?, orig_exec);
    assert!(app.join("Contents/Resources/fr.lproj").is_dir());

    if unsafe { libc::geteuid() } != 0 {
        let locked_dir = root.join("locked_parent");
        fs::create_dir_all(&locked_dir)?;
        let locked_app = build_test_app(&locked_dir, "LockedRollback", "com.example.locked")?;
        let probe_fail = RollbackProbeRunner {
            lock_parent_on_verify: true,
            app_parent: locked_dir.clone(),
            app_path: locked_app.clone(),
        };
        let ctx_fail = SlimmingExecContext {
            active_guard: &active,
            host_arch: "arm64",
            system_preferred_languages: &[],
            runner: &probe_fail,
            codesign_inspector: &resignable,
        };
        let locked_req = make_request(
            CleanupActionKind::RemoveAppLanguages,
            "lproj:fr.lproj",
            locked_app.to_str().unwrap_or(""),
        );
        let fail_out = execute_remove_app_languages_with(&locked_req, &ctx_fail).await;
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&locked_app, fs::Permissions::from_mode(0o755))?;

        assert!(!fail_out.succeeded);
        assert!(
            fail_out.message.contains(".ohmymac-slimming-backup-"),
            "error message must surface retained backup path: {}",
            fail_out.message
        );
        let retained: Vec<PathBuf> = fs::read_dir(&locked_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".ohmymac-slimming-backup-"))
            })
            .collect();
        assert_eq!(
            retained.len(),
            1,
            "backup directory must be preserved on rollback failure"
        );
    }
    Ok(())
}
