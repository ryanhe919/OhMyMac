//! 应用语言包裁剪与通用二进制架构瘦身的专项安全对抗集成测试。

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
use omm_scanner::{CodeSignPosture, ResignableKind};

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
fn build_test_app(root: &Path, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let app = root.join(format!("{name}.app"));
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Resources/Base.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/en.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/fr.lproj"))?;
    fs::write(
        app.join("Contents/Resources/Base.lproj/Main.strings"),
        b"base",
    )?;
    fs::write(app.join("Contents/Resources/en.lproj/Main.strings"), b"en")?;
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

/// 验证路径穿越、保留语言删除企图与各类符号链接逃逸在语言包和二进制瘦身中均被严格拦截。
#[tokio::test]
async fn blocks_path_traversal_preserved_languages_and_symlink_escapes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = build_test_app(&root, "VictimApp")?;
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
    let lproj_cases = [
        (app_str.as_str(), "lproj:../../etc"),
        (app_str.as_str(), "lproj:../MacOS"),
        (app_str.as_str(), "lproj:Base.lproj"),
        (app_str.as_str(), "lproj:en.lproj"),
        (app_str.as_str(), "lproj:zh-Hans.lproj"),
        (app_str.as_str(), "lproj:ja.lproj"),
        (app_str.as_str(), "lproj:escape.lproj"),
        (symlink_app.to_str().unwrap_or(""), "lproj:fr.lproj"),
        (traversal_app.as_str(), "lproj:fr.lproj"),
        ("/System/Applications/Safari.app", "lproj:fr.lproj"),
        ("relative/VictimApp.app", "lproj:fr.lproj"),
    ];
    for (target, res_id) in lproj_cases {
        let req = make_request(CleanupActionKind::RemoveAppLanguages, res_id, target);
        let outcome = execute_remove_app_languages_with(&req, &ctx).await;
        assert!(!outcome.succeeded, "must block lproj ({target}, {res_id})");
        assert_eq!(outcome.reclaimed_bytes, 0);
    }

    let thin_cases = [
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
    ];
    for (target, res_id) in thin_cases {
        let req = make_request(CleanupActionKind::ThinUniversalBinary, res_id, target);
        let outcome = execute_thin_universal_binary_with(&req, &ctx).await;
        assert!(!outcome.succeeded, "must block thin ({target}, {res_id})");
        assert_eq!(outcome.reclaimed_bytes, 0);
    }

    assert_eq!(runner.count(), 0);
    assert!(victim_file.is_file());
    assert!(outside_fat.is_file());
    assert!(app.join("Contents/Resources/Base.lproj").is_dir());
    assert!(app.join("Contents/Resources/en.lproj").is_dir());
    Ok(())
}

/// 验证受保护应用（MAS、Apple 签名、Hardened Runtime、系统应用、运行中及只读应用）一律拒绝修改。
#[tokio::test]
async fn refuses_all_protected_apps_without_invoking_tools() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mas_app = build_test_app(&root, "MasStoreApp")?;
    fs::create_dir_all(mas_app.join("Contents/_MASReceipt"))?;
    fs::write(mas_app.join("Contents/_MASReceipt/receipt"), b"receipt")?;

    let readonly_app = build_test_app(&root, "ReadOnlyApp")?;
    let orig_mode = fs::metadata(&readonly_app)?.permissions().mode();
    let mut ro_perms = fs::metadata(&readonly_app)?.permissions();
    ro_perms.set_mode(0o555);
    fs::set_permissions(&readonly_app, ro_perms)?;

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    for target in [
        "/System/Applications/Safari.app",
        "/System/Applications/Calculator.app",
        mas_app.to_str().unwrap_or(""),
        readonly_app.to_str().unwrap_or(""),
    ] {
        for (action, res) in [
            (CleanupActionKind::RemoveAppLanguages, "lproj:fr.lproj"),
            (
                CleanupActionKind::ThinUniversalBinary,
                "thin:arm64:Contents/MacOS/MasStoreApp",
            ),
        ] {
            let req = make_request(action, res, target);
            let outcome = service.execute_cli_action(&req).await;
            assert!(
                !outcome.succeeded,
                "service must refuse protected app {target}"
            );
            assert_eq!(outcome.reclaimed_bytes, 0);
        }
    }

    let mut restore_perms = fs::metadata(&readonly_app)?.permissions();
    restore_perms.set_mode(orig_mode);
    fs::set_permissions(&readonly_app, restore_perms)?;

    let running_app = build_test_app(&root, "ActiveApp")?;
    let active = ActiveUsageSnapshot::from_references(vec![(
        running_app.join("Contents/MacOS/ActiveApp"),
        "运行中进程 ActiveApp (PID 9999)".to_string(),
    )]);
    let runner = CountingRunner::new();
    let resignable = |_: &Path| CodeSignPosture::Resignable {
        kind: ResignableKind::Unsigned,
        summary: "unsigned".to_string(),
    };
    let running_ctx = SlimmingExecContext {
        active_guard: &active,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &runner,
        codesign_inspector: &resignable,
    };
    let running_req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:fr.lproj",
        running_app.to_str().unwrap_or(""),
    );
    assert!(
        !execute_remove_app_languages_with(&running_req, &running_ctx)
            .await
            .succeeded
    );

    let hardened_inspector = |_: &Path| CodeSignPosture::Protected {
        reason: "已启用 Hardened Runtime（0x10000）与 Apple 公证".to_string(),
    };
    let idle = ActiveUsageSnapshot::default();
    let hardened_ctx = SlimmingExecContext {
        active_guard: &idle,
        host_arch: "arm64",
        system_preferred_languages: &[],
        runner: &runner,
        codesign_inspector: &hardened_inspector,
    };
    let hardened_req = make_request(
        CleanupActionKind::ThinUniversalBinary,
        "thin:arm64:Contents/MacOS/ActiveApp",
        running_app.to_str().unwrap_or(""),
    );
    assert!(
        !execute_thin_universal_binary_with(&hardened_req, &hardened_ctx)
            .await
            .succeeded
    );
    assert_eq!(runner.count(), 0);
    assert!(mas_app.join("Contents/Resources/fr.lproj").is_dir());
    Ok(())
}

/// 验证 Shell 元字符注入载荷会被严格拦截且绝不触发命令执行或创建金丝雀文件。
#[tokio::test]
async fn blocks_shell_metacharacter_injection_and_never_creates_canary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = build_test_app(&root, "ShellGuardApp")?;
    let canary = root.join("shell_injection_canary");
    let app_str = app.to_string_lossy().to_string();
    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());

    let lproj_payloads = [
        format!("lproj:fr.lproj; touch {}", canary.display()),
        format!("lproj:$(touch {}).lproj", canary.display()),
        format!("lproj:`touch {}`.lproj", canary.display()),
        "lproj:fr.lproj\0evil".to_string(),
    ];
    for payload in &lproj_payloads {
        let req = make_request(CleanupActionKind::RemoveAppLanguages, payload, &app_str);
        let outcome = service.execute_cli_action(&req).await;
        assert!(!outcome.succeeded);
        assert_eq!(outcome.reclaimed_bytes, 0);
        assert!(!canary.exists());
    }

    let thin_payloads = [
        format!(
            "thin:arm64:Contents/MacOS/ShellGuardApp; touch {}",
            canary.display()
        ),
        format!("thin:arm64:Contents/MacOS/$(touch {})", canary.display()),
        format!("thin:arm64:Contents/MacOS/`touch {}`", canary.display()),
        "thin:arm64:Contents/MacOS/ShellGuardApp\0evil".to_string(),
    ];
    for payload in &thin_payloads {
        let req = make_request(CleanupActionKind::ThinUniversalBinary, payload, &app_str);
        let outcome = service.execute_cli_action(&req).await;
        assert!(!outcome.succeeded);
        assert_eq!(outcome.reclaimed_bytes, 0);
        assert!(!canary.exists());
    }

    let malicious_app_path = format!("{}; touch {}.app", app_str, canary.display());
    let req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:fr.lproj",
        &malicious_app_path,
    );
    let outcome = service.execute_cli_action(&req).await;
    assert!(!outcome.succeeded);
    assert!(!canary.exists());
    Ok(())
}

/// 使用本机 clang 构建并 ad-hoc 签名一个真实双架构测试应用包。
#[cfg(target_os = "macos")]
fn build_real_macos_universal_app(
    root: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, Box<dyn Error>> {
    let clang = Path::new("/usr/bin/clang");
    if !clang.is_file() {
        return Ok(None);
    }
    let src = root.join("main.c");
    fs::write(&src, "int main(void) { return 0; }\n")?;

    let app = root.join("RealSlimDemo.app");
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Resources/Base.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/en.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/fr.lproj"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleIdentifier</key><string>com.example.realslim</string>\
         <key>CFBundleName</key><string>RealSlimDemo</string>\
         <key>CFBundleExecutable</key><string>RealSlimDemo</string>\
         <key>CFBundlePackageType</key><string>APPL</string>\
         </dict></plist>",
    )?;
    fs::write(
        app.join("Contents/Resources/Base.lproj/Main.strings"),
        vec![b'b'; 8192],
    )?;
    fs::write(
        app.join("Contents/Resources/en.lproj/Main.strings"),
        vec![b'e'; 8192],
    )?;
    fs::write(
        app.join("Contents/Resources/fr.lproj/Main.strings"),
        vec![b'f'; 16_384],
    )?;

    let bin = app.join("Contents/MacOS/RealSlimDemo");
    let compile = std::process::Command::new(clang)
        .args(["-arch", "arm64", "-arch", "x86_64"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()?;
    if !compile.status.success() {
        return Ok(None);
    }

    let sign_adhoc = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app)
        .output()?;
    assert!(sign_adhoc.status.success());
    Ok(Some((app, bin)))
}

/// 在 macOS 宿主机上使用真实 clang、lipo 与 codesign 端到端验证瘦身重签与 Hardened Runtime 拒绝。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_real_lipo_and_codesign_end_to_end_safety_gate() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let Some((app, bin)) = build_real_macos_universal_app(&root)? else {
        return Ok(());
    };

    let posture = omm_scanner::inspect_app_codesign_posture(&app);
    assert!(
        posture.is_resignable(),
        "expected ad-hoc app resignable: {posture:?}"
    );

    let keep_fr_cfg = CleanupConfig {
        preserved_languages: vec!["fr".to_string()],
        ..CleanupConfig::default()
    };
    let keep_fr_service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), keep_fr_cfg);
    let lproj_req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:fr.lproj",
        app.to_str().unwrap_or(""),
    );
    assert!(
        !keep_fr_service
            .execute_cli_action(&lproj_req)
            .await
            .succeeded
    );
    assert!(app.join("Contents/Resources/fr.lproj").is_dir());

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    let lproj_out = service.execute_cli_action(&lproj_req).await;
    assert!(
        lproj_out.succeeded,
        "real lproj removal failed: {}",
        lproj_out.message
    );
    assert!(lproj_out.reclaimed_bytes > 0);
    assert!(!app.join("Contents/Resources/fr.lproj").exists());
    assert!(app.join("Contents/Resources/Base.lproj").is_dir());

    let host_arch = omm_scanner::current_host_macho_arch();
    let thin_req = make_request(
        CleanupActionKind::ThinUniversalBinary,
        &format!("thin:{host_arch}:Contents/MacOS/RealSlimDemo"),
        app.to_str().unwrap_or(""),
    );
    let thin_out = service.execute_cli_action(&thin_req).await;
    assert!(
        thin_out.succeeded,
        "real binary thinning failed: {}",
        thin_out.message
    );
    assert!(thin_out.reclaimed_bytes > 0);
    assert!(omm_scanner::inspect_fat_binary(&bin, host_arch).is_none());

    let verify = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app)
        .output()?;
    assert!(verify.status.success());

    let sign_hardened = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--options", "runtime", "--sign", "-"])
        .arg(&app)
        .output()?;
    assert!(sign_hardened.status.success());
    assert!(!omm_scanner::inspect_app_codesign_posture(&app).is_resignable());
    fs::create_dir_all(app.join("Contents/Resources/de.lproj"))?;
    fs::write(app.join("Contents/Resources/de.lproj/Main.strings"), b"de")?;
    let blocked_req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:de.lproj",
        app.to_str().unwrap_or(""),
    );
    let blocked_out = service.execute_cli_action(&blocked_req).await;
    assert!(!blocked_out.succeeded);
    assert!(app.join("Contents/Resources/de.lproj").is_dir());
    Ok(())
}
