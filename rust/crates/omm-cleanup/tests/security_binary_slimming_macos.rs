//! 基于真实 macOS clang、lipo 与 codesign 的瘦身重签、Entitlements 及内嵌框架安全端到端测试。

#![cfg(target_os = "macos")]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use omm_cleanup::DeepCleanupService;
use omm_domain::{CleanupActionKind, CleanupActionRequest, CleanupConfig, MacOsSafetyGuard};
use omm_scanner::{current_host_macho_arch, inspect_app_codesign_posture, inspect_fat_binary};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于真实 macOS 瘦身安全测试的清理动作请求。
fn make_request(
    action: CleanupActionKind,
    resource_id: &str,
    target_path: &str,
) -> CleanupActionRequest {
    CleanupActionRequest {
        item_id: "sec-macos-slim".to_string(),
        action,
        resource_id: resource_id.to_string(),
        target_path: target_path.to_string(),
    }
}

/// 使用本机 clang 构建一个包含双架构可执行文件与多语言包的真实测试应用包。
fn build_real_macos_universal_app(
    root: &Path,
    name: &str,
) -> Result<Option<(PathBuf, PathBuf)>, Box<dyn Error>> {
    let clang = Path::new("/usr/bin/clang");
    if !clang.is_file() {
        return Ok(None);
    }
    let src = root.join(format!("{name}_main.c"));
    fs::write(&src, "int main(void) { return 0; }\n")?;

    let app = root.join(format!("{name}.app"));
    fs::create_dir_all(app.join("Contents/MacOS"))?;
    fs::create_dir_all(app.join("Contents/Resources/Base.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/en.lproj"))?;
    fs::create_dir_all(app.join("Contents/Resources/fr.lproj"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <plist version=\"1.0\"><dict>\
             <key>CFBundleIdentifier</key><string>com.example.{name}</string>\
             <key>CFBundleName</key><string>{name}</string>\
             <key>CFBundleExecutable</key><string>{name}</string>\
             <key>CFBundlePackageType</key><string>APPL</string>\
             </dict></plist>"
        ),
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

    let bin = app.join("Contents/MacOS").join(name);
    let compile = Command::new(clang)
        .args(["-arch", "arm64", "-arch", "x86_64"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()?;
    if !compile.status.success() {
        return Ok(None);
    }
    Ok(Some((app, bin)))
}

/// 验证真实 macOS 下 ad-hoc 应用可安全瘦身重签，且 Hardened Runtime 与保留语言均被拒绝。
#[tokio::test]
async fn macos_real_lipo_codesign_and_entitlements_safety_gate() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let Some((app, bin)) = build_real_macos_universal_app(&root, "RealSlimDemo")? else {
        return Ok(());
    };

    let sign_adhoc = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app)
        .output()?;
    assert!(sign_adhoc.status.success());
    assert!(inspect_app_codesign_posture(&app).is_resignable());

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

    let host_arch = current_host_macho_arch();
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
    assert!(inspect_fat_binary(&bin, host_arch).is_none());

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app)
        .output()?;
    assert!(verify.status.success());

    let ent_plist = root.join("sandbox.plist");
    fs::write(
        &ent_plist,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
    )?;
    let sign_ent = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&ent_plist)
        .arg(&app)
        .output()?;
    assert!(sign_ent.status.success());
    assert!(!inspect_app_codesign_posture(&app).is_resignable());

    let sign_hardened = Command::new("/usr/bin/codesign")
        .args(["--force", "--options", "runtime", "--sign", "-"])
        .arg(&app)
        .output()?;
    assert!(sign_hardened.status.success());
    assert!(!inspect_app_codesign_posture(&app).is_resignable());
    fs::create_dir_all(app.join("Contents/Resources/de.lproj"))?;
    fs::write(app.join("Contents/Resources/de.lproj/Main.strings"), b"de")?;
    let blocked_req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:de.lproj",
        app.to_str().unwrap_or(""),
    );
    assert!(!service.execute_cli_action(&blocked_req).await.succeeded);
    assert!(app.join("Contents/Resources/de.lproj").is_dir());
    Ok(())
}

/// 验证外层为未签名或普通 ad-hoc 的应用包若包含受保护的内嵌框架，整体仍被判定为 Protected 并拒绝裁剪。
#[tokio::test]
async fn macos_nested_protected_framework_locks_outer_adhoc_app() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let Some((wrapper_app, _)) = build_real_macos_universal_app(&root, "OuterWrapper")? else {
        return Ok(());
    };

    let helper_src = root.join("helper.c");
    fs::write(&helper_src, "int helper_fn(void) { return 42; }\n")?;
    let fw_root = wrapper_app.join("Contents/Frameworks/Locked.framework");
    let fw_versions_a = fw_root.join("Versions/A");
    fs::create_dir_all(fw_versions_a.join("Resources"))?;
    fs::write(
        fw_versions_a.join("Resources/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleIdentifier</key><string>com.example.lockedfw</string>\
         <key>CFBundleName</key><string>Locked</string>\
         <key>CFBundleExecutable</key><string>Locked</string>\
         <key>CFBundlePackageType</key><string>FMWK</string>\
         <key>CFBundleVersion</key><string>1.0</string>\
         </dict></plist>",
    )?;
    let fw_bin = fw_versions_a.join("Locked");
    let compile_fw = Command::new("/usr/bin/clang")
        .args(["-dynamiclib", "-arch", "arm64"])
        .arg(&helper_src)
        .arg("-o")
        .arg(&fw_bin)
        .output()?;
    if !compile_fw.status.success() {
        return Ok(());
    }
    std::os::unix::fs::symlink("A", fw_root.join("Versions/Current"))?;
    std::os::unix::fs::symlink("Versions/Current/Locked", fw_root.join("Locked"))?;
    std::os::unix::fs::symlink("Versions/Current/Resources", fw_root.join("Resources"))?;

    let sign_nested_hardened = Command::new("/usr/bin/codesign")
        .args(["--force", "--options", "runtime", "--sign", "-"])
        .arg(&fw_root)
        .output()?;
    assert!(
        sign_nested_hardened.status.success(),
        "nested framework sign failed: {}",
        String::from_utf8_lossy(&sign_nested_hardened.stderr)
    );

    let sign_outer_adhoc = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&wrapper_app)
        .output()?;
    assert!(
        sign_outer_adhoc.status.success(),
        "outer ad-hoc sign failed: {}",
        String::from_utf8_lossy(&sign_outer_adhoc.stderr)
    );

    let posture = inspect_app_codesign_posture(&wrapper_app);
    assert!(
        !posture.is_resignable(),
        "nested Hardened Runtime framework must lock outer ad-hoc app: {posture:?}"
    );
    assert!(
        posture
            .protection_reason()
            .is_some_and(|r| r.contains("内嵌组件"))
    );

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    let req = make_request(
        CleanupActionKind::RemoveAppLanguages,
        "lproj:fr.lproj",
        wrapper_app.to_str().unwrap_or(""),
    );
    let outcome = service.execute_cli_action(&req).await;
    assert!(!outcome.succeeded);
    assert!(wrapper_app.join("Contents/Resources/fr.lproj").is_dir());
    Ok(())
}
