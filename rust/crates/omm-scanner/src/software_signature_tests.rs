//! 应用静态代码签名状态、公证状态解析器及 macOS 实测与命令注入安全防护测试。

use std::fs;
#[cfg(target_os = "macos")]
use std::path::Path;

use omm_domain::{CodeSignStatus, NotarizationStatus};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 验证 codesign 输出解析覆盖有效签名、Team ID、签名损坏、Ad-hoc 与未签名分类。
#[test]
fn codesign_status_parser_classifies_valid_broken_adhoc_and_unsigned() {
    let valid_dvv = "\
Executable=/Applications/Example.app/Contents/MacOS/Example
Identifier=com.example.app
CodeDirectory v=20500 size=4096 flags=0x10000(runtime) hashes=120+7 location=embedded
Authority=Developer ID Application: Example Corp (TEAM987654)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=TEAM987654
Notarization Ticket=stapled
";
    let (status, team_id, _) = classify_codesign_status(valid_dvv, true, Some(("", true)));
    assert_eq!(status, CodeSignStatus::SignedValid);
    assert_eq!(team_id.as_deref(), Some("TEAM987654"));

    let (broken_status, broken_team, broken_parsed) = classify_codesign_status(
        valid_dvv,
        true,
        Some((
            "/Applications/Example.app: a sealed resource is missing or invalid\nfile modified: Contents/Resources/data.json\n",
            false,
        )),
    );
    assert_eq!(broken_status, CodeSignStatus::BrokenSignature);
    assert_eq!(broken_team.as_deref(), Some("TEAM987654"));
    assert_eq!(
        classify_notarization_status(false, broken_status, broken_parsed.as_ref(), None),
        NotarizationStatus::NotNotarized
    );

    let adhoc_dvv = "\
Executable=/Applications/Adhoc.app/Contents/MacOS/Adhoc
Identifier=com.example.adhoc
CodeDirectory v=20400 size=257 flags=0x2(adhoc) hashes=4+0 location=embedded
Signature=adhoc
TeamIdentifier=not set
";
    let (adhoc_status, adhoc_team, adhoc_parsed) =
        classify_codesign_status(adhoc_dvv, true, Some(("", true)));
    assert_eq!(adhoc_status, CodeSignStatus::AdHoc);
    assert!(adhoc_team.is_none());
    assert_eq!(
        classify_notarization_status(false, adhoc_status, adhoc_parsed.as_ref(), None),
        NotarizationStatus::NotNotarized
    );

    let (unsigned_status, unsigned_team, unsigned_parsed) = classify_codesign_status(
        "/Applications/Unsigned.app: code object is not signed at all\n",
        false,
        None,
    );
    assert_eq!(unsigned_status, CodeSignStatus::Unsigned);
    assert!(unsigned_team.is_none());
    assert_eq!(
        classify_notarization_status(false, unsigned_status, unsigned_parsed.as_ref(), None),
        NotarizationStatus::NotNotarized
    );
}

/// 验证 spctl 与路径归属解析覆盖公证开发者、App Store、未公证与系统内置分类。
#[test]
fn notarization_parser_classifies_notarized_unnotarized_and_system() {
    let valid_dvv = "\
Executable=/Applications/Example.app/Contents/MacOS/Example
Identifier=com.example.app
CodeDirectory v=20500 size=4096 flags=0x10000(runtime) hashes=120+7 location=embedded
Authority=Developer ID Application: Example Corp (TEAM987654)
TeamIdentifier=TEAM987654
Notarization Ticket=stapled
";
    let (status, _, parsed) = classify_codesign_status(valid_dvv, true, Some(("", true)));
    assert_eq!(
        classify_notarization_status(
            false,
            status,
            parsed.as_ref(),
            Some((
                "/Applications/Example.app: accepted\nsource=Notarized Developer ID\n",
                true
            )),
        ),
        NotarizationStatus::Notarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            status,
            parsed.as_ref(),
            Some((
                "/Applications/StoreApp.app: accepted\nsource=Mac App Store\n",
                true
            )),
        ),
        NotarizationStatus::Notarized
    );
    assert_eq!(
        classify_notarization_status(true, status, parsed.as_ref(), None),
        NotarizationStatus::SystemBuiltIn
    );

    let unnotarized_dvv = "\
Executable=/Applications/LocalDev.app/Contents/MacOS/LocalDev
Identifier=com.example.localdev
CodeDirectory v=20500 size=2048 flags=0x0(none) hashes=40+5 location=embedded
Authority=Developer ID Application: Local Dev (DEVTEAM123)
TeamIdentifier=DEVTEAM123
";
    let (unnot_status, unnot_team, unnot_parsed) =
        classify_codesign_status(unnotarized_dvv, true, Some(("", true)));
    assert_eq!(unnot_status, CodeSignStatus::SignedValid);
    assert_eq!(unnot_team.as_deref(), Some("DEVTEAM123"));
    assert_eq!(
        classify_notarization_status(
            false,
            unnot_status,
            unnot_parsed.as_ref(),
            Some((
                "/Applications/LocalDev.app: rejected\nsource=Unnotarized Developer ID\n",
                false
            )),
        ),
        NotarizationStatus::NotNotarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            status,
            parsed.as_ref(),
            Some((
                "/Applications/AppleHelper.app: accepted\nsource=Apple System\n",
                true
            )),
        ),
        NotarizationStatus::Notarized
    );
}

/// 验证 Gatekeeper 本地覆盖放行、旧版未公证 Developer ID 与关闭 Gatekeeper 时的回退逻辑。
#[test]
fn notarization_parser_handles_overrides_legacy_dev_id_and_disabled_gatekeeper() {
    let stapled_dvv = "\
Executable=/Applications/Example.app/Contents/MacOS/Example
Identifier=com.example.app
CodeDirectory v=20500 size=4096 flags=0x10000(runtime) hashes=120+7 location=embedded
Authority=Developer ID Application: Example Corp (TEAM987654)
TeamIdentifier=TEAM987654
Notarization Ticket=stapled
";
    let unnotarized_dvv = "\
Executable=/Applications/LocalDev.app/Contents/MacOS/LocalDev
Identifier=com.example.localdev
CodeDirectory v=20500 size=2048 flags=0x0(none) hashes=40+5 location=embedded
Authority=Developer ID Application: Local Dev (DEVTEAM123)
TeamIdentifier=DEVTEAM123
";
    let (status, _, parsed) = classify_codesign_status(stapled_dvv, true, Some(("", true)));
    let (unnot_status, _, unnot_parsed) =
        classify_codesign_status(unnotarized_dvv, true, Some(("", true)));

    assert_eq!(
        classify_notarization_status(
            false,
            unnot_status,
            unnot_parsed.as_ref(),
            Some((
                "/Applications/Overridden.app: accepted (override)\nsource=override\n",
                true
            )),
        ),
        NotarizationStatus::NotNotarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            unnot_status,
            unnot_parsed.as_ref(),
            Some((
                "/Applications/LegacyDevID.app: accepted\nsource=Developer ID\n",
                true
            )),
        ),
        NotarizationStatus::NotNotarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            status,
            parsed.as_ref(),
            Some(("/Applications/Example.app: assessments disabled\n", false)),
        ),
        NotarizationStatus::Notarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            unnot_status,
            unnot_parsed.as_ref(),
            Some(("/Applications/LocalDev.app: assessments disabled\n", false)),
        ),
        NotarizationStatus::Unknown
    );
}

/// 验证 codesign --verify 遭遇权限不足、文件不存在或子系统内部错误时返回 Unknown 而非签名损坏。
#[test]
fn codesign_verify_non_signature_errors_return_unknown() {
    let valid_dvv = "\
Executable=/Applications/Protected.app/Contents/MacOS/Protected
Identifier=com.example.protected
CodeDirectory v=20500 size=4096 flags=0x10000(runtime) hashes=120+7 location=embedded
Authority=Developer ID Application: Example Corp (TEAM987654)
TeamIdentifier=TEAM987654
";
    for err_output in [
        "/Applications/Protected.app: Operation not permitted\n",
        "/Applications/Protected.app: Permission denied\n",
        "/Applications/Protected.app: No such file or directory\n",
        "/Applications/Protected.app: internal error in Code Signing subsystem\n",
    ] {
        let (status, team_id, _) =
            classify_codesign_status(valid_dvv, true, Some((err_output, false)));
        assert_eq!(
            status,
            CodeSignStatus::Unknown,
            "non-signature error must yield Unknown: {err_output}"
        );
        assert_eq!(team_id.as_deref(), Some("TEAM987654"));
    }
}

/// 构造用于 macOS 真实代码签名测试的最小应用程序包结构。
#[cfg(target_os = "macos")]
fn create_minimal_app_bundle(app_dir: &Path, exec_name: &str) -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let macos_dir = app_dir.join("Contents/MacOS");
    let resources_dir = app_dir.join("Contents/Resources");
    fs::create_dir_all(&macos_dir)?;
    fs::create_dir_all(&resources_dir)?;

    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>{exec_name}</string>\
         <key>CFBundleIdentifier</key><string>com.example.sigtest</string>\
         <key>CFBundleName</key><string>{exec_name}</string>\
         <key>CFBundlePackageType</key><string>APPL</string>\
         <key>CFBundleShortVersionString</key><string>1.0.0</string>\
         </dict></plist>"
    );
    fs::write(app_dir.join("Contents/Info.plist"), plist)?;
    let exec_path = macos_dir.join(exec_name);
    fs::write(&exec_path, "#!/bin/sh\nexit 0\n")?;
    let mut perms = fs::metadata(&exec_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&exec_path, perms)?;
    fs::write(resources_dir.join("sealed.txt"), b"original-sealed-data")?;
    Ok(())
}

/// 验证 macOS 真实未签名、Ad-hoc 签名、篡改破坏签名以及系统内置应用包的精确检测结果。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_live_signature_inspection_detects_unsigned_adhoc_tampered_and_system() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let unsigned_app = root.join("UnsignedDemo.app");
    create_minimal_app_bundle(&unsigned_app, "UnsignedDemo")?;
    let unsigned_meta = inspect_software_signature_metadata_async(&unsigned_app).await;
    assert_eq!(unsigned_meta.code_sign_status, CodeSignStatus::Unsigned);
    assert_eq!(
        unsigned_meta.notarization_status,
        NotarizationStatus::NotNotarized
    );

    let adhoc_app = root.join("AdHocDemo.app");
    create_minimal_app_bundle(&adhoc_app, "AdHocDemo")?;
    let sign_out = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--"])
        .arg(&adhoc_app)
        .output()?;
    assert!(sign_out.status.success());

    let adhoc_meta = inspect_software_signature_metadata_async(&adhoc_app).await;
    assert_eq!(adhoc_meta.code_sign_status, CodeSignStatus::AdHoc);
    assert_eq!(
        adhoc_meta.notarization_status,
        NotarizationStatus::NotNotarized
    );

    fs::write(
        adhoc_app.join("Contents/Resources/sealed.txt"),
        b"tampered-after-signing",
    )?;
    let broken_meta = inspect_software_signature_metadata_async(&adhoc_app).await;
    assert_eq!(
        broken_meta.code_sign_status,
        CodeSignStatus::BrokenSignature
    );
    assert_eq!(
        broken_meta.notarization_status,
        NotarizationStatus::NotNotarized
    );

    let system_calc = Path::new("/System/Applications/Calculator.app");
    if system_calc.exists() {
        let sys_meta = inspect_software_signature_metadata_async(system_calc).await;
        assert_eq!(sys_meta.code_sign_status, CodeSignStatus::SignedValid);
        assert_eq!(
            sys_meta.notarization_status,
            NotarizationStatus::SystemBuiltIn
        );
    }
    Ok(())
}

/// 验证包含 Shell 元字符的恶意构造应用名绝不会触发命令注入或创建金丝雀文件。
#[tokio::test]
async fn signature_inspection_blocks_shell_metacharacter_injection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let canary = root.join("shell_injection_canary.txt");
    let crafted_name = format!(
        "Evil$(touch {});`touch {}`;|touch {}.app",
        canary.display(),
        canary.display(),
        canary.display()
    );
    let crafted_app = root.join(crafted_name);
    fs::create_dir_all(crafted_app.join("Contents/MacOS"))?;
    fs::write(
        crafted_app.join("Contents/MacOS/Evil"),
        "#!/bin/sh\nexit 0\n",
    )?;

    let _meta = inspect_software_signature_metadata_async(&crafted_app).await;
    assert!(
        !canary.exists(),
        "shell metacharacters in .app bundle name must never execute commands"
    );
    Ok(())
}
