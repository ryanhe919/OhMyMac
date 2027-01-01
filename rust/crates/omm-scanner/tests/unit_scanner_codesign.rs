//! 验证 omm-scanner 的代码签名安全护栏、内嵌组件巡检、同步异步探测与软件签名公证分类逻辑。

use std::error::Error;
use std::fs;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

use omm_domain::{CodeSignStatus, NotarizationStatus};
#[cfg(target_os = "macos")]
use omm_scanner::{
    CodeSignPosture, ResignableKind, inspect_app_codesign_posture,
    inspect_app_codesign_posture_async, inspect_software_signature_metadata_async,
};
use omm_scanner::{
    ParsedCodesignInfo, check_bundle_filesystem_protection, classify_codesign_status,
    classify_notarization_status, evaluate_codesign_posture, has_any_entitlements,
    has_restricted_entitlements, is_system_builtin_app_path, parse_codesign_dvv_output,
};

type TestResult = Result<(), Box<dyn Error>>;

const MINIMAL_PLIST_TEMPLATE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>__BID__</string>
<key>CFBundleName</key><string>DemoTool</string>
<key>CFBundleExecutable</key><string>DemoTool</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>"#; // 测试用最小应用程序 Info.plist 模板

/// 在临时目录中创建包含可执行脚本与 Info.plist 的标准最小应用包。
fn create_minimal_app(
    root: &Path,
    name: &str,
    bundle_id: &str,
) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let app = root.join(name);
    let macos = app.join("Contents/MacOS");
    fs::create_dir_all(&macos)?;
    fs::write(
        app.join("Contents/Info.plist"),
        MINIMAL_PLIST_TEMPLATE.replace("__BID__", bundle_id),
    )?;
    let exec = macos.join("DemoTool");
    fs::write(&exec, b"#!/bin/sh\necho ok\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o755))?;
    }
    Ok(app)
}

/// 验证应用包文件系统边界保护涵盖系统路径、安全护栏、自身包、商店收据与不可写目录拦截。
#[test]
fn unit_codesign_bundle_filesystem_protection_boundaries() -> TestResult {
    assert!(
        check_bundle_filesystem_protection(Path::new("/System/Applications/Safari.app")).is_some()
    );
    assert!(check_bundle_filesystem_protection(Path::new("/Library/Apple/System.app")).is_some());
    assert!(check_bundle_filesystem_protection(Path::new("/usr/bin/true")).is_some());
    assert!(check_bundle_filesystem_protection(Path::new("/Users")).is_some());
    assert!(is_system_builtin_app_path(Path::new(
        "/System/Applications/Notes.app"
    )));

    let tmp = tempfile::tempdir_in("/tmp")?;
    assert!(check_bundle_filesystem_protection(&tmp.path().join("Missing.app")).is_some());

    let self_app = create_minimal_app(tmp.path(), "OhMyMac.app", "dev.ohmymac.app")?;
    assert!(
        check_bundle_filesystem_protection(&self_app).is_some_and(|msg| msg.contains("OhMyMac"))
    );

    let mas_app = create_minimal_app(tmp.path(), "Store.app", "com.example.store")?;
    fs::create_dir_all(mas_app.join("Contents/_MASReceipt"))?;
    fs::write(mas_app.join("Contents/_MASReceipt/receipt"), b"mas")?;
    assert!(
        check_bundle_filesystem_protection(&mas_app).is_some_and(|msg| msg.contains("_MASReceipt"))
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        if Path::new("/System/Applications").exists() {
            let sys_link = tmp.path().join("SysLink.app");
            symlink("/System/Applications", &sys_link)?;
            assert!(check_bundle_filesystem_protection(&sys_link).is_some());
        }

        let ro_app = create_minimal_app(tmp.path(), "ReadOnly.app", "com.example.ro")?;
        let ro_perm = fs::Permissions::from_mode(0o555);
        let rw_perm = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&ro_app, ro_perm.clone())?;
        let ro_res = check_bundle_filesystem_protection(&ro_app);
        let _ = fs::set_permissions(&ro_app, rw_perm.clone());
        assert!(ro_res.is_some());

        let ro_contents = create_minimal_app(tmp.path(), "RoContents.app", "com.example.roc")?;
        fs::set_permissions(ro_contents.join("Contents"), ro_perm)?;
        let roc_res = check_bundle_filesystem_protection(&ro_contents);
        let _ = fs::set_permissions(ro_contents.join("Contents"), rw_perm);
        assert!(roc_res.is_some());

        let link_contents_app = tmp.path().join("LinkContents.app");
        let decoy = tmp.path().join("decoy_dir");
        fs::create_dir_all(&link_contents_app)?;
        fs::create_dir_all(&decoy)?;
        symlink(&decoy, link_contents_app.join("Contents"))?;
        assert!(check_bundle_filesystem_protection(&link_contents_app).is_some());
    }

    let ok_app = create_minimal_app(tmp.path(), "Clean.app", "com.example.clean")?;
    assert_eq!(check_bundle_filesystem_protection(&ok_app), None);
    Ok(())
}

/// 验证 codesign 解析、权限判别与签名分级评估的全部标志位与失败封闭分支。
#[test]
fn unit_codesign_parsers_entitlements_and_posture_variants() -> TestResult {
    let parsed = parse_codesign_dvv_output(
        "Identifier=com.example.app\nCodeDirectory v=20400 size=512 flags=0x12800(restrict,library-validation,runtime)\nSealed Resources version=2 rules=13 files=42\nTeamIdentifier=ABCDE12345\nNotarization Ticket=stapled\n",
        true,
    )
    .map_err(|err| format!("parse failed: {err}"))?;
    assert!(parsed.has_hardened_runtime);
    assert!(parsed.has_library_validation);
    assert!(parsed.has_restrict_flag);
    assert!(parsed.is_notarized);
    assert_eq!(parsed.sealed_resources_count, Some(42));
    assert_eq!(parsed.team_identifier.as_deref(), Some("ABCDE12345"));

    let adhoc_only = parse_codesign_dvv_output("Signature=adhoc\nTeamIdentifier=not set\n", true)
        .map_err(|err| format!("adhoc parse failed: {err}"))?;
    assert!(adhoc_only.is_adhoc);
    assert_eq!(adhoc_only.team_identifier, None);
    assert!(evaluate_codesign_posture(&adhoc_only, false).is_resignable());
    assert!(!evaluate_codesign_posture(&adhoc_only, true).is_resignable());

    assert!(parse_codesign_dvv_output("random output", true).is_err());
    assert!(parse_codesign_dvv_output("error output", false).is_err());

    let non_adhoc = ParsedCodesignInfo::default();
    assert!(!evaluate_codesign_posture(&non_adhoc, false).is_resignable());

    let lib_val = ParsedCodesignInfo {
        is_adhoc: true,
        has_library_validation: true,
        ..Default::default()
    };
    assert!(!evaluate_codesign_posture(&lib_val, false).is_resignable());

    let restrict = ParsedCodesignInfo {
        is_adhoc: true,
        has_restrict_flag: true,
        ..Default::default()
    };
    assert!(!evaluate_codesign_posture(&restrict, false).is_resignable());

    let apple_id = ParsedCodesignInfo {
        is_adhoc: true,
        identifier: Some("com.apple.example".to_string()),
        ..Default::default()
    };
    assert!(!evaluate_codesign_posture(&apple_id, false).is_resignable());

    assert!(has_any_entitlements("", "warning: invalid entitlements"));
    assert!(has_any_entitlements(
        "Executable=/tmp/a\n[Dict]\n[Key] com.apple.x",
        ""
    ));
    assert!(!has_any_entitlements("Executable=/tmp/a\n[Dict]\n", ""));
    assert!(has_any_entitlements("<?xml version=\"1.0\"?><broken", ""));
    assert!(has_any_entitlements(
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><string>not-dict</string></plist>",
        ""
    ));
    assert!(has_any_entitlements("unexpected non-empty text", ""));
    assert!(!has_restricted_entitlements("Executable=/tmp/a\n"));
    Ok(())
}

/// 验证软件签名状态与公证状态分类的缺失校验、错误输出与旧版签名边界。
#[test]
fn unit_software_signature_classification_edge_cases() {
    let (status_broken, _, _) = classify_codesign_status("code signature invalid", false, None);
    assert_eq!(status_broken, CodeSignStatus::BrokenSignature);

    let (status_unknown, _, _) = classify_codesign_status("Permission denied", false, None);
    assert_eq!(status_unknown, CodeSignStatus::Unknown);

    let dvv_signed = "Identifier=com.example.dev\nCodeDirectory v=20400 size=200 flags=0x0(none)\nAuthority=Developer ID Application: Example\nTeamIdentifier=TEAM999999\n";
    let (status_no_verify, team_no_verify, parsed) =
        classify_codesign_status(dvv_signed, true, None);
    assert_eq!(status_no_verify, CodeSignStatus::Unknown);
    assert_eq!(team_no_verify.as_deref(), Some("TEAM999999"));
    assert!(parsed.is_some());

    let (status_verify_unsigned, team_unsigned, _) = classify_codesign_status(
        dvv_signed,
        true,
        Some(("code object is not signed at all", false)),
    );
    assert_eq!(status_verify_unsigned, CodeSignStatus::Unsigned);
    assert_eq!(team_unsigned, None);

    let (status_verify_other, _, _) =
        classify_codesign_status(dvv_signed, true, Some(("unrecognized failure text", false)));
    assert_eq!(status_verify_other, CodeSignStatus::Unknown);

    assert_eq!(
        classify_notarization_status(
            false,
            CodeSignStatus::SignedValid,
            parsed.as_ref(),
            Some(("accepted\nsource=Notarized Developer ID", true)),
        ),
        NotarizationStatus::Notarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            CodeSignStatus::SignedValid,
            parsed.as_ref(),
            Some(("accepted\nsource=Developer ID", true)),
        ),
        NotarizationStatus::NotNotarized
    );
    assert_eq!(
        classify_notarization_status(
            false,
            CodeSignStatus::SignedValid,
            parsed.as_ref(),
            Some(("assessments disabled", false)),
        ),
        NotarizationStatus::Unknown
    );
    assert_eq!(
        classify_notarization_status(
            false,
            CodeSignStatus::SignedValid,
            parsed.as_ref(),
            Some(("opaque spctl output", false)),
        ),
        NotarizationStatus::Unknown
    );
}

/// 在 macOS 上对临时合成应用包与内嵌组件执行真实 codesign 同步异步分级与上限保护测试。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn unit_macos_real_codesign_sync_async_nested_and_signature_probe() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir_in("/tmp")?;
    let missing_meta = inspect_software_signature_metadata_async(&tmp.path().join("No.app")).await;
    assert_eq!(missing_meta.code_sign_status, CodeSignStatus::Unknown);

    let unsigned_app = create_minimal_app(tmp.path(), "Unsigned.app", "com.example.unsigned")?;
    let sync_unsigned = inspect_app_codesign_posture(&unsigned_app);
    assert!(matches!(
        sync_unsigned,
        CodeSignPosture::Resignable {
            kind: ResignableKind::Unsigned,
            ..
        }
    ));
    let async_unsigned = inspect_app_codesign_posture_async(&unsigned_app).await;
    assert_eq!(async_unsigned, sync_unsigned);
    let sig_unsigned = inspect_software_signature_metadata_async(&unsigned_app).await;
    assert_eq!(sig_unsigned.code_sign_status, CodeSignStatus::Unsigned);
    assert_eq!(
        sig_unsigned.notarization_status,
        NotarizationStatus::NotNotarized
    );

    let adhoc_app = create_minimal_app(tmp.path(), "AdHoc.app", "com.example.adhoc")?;
    let helpers_dir = adhoc_app.join("Contents/Helpers");
    fs::create_dir_all(&helpers_dir)?;
    let nested_helper = create_minimal_app(&helpers_dir, "Helper.app", "com.example.helper")?;
    let sign_helper = Command::new("/usr/bin/codesign")
        .args(["--force", "-s", "-"])
        .arg(&nested_helper)
        .status()?;
    assert!(sign_helper.success());
    let sign_ok = Command::new("/usr/bin/codesign")
        .args(["--force", "-s", "-"])
        .arg(&adhoc_app)
        .status()?;
    assert!(sign_ok.success());
    let adhoc_sync = inspect_app_codesign_posture(&adhoc_app);
    assert!(matches!(
        adhoc_sync,
        CodeSignPosture::Resignable {
            kind: ResignableKind::AdHoc,
            ..
        }
    ));
    let adhoc_async = inspect_app_codesign_posture_async(&adhoc_app).await;
    assert_eq!(adhoc_async, adhoc_sync);
    let sig_adhoc = inspect_software_signature_metadata_async(&adhoc_app).await;
    assert_eq!(sig_adhoc.code_sign_status, CodeSignStatus::AdHoc);

    let ro_perm = fs::Permissions::from_mode(0o555);
    let rw_perm = fs::Permissions::from_mode(0o755);
    fs::set_permissions(&nested_helper, ro_perm)?;
    let nested_ro_sync = inspect_app_codesign_posture(&adhoc_app);
    let nested_ro_async = inspect_app_codesign_posture_async(&adhoc_app).await;
    let _ = fs::set_permissions(&nested_helper, rw_perm);
    assert!(!nested_ro_sync.is_resignable());
    assert!(!nested_ro_async.is_resignable());

    let sign_nested_hr = Command::new("/usr/bin/codesign")
        .args(["--force", "-s", "-", "-o", "runtime"])
        .arg(&nested_helper)
        .status()?;
    assert!(sign_nested_hr.success());
    let resign_outer = Command::new("/usr/bin/codesign")
        .args(["--force", "-s", "-"])
        .arg(&adhoc_app)
        .status()?;
    assert!(resign_outer.success());
    assert!(!inspect_app_codesign_posture(&adhoc_app).is_resignable());
    assert!(
        !inspect_app_codesign_posture_async(&adhoc_app)
            .await
            .is_resignable()
    );
    Ok(())
}

/// 在 macOS 上验证带权限声明签名、内嵌组件数量超限失败封闭及系统二进制签名探测。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn unit_macos_entitlements_cap_and_system_signature_probe() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let ent_app = create_minimal_app(tmp.path(), "Entitled.app", "com.example.entitled")?;
    let sys_true = Path::new("/usr/bin/true");
    if sys_true.exists() {
        fs::copy(sys_true, ent_app.join("Contents/MacOS/DemoTool"))?;
    }
    let ent_plist = tmp.path().join("ent.plist");
    fs::write(
        &ent_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/>
</dict></plist>"#,
    )?;
    let sign_ent = Command::new("/usr/bin/codesign")
        .args(["--force", "-s", "-", "--entitlements"])
        .arg(&ent_plist)
        .arg(&ent_app)
        .status()?;
    assert!(sign_ent.success());
    assert!(!inspect_app_codesign_posture(&ent_app).is_resignable());
    assert!(
        !inspect_app_codesign_posture_async(&ent_app)
            .await
            .is_resignable()
    );

    let cap_app = create_minimal_app(tmp.path(), "TooManyNested.app", "com.example.cap")?;
    let frameworks = cap_app.join("Contents/Frameworks");
    fs::create_dir_all(&frameworks)?;
    for idx in 0..130 {
        fs::create_dir_all(frameworks.join(format!("Mod{idx}.framework")))?;
    }
    assert!(!inspect_app_codesign_posture(&cap_app).is_resignable());
    assert!(
        !inspect_app_codesign_posture_async(&cap_app)
            .await
            .is_resignable()
    );

    let sys_bin = Path::new("/usr/bin/true");
    if sys_bin.exists() {
        let sys_sig = inspect_software_signature_metadata_async(sys_bin).await;
        assert_eq!(sys_sig.code_sign_status, CodeSignStatus::SignedValid);
    }
    Ok(())
}
