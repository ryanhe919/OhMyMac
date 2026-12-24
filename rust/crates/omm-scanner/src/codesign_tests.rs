//! 应用代码签名解析、Entitlements 失败封闭校验与异步子进程超时回收的单元测试。

use std::fs;
use std::path::Path;
use std::time::Duration;

use super::*;
use crate::process_runner::{run_command_output_async, run_command_output_sync};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 验证未签名与普通 ad-hoc 应用会被判定为可重签，而各类强签名均判定为受保护。
#[test]
fn evaluate_codesign_posture_grades_all_signature_profiles() -> TestResult {
    let unsigned = parse_codesign_dvv_output(
        "/Applications/Tool.app: code object is not signed at all\n",
        false,
    )?;
    assert!(evaluate_codesign_posture(&unsigned, false).is_resignable());

    let adhoc_text = "\
Executable=/Applications/Tool.app/Contents/MacOS/Tool
Identifier=com.example.tool
CodeDirectory v=20400 size=257 flags=0x20002(adhoc,linker-signed) hashes=5+0 location=embedded
Signature=adhoc
TeamIdentifier=not set
";
    let adhoc = parse_codesign_dvv_output(adhoc_text, true)?;
    assert!(evaluate_codesign_posture(&adhoc, false).is_resignable());
    assert!(!evaluate_codesign_posture(&adhoc, true).is_resignable());

    let apple_text = "\
Executable=/Applications/ThirdPartyApple.app/Contents/MacOS/Tool
Identifier=com.apple.example
CodeDirectory v=20400 size=3661 flags=0x0(none) hashes=104+7 location=embedded
Platform identifier=27
Authority=macOS Software Signing
Authority=Apple Root CA
";
    let apple = parse_codesign_dvv_output(apple_text, true)?;
    let apple_posture = evaluate_codesign_posture(&apple, false);
    assert!(!apple_posture.is_resignable());
    assert!(
        apple_posture
            .protection_reason()
            .is_some_and(|r| r.contains("Apple"))
    );

    let hardened_text = "\
Executable=/Applications/Studio.app/Contents/MacOS/studio
Identifier=com.example.studio
CodeDirectory v=20500 size=6981 flags=0x10000(runtime) hashes=207+7 location=embedded
Authority=Developer ID Application: Example LLC (TEAM123456)
Notarization Ticket=stapled
TeamIdentifier=TEAM123456
";
    let hardened = parse_codesign_dvv_output(hardened_text, true)?;
    assert!(!evaluate_codesign_posture(&hardened, false).is_resignable());

    let lv_text = "\
Executable=/Applications/Custom.app/Contents/MacOS/Custom
Identifier=com.example.custom
CodeDirectory v=20400 size=457 flags=0x2002(adhoc,library-validation) hashes=3+8 location=embedded
Signature=adhoc
";
    let lv = parse_codesign_dvv_output(lv_text, true)?;
    assert!(!evaluate_codesign_posture(&lv, false).is_resignable());
    Ok(())
}

/// 验证现代文本字典、XML 权限表及 invalid entitlements blob 警告均按失败封闭处理。
#[test]
fn entitlements_parser_handles_dict_text_xml_and_fails_closed_on_warnings() {
    assert!(!has_any_entitlements(
        "",
        "Executable=/tmp/Demo.app/Contents/MacOS/Demo\n"
    ));
    assert!(!has_any_entitlements("[Dict]\n", "Executable=/tmp/Demo\n"));
    assert!(!has_any_entitlements(
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>",
        ""
    ));

    let modern_dict =
        "[Dict]\n\t[Key] com.apple.security.app-sandbox\n\t[Value]\n\t\t[Bool] true\n";
    assert!(has_any_entitlements(modern_dict, "Executable=/tmp/Demo\n"));

    let xml_ent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>";
    assert!(has_any_entitlements(xml_ent, ""));

    assert!(has_any_entitlements(
        "",
        "Executable=/tmp/Demo\nwarning: invalid entitlements blob\n"
    ));
    assert!(has_any_entitlements("<?xml version=\"1.0\"?><broken", ""));
    assert!(has_any_entitlements("unexpected opaque payload", ""));
}

/// 验证系统路径、Mac App Store 收据、OhMyMac 自身包与异常签名退出均判定为受保护。
#[test]
fn filesystem_protection_detects_system_mas_and_self_bundle() -> TestResult {
    assert!(
        check_bundle_filesystem_protection(Path::new("/System/Applications/Safari.app")).is_some()
    );

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mas_app = root.join("StoreApp.app");
    fs::create_dir_all(mas_app.join("Contents/_MASReceipt"))?;
    fs::write(mas_app.join("Contents/_MASReceipt/receipt"), b"receipt")?;
    let reason =
        check_bundle_filesystem_protection(&mas_app).ok_or("expected MAS app protection reason")?;
    assert!(reason.contains("_MASReceipt"));

    let self_app = root.join("OhMyMac.app");
    fs::create_dir_all(self_app.join("Contents"))?;
    fs::write(
        self_app.join("Contents/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>dev.ohmymac.app</string></dict></plist>",
    )?;
    let self_reason = check_bundle_filesystem_protection(&self_app)
        .ok_or("expected OhMyMac self-bundle protection")?;
    assert!(self_reason.contains("OhMyMac"));

    assert!(parse_codesign_dvv_output("invalid signature error", false).is_err());
    assert!(parse_codesign_dvv_output("", true).is_err());
    Ok(())
}

/// 验证同步与异步子进程执行封装支持正常输出采集及超时强杀回收。
#[tokio::test]
async fn command_runners_capture_output_and_reap_on_timeout() -> TestResult {
    let out = run_command_output_async(
        Path::new("/bin/echo"),
        &["codesign-probe"],
        Duration::from_secs(5),
    )
    .await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("codesign-probe"));

    let sync_out = run_command_output_sync(
        Path::new("/bin/echo"),
        &["sync-probe"],
        Duration::from_secs(5),
    )?;
    assert!(sync_out.status.success());
    assert!(String::from_utf8_lossy(&sync_out.stdout).contains("sync-probe"));

    let timed_out =
        run_command_output_async(Path::new("/bin/sleep"), &["5"], Duration::from_millis(80)).await;
    assert!(timed_out.is_err());
    Ok(())
}
