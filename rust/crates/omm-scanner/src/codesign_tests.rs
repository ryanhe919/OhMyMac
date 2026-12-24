//! 应用代码签名解析、分级保护判定与异步子进程超时控制的单元测试。

use std::fs;
use std::path::Path;
use std::time::Duration;

use super::*;
use crate::process_runner::run_command_output_async;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 验证未签名与普通 ad-hoc 应用会被判定为可重签，而各类强签名均判定为受保护。
#[test]
fn evaluate_codesign_posture_grades_all_signature_profiles() -> TestResult {
    let unsigned = parse_codesign_dvv_output(
        "/Applications/Tool.app: code object is not signed at all\n",
        false,
    )?;
    assert!(evaluate_codesign_posture(&unsigned, None).is_resignable());

    let adhoc_text = "\
Executable=/Applications/Tool.app/Contents/MacOS/Tool
Identifier=com.example.tool
CodeDirectory v=20400 size=257 flags=0x20002(adhoc,linker-signed) hashes=5+0 location=embedded
Signature=adhoc
TeamIdentifier=not set
";
    let adhoc = parse_codesign_dvv_output(adhoc_text, true)?;
    assert!(evaluate_codesign_posture(&adhoc, Some("Executable=/tmp/Tool\n")).is_resignable());

    let sandbox_xml = "Executable=/tmp/Tool\n<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>";
    let adhoc_entitled = evaluate_codesign_posture(&adhoc, Some(sandbox_xml));
    assert!(!adhoc_entitled.is_resignable());

    let apple_text = "\
Executable=/System/Applications/Calculator.app/Contents/MacOS/Calculator
Identifier=com.apple.calculator
CodeDirectory v=20400 size=3661 flags=0x0(none) hashes=104+7 location=embedded
Platform identifier=27
Authority=macOS Software Signing
Authority=Apple Root CA
";
    let apple = parse_codesign_dvv_output(apple_text, true)?;
    let apple_posture = evaluate_codesign_posture(&apple, None);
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
    assert!(!evaluate_codesign_posture(&hardened, None).is_resignable());

    let lv_text = "\
Executable=/Applications/Custom.app/Contents/MacOS/Custom
Identifier=com.example.custom
CodeDirectory v=20400 size=457 flags=0x2002(adhoc,library-validation) hashes=3+8 location=embedded
Signature=adhoc
";
    let lv = parse_codesign_dvv_output(lv_text, true)?;
    assert!(!evaluate_codesign_posture(&lv, None).is_resignable());
    Ok(())
}

/// 验证系统路径、Mac App Store 收据与异常退出签名命令均按失败封闭判定为受保护。
#[test]
fn filesystem_protection_detects_system_paths_and_mas_receipt() -> TestResult {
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

    assert!(parse_codesign_dvv_output("invalid signature error", false).is_err());
    assert!(parse_codesign_dvv_output("", true).is_err());
    Ok(())
}

/// 验证异步子进程执行封装支持正常输出采集与超时安全中止。
#[tokio::test]
async fn async_command_runner_captures_output_and_enforces_timeout() -> TestResult {
    let out = run_command_output_async(
        Path::new("/bin/echo"),
        &["codesign-probe"],
        Duration::from_secs(5),
    )
    .await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("codesign-probe"));

    let timed_out =
        run_command_output_async(Path::new("/bin/sleep"), &["5"], Duration::from_millis(80)).await;
    assert!(timed_out.is_err());
    Ok(())
}
