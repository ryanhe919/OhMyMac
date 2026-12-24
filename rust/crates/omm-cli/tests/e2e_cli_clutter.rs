//! 个人杂乱文件整理命令行子命令（omm clutter）黑盒端到端测试。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use omm_domain::ClutterScanReport;

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径

/// 在隔离主目录下执行 omm 二进制子进程并返回完整标准输出与退出码。
fn run_omm(args: &[&str], custom_home: &Path) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(OMM_BIN);
    cmd.args(args);
    cmd.env("HOME", custom_home);
    Ok(cmd.output()?)
}

/// 验证 omm clutter 支持自定义路径、全部保留策略、JSON 契约、表格输出及非法策略错误码。
#[test]
fn e2e_clutter_cli_json_table_and_policy_contract() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let scan_root = root.join("scan_target");
    let docs = scan_root.join("Documents");
    let short_dir = scan_root.join("a");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&short_dir)?;

    let payload = vec![0x6Au8; 2_097_152];
    let doc_file = docs.join("proposal.pdf");
    let short_file = short_dir.join("p.pdf");
    fs::write(&doc_file, &payload)?;
    fs::write(&short_file, &payload)?;
    fs::write(scan_root.join("SampleApp.dmg"), vec![0x12u8; 4096])?;

    let old_time = SystemTime::now() - Duration::from_secs(60 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&doc_file)?
        .set_modified(old_time)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&short_file)?
        .set_modified(old_time)?;

    let scan_str = scan_root.to_string_lossy().to_string();
    let json_docs_out = run_omm(
        &[
            "clutter",
            "--path",
            &scan_str,
            "--policy",
            "documents",
            "--min-mb",
            "1",
            "--min-days",
            "30",
            "--json",
        ],
        &home,
    )?;
    assert_eq!(json_docs_out.status.code(), Some(0));
    let report_docs: ClutterScanReport = serde_json::from_slice(&json_docs_out.stdout)?;
    assert_eq!(report_docs.duplicates.len(), 2);
    let docs_primary = report_docs
        .duplicates
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing primary under documents policy")?;
    assert_eq!(docs_primary.title, "proposal.pdf");
    assert_eq!(report_docs.large_old_files.len(), 2);
    assert!(
        report_docs
            .downloads
            .iter()
            .any(|d| d.title == "SampleApp.dmg")
    );

    let json_short_out = run_omm(
        &[
            "clutter", "--path", &scan_str, "--policy", "shortest", "--min-mb", "1", "--json",
        ],
        &home,
    )?;
    assert_eq!(json_short_out.status.code(), Some(0));
    let report_short: ClutterScanReport = serde_json::from_slice(&json_short_out.stdout)?;
    let short_primary = report_short
        .duplicates
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing primary under shortest policy")?;
    assert_eq!(short_primary.title, "p.pdf");

    let table_out = run_omm(
        &["clutter", "--path", &scan_str, "--policy", "newest"],
        &home,
    )?;
    assert_eq!(table_out.status.code(), Some(0));
    let table_stdout = String::from_utf8_lossy(&table_out.stdout);
    assert!(table_stdout.contains("My Clutter Scan"));
    assert!(table_stdout.contains("PRIMARY"));

    let bad_policy_out = run_omm(&["clutter", "--policy", "invalid_mode"], &home)?;
    assert_ne!(bad_policy_out.status.code(), Some(0));
    Ok(())
}
