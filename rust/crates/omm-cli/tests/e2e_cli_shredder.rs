//! 命令行 `omm shred` 黑盒端到端契约测试：验证默认 dry-run、显式 `--force` 与保护路径拒绝。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{ShredExecutionReport, ShredOverwriteMode, ShredPlanReport};
use serde::Deserialize;

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径

/// 反序列化 `omm shred --json` 输出结果的测试结构体。
#[derive(Debug, Deserialize)]
struct CliShredPayload {
    dry_run: bool,
    mode: ShredOverwriteMode,
    plan: ShredPlanReport,
    execution: ShredExecutionReport,
}

/// 在隔离主目录下运行命令行子进程并返回完整退出状态与输出字节流。
fn run_omm(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 验证 `omm shred` 默认 dry-run 绝不删除文件，传 `--force` 后覆写移除，且拒绝系统与穿越路径。
#[test]
fn e2e_shred_cli_dry_run_force_and_protected_guards() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let secret = root.join("tax_return.pdf");
    let content = vec![0x42u8; 32_768];
    fs::write(&secret, &content)?;
    let secret_str = secret.to_string_lossy().to_string();

    let dry_table = run_omm(isolated_home.path(), &["shred", &secret_str])?;
    assert_eq!(dry_table.status.code(), Some(0));
    let dry_stdout = String::from_utf8_lossy(&dry_table.stdout);
    assert!(dry_stdout.contains("DRY-RUN"));
    assert!(dry_stdout.contains("--force"));
    assert!(dry_stdout.contains("APFS"));
    assert!(secret.exists());
    assert_eq!(fs::read(&secret)?, content);

    let dry_json = run_omm(
        isolated_home.path(),
        &["shred", &secret_str, "--passes", "3", "--json"],
    )?;
    assert_eq!(dry_json.status.code(), Some(0));
    let dry_payload: CliShredPayload = serde_json::from_slice(&dry_json.stdout)?;
    assert!(dry_payload.dry_run);
    assert_eq!(dry_payload.mode, ShredOverwriteMode::ThreePassRandom);
    assert_eq!(dry_payload.plan.allowed_count, 1);
    assert_eq!(dry_payload.execution.shredded_count, 0);
    assert!(secret.exists());

    let force_json = run_omm(
        isolated_home.path(),
        &["shred", &secret_str, "--passes", "3", "--force", "--json"],
    )?;
    assert_eq!(force_json.status.code(), Some(0));
    let force_payload: CliShredPayload = serde_json::from_slice(&force_json.stdout)?;
    assert!(!force_payload.dry_run);
    assert_eq!(force_payload.execution.shredded_count, 1);
    assert_eq!(force_payload.execution.failed_count, 0);
    assert_eq!(force_payload.execution.total_shredded_bytes, 32_768);
    assert!(!secret.exists());

    let protected_out = run_omm(isolated_home.path(), &["shred", "/System", "--force"])?;
    assert_ne!(protected_out.status.code(), Some(0));

    let traversal_arg = format!("{}/sub/../../etc/hosts", root.display());
    let traversal_out = run_omm(isolated_home.path(), &["shred", &traversal_arg, "--force"])?;
    assert_ne!(traversal_out.status.code(), Some(0));

    let bad_passes_target = root.join("keep_on_bad_passes.txt");
    fs::write(
        &bad_passes_target,
        b"must remain untouched on invalid passes",
    )?;
    let bad_passes_str = bad_passes_target.to_string_lossy().to_string();
    let bad_passes_out = run_omm(
        isolated_home.path(),
        &["shred", &bad_passes_str, "--passes", "2", "--force"],
    )?;
    assert_ne!(bad_passes_out.status.code(), Some(0));
    let bad_stderr = String::from_utf8_lossy(&bad_passes_out.stderr);
    assert!(bad_stderr.contains("passes") || bad_stderr.contains("unsupported"));
    assert!(bad_passes_target.exists());

    let dup_target = root.join("dedup_me.bin");
    fs::write(&dup_target, vec![0x19u8; 4_096])?;
    let dup_str = dup_target.to_string_lossy().to_string();
    let dup_slash = format!("{dup_str}/");
    let dup_out = run_omm(
        isolated_home.path(),
        &["shred", &dup_str, &dup_slash, "--force", "--json"],
    )?;
    assert_eq!(dup_out.status.code(), Some(0));
    let dup_payload: CliShredPayload = serde_json::from_slice(&dup_out.stdout)?;
    assert_eq!(dup_payload.execution.shredded_count, 1);
    assert_eq!(dup_payload.execution.failed_count, 0);
    assert!(!dup_target.exists());
    Ok(())
}
