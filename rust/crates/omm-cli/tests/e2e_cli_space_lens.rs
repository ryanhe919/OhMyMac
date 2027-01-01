//! 命令行空间透镜子命令黑盒端到端契约与路径穿越拒绝测试。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{SpaceLensLevelView, SpaceLensSessionSummary, SpaceNodeKind};
use serde::Deserialize;

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径

/// 反序列化 `omm space-lens --json` 输出结果的测试结构体。
#[derive(Debug, Deserialize)]
struct CliSpaceLensPayload {
    summary: SpaceLensSessionSummary,
    depth: usize,
    limit: usize,
    levels: Vec<SpaceLensLevelView>,
}

/// 在隔离主目录下运行命令行子进程并返回完整退出状态与输出字节流。
fn run_omm(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 验证 `omm space-lens` 支持 JSON 与表格输出、多级展开、Top-N 聚合及路径穿越拦截。
#[test]
fn e2e_space_lens_cli_json_table_and_traversal_guard() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let sub = root.join("Videos");
    fs::create_dir_all(&sub)?;

    for idx in 1..=6usize {
        fs::write(sub.join(format!("v_{idx}.bin")), vec![0x22u8; idx * 4_096])?;
    }
    fs::write(root.join("top.bin"), vec![0x44u8; 32_768])?;

    let root_str = root.to_string_lossy().to_string();
    let json_out = run_omm(
        isolated_home.path(),
        &[
            "space-lens",
            &root_str,
            "--depth",
            "2",
            "--limit",
            "3",
            "--json",
        ],
    )?;
    assert_eq!(json_out.status.code(), Some(0));

    let payload: CliSpaceLensPayload = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(payload.summary.root_path, root_str);
    assert_eq!(payload.depth, 2);
    assert_eq!(payload.limit, 3);
    assert_eq!(payload.levels.len(), 2);
    let sub_level = payload
        .levels
        .iter()
        .find(|lvl| lvl.current_path == sub.to_string_lossy())
        .ok_or("missing expanded Videos level")?;
    assert_eq!(sub_level.nodes.len(), 4);
    assert_eq!(sub_level.nodes[3].kind, SpaceNodeKind::OtherAggregated);

    let table_out = run_omm(
        isolated_home.path(),
        &["space-lens", &root_str, "--depth", "2", "--limit", "5"],
    )?;
    assert_eq!(table_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&table_out.stdout);
    assert!(stdout.contains("Space Lens"));
    assert!(stdout.contains("Videos"));
    assert!(stdout.contains("top.bin"));

    let clamped_out = run_omm(
        isolated_home.path(),
        &["space-lens", &root_str, "--limit", "999", "--json"],
    )?;
    assert_eq!(clamped_out.status.code(), Some(0));
    let clamped_payload: CliSpaceLensPayload = serde_json::from_slice(&clamped_out.stdout)?;
    assert_eq!(clamped_payload.limit, 200);

    let traversal_arg = format!("{root_str}/Videos/../../etc");
    let traversal_out = run_omm(isolated_home.path(), &["space-lens", &traversal_arg])?;
    assert_ne!(traversal_out.status.code(), Some(0));
    Ok(())
}
