//! 命令行登录启动项与高负载进程治理黑盒端到端测试。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{GlobalStartupInventory, ProcessSnapshot};

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径

/// 执行命令行二进制子进程并返回完整输出。
fn run_omm(args: &[&str], custom_home: Option<&Path>) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(OMM_BIN);
    cmd.args(args);
    if let Some(home) = custom_home {
        cmd.env("HOME", home);
    }
    Ok(cmd.output()?)
}

/// 验证 launch-items 与 processes 子命令输出合法 JSON 与可读表格且准确识别孤立启动项与运行中进程。
#[test]
fn e2e_launch_items_and_processes_cli_contract() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let home_root = fs::canonicalize(isolated_home.path())?;
    let agents_dir = home_root.join("Library/LaunchAgents");
    fs::create_dir_all(&agents_dir)?;
    fs::write(
        agents_dir.join("com.deleted.cli-orphan.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
<key>Label</key><string>com.deleted.cli-orphan</string>\
<key>ProgramArguments</key><array><string>/Applications/NonExistentCliApp.app/Contents/MacOS/Helper</string></array>\
</dict></plist>",
    )?;

    let launch_json_out = run_omm(&["launch-items", "--json"], Some(&home_root))?;
    assert_eq!(launch_json_out.status.code(), Some(0));
    let inventory: GlobalStartupInventory = serde_json::from_slice(&launch_json_out.stdout)?;
    assert!(
        inventory
            .background_items
            .iter()
            .any(|item| item.label == "com.deleted.cli-orphan" && item.is_orphaned)
    );

    let launch_table_out = run_omm(&["launch-items"], Some(&home_root))?;
    assert_eq!(launch_table_out.status.code(), Some(0));
    let launch_stdout = String::from_utf8_lossy(&launch_table_out.stdout);
    assert!(launch_stdout.contains("Global Startup Inventory"));
    assert!(launch_stdout.contains("ORPHAN"));

    let proc_json_out = run_omm(&["processes", "--json"], Some(&home_root))?;
    assert_eq!(proc_json_out.status.code(), Some(0));
    let snapshot: ProcessSnapshot = serde_json::from_slice(&proc_json_out.stdout)?;
    assert!(snapshot.total_process_count > 0);
    assert!(!snapshot.processes.is_empty());

    let proc_table_out = run_omm(&["processes", "--limit", "10"], Some(&home_root))?;
    assert_eq!(proc_table_out.status.code(), Some(0));
    let proc_stdout = String::from_utf8_lossy(&proc_table_out.stdout);
    assert!(proc_stdout.contains("Running Processes"));
    Ok(())
}
