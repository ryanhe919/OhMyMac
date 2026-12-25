//! 面向 `omm browser-care` 命令行工具的黑盒端到端集成测试，验证真实子进程 Native Messaging 双向协议闭环。

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

const VALID_EXTENSION_ID: &str = "abcdefghijklmnopabcdefghijklmnop"; // 黑盒安装测试使用的合法 32 位扩展 ID

/// 向子进程标准输入写入一帧 4 字节小端长度前缀 UTF-8 JSON 消息。
fn write_le_frame<W: Write>(writer: &mut W, payload: &serde_json::Value) -> TestResult {
    let bytes = serde_json::to_vec(payload)?;
    let header = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&header)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// 从子进程标准输出读取一帧 4 字节小端长度前缀 UTF-8 JSON 消息。
fn read_le_frame<R: Read>(reader: &mut R) -> Result<serde_json::Value, Box<dyn Error>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header) as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

/// 验证黑盒 `omm browser-care install-host`、`status --json` 与 `uninstall-host` 清单管理闭环及非法 ID 拦截。
#[test]
fn cli_install_status_and_uninstall_host_round_trip() -> TestResult {
    let omm_bin = env!("CARGO_BIN_EXE_omm");
    let tmp = TempDir::new()?;
    let app_support = tmp.path().join("app-support");
    let bridge_dir = tmp.path().join("bridge");
    let dummy_host = tmp.path().join("omm-host-bin");
    fs::write(&dummy_host, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&dummy_host, fs::Permissions::from_mode(0o755))?;

    let bad_out = Command::new(omm_bin)
        .args([
            "browser-care",
            "install-host",
            "--extension-id",
            "*",
            "--app-support-dir",
            app_support.to_str().ok_or("non-utf8 path")?,
            "--host-path",
            dummy_host.to_str().ok_or("non-utf8 path")?,
        ])
        .output()?;
    assert!(!bad_out.status.success());

    let install_out = Command::new(omm_bin)
        .args([
            "--json",
            "browser-care",
            "install-host",
            "--extension-id",
            VALID_EXTENSION_ID,
            "--browser",
            "chrome,arc",
            "--app-support-dir",
            app_support.to_str().ok_or("non-utf8 path")?,
            "--host-path",
            dummy_host.to_str().ok_or("non-utf8 path")?,
        ])
        .output()?;
    assert!(install_out.status.success());
    let installed: serde_json::Value = serde_json::from_slice(&install_out.stdout)?;
    assert_eq!(installed.as_array().map(|a| a.len()), Some(4));

    let status_out = Command::new(omm_bin)
        .args([
            "--json",
            "browser-care",
            "status",
            "--bridge-dir",
            bridge_dir.to_str().ok_or("non-utf8 path")?,
            "--app-support-dir",
            app_support.to_str().ok_or("non-utf8 path")?,
        ])
        .output()?;
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)?;
    let installs = status_json["host_installations"]
        .as_array()
        .ok_or("missing host_installations array")?;
    assert_eq!(
        installs
            .iter()
            .filter(|e| e["installed"].as_bool() == Some(true))
            .count(),
        2
    );

    let uninstall_out = Command::new(omm_bin)
        .args([
            "--json",
            "browser-care",
            "uninstall-host",
            "--browser",
            "all",
            "--app-support-dir",
            app_support.to_str().ok_or("non-utf8 path")?,
        ])
        .output()?;
    assert!(uninstall_out.status.success());
    let after: serde_json::Value = serde_json::from_slice(&uninstall_out.stdout)?;
    assert!(
        after
            .as_array()
            .ok_or("expected JSON array")?
            .iter()
            .all(|e| e["installed"].as_bool() == Some(false))
    );
    Ok(())
}

/// 构造用于黑盒宿主集成测试的 Chrome 初始脱敏遥测快照 JSON。
fn sample_chrome_telemetry(now: i64) -> serde_json::Value {
    serde_json::json!({
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": now,
        "total_tabs": 24,
        "active_tabs": 1,
        "pinned_tabs": 3,
        "audible_tabs": 1,
        "discarded_tabs": 5,
        "duplicate_tabs": 4,
        "inactive_tabs": 9,
        "domains": [{
            "domain": "github.com",
            "tab_count": 9,
            "duplicate_count": 3,
            "inactive_count": 4,
            "closable_count": 7
        }]
    })
}

/// 构造用于黑盒宿主集成测试的重复标签清理动作回执 JSON。
fn sample_close_duplicates_reply(req_id: &str, now: i64) -> serde_json::Value {
    serde_json::json!({
        "type": "action_result",
        "request_id": req_id,
        "browser": "chrome",
        "action": "close_duplicates",
        "succeeded": true,
        "affected_tabs": 4,
        "skipped_protected_tabs": 1,
        "summary": "Closed 4 duplicate tab(s)",
        "snapshot": {
            "browser": "chrome",
            "updated_epoch_secs": now + 1,
            "total_tabs": 20,
            "active_tabs": 1,
            "pinned_tabs": 3,
            "audible_tabs": 1,
            "discarded_tabs": 5,
            "duplicate_tabs": 0,
            "inactive_tabs": 9,
            "domains": []
        }
    })
}

/// 验证真实子进程 `omm browser-care host` 经由 stdio 接收遥测、状态查询、本地套接字派发动作与 EOF 优雅退出闭环。
#[test]
fn cli_native_host_stdio_and_unix_socket_action_e2e_round_trip() -> TestResult {
    let omm_bin = env!("CARGO_BIN_EXE_omm");
    let tmp = TempDir::new()?;
    let bridge_dir = tmp.path().join("bc");
    let app_support = tmp.path().join("as");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let bridge_str = bridge_dir.to_str().ok_or("non-utf8 path")?.to_string();
    let app_support_str = app_support.to_str().ok_or("non-utf8 path")?;

    let mut host_child = Command::new(omm_bin)
        .args(["browser-care", "host", "--bridge-dir", &bridge_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut child_stdin = host_child.stdin.take().ok_or("missing child stdin")?;
    let mut child_stdout = host_child.stdout.take().ok_or("missing child stdout")?;

    write_le_frame(&mut child_stdin, &sample_chrome_telemetry(now))?;
    let snap_file = bridge_dir.join("snapshot_chrome.json");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !snap_file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(snap_file.exists(), "host must persist snapshot_chrome.json");

    let status_out = Command::new(omm_bin)
        .args([
            "--json",
            "browser-care",
            "status",
            "--bridge-dir",
            &bridge_str,
            "--app-support-dir",
            app_support_str,
        ])
        .output()?;
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)?;
    assert_eq!(status_json["connected_browser_count"], 1);
    assert_eq!(status_json["total_tabs"], 24);
    assert_eq!(status_json["total_duplicate_tabs"], 4);

    let omm_owned = omm_bin.to_string();
    let bridge_clone = bridge_str.clone();
    let action_thread = std::thread::spawn(move || {
        Command::new(omm_owned)
            .args([
                "--json",
                "browser-care",
                "action",
                "close-duplicates",
                "--browser",
                "chrome",
                "--bridge-dir",
                &bridge_clone,
            ])
            .output()
    });

    let outbound_cmd = read_le_frame(&mut child_stdout)?;
    assert_eq!(outbound_cmd["type"], "execute_action");
    assert_eq!(outbound_cmd["action"], "close_duplicates");
    let req_id = outbound_cmd["request_id"]
        .as_str()
        .ok_or("missing request_id")?;
    write_le_frame(
        &mut child_stdin,
        &sample_close_duplicates_reply(req_id, now),
    )?;

    let action_out = action_thread
        .join()
        .map_err(|_| "action thread panicked")??;
    assert!(action_out.status.success());
    let action_json: serde_json::Value = serde_json::from_slice(&action_out.stdout)?;
    assert_eq!(action_json["succeeded"], true);
    assert_eq!(action_json["affected_tabs"], 4);
    assert_eq!(action_json["skipped_protected_tabs"], 1);

    drop(child_stdin);
    assert!(host_child.wait()?.success());
    assert!(!bridge_dir.join("bc_chrome.sock").exists());
    Ok(())
}
