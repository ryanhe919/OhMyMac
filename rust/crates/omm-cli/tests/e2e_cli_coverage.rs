//! 端到端验证 `omm` 二进制在隔离临时 HOME 下的人类可读文本、JSON 与错误退出码契约。

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::tempdir_in;

/// 在隔离临时 HOME 环境中运行 `omm` 子进程并捕获输出与退出状态。
fn run_isolated_omm(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_omm"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .output()
}

/// 验证基础诊断、路径安全边界、操作历史与忽略规则在隔离 HOME 下的文本与负例退出码。
#[test]
fn e2e_text_output_and_rejected_exit_codes_with_isolated_home()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let home = tmp.path();

    let ping = run_isolated_omm(home, &["ping"])?;
    assert!(ping.status.success());
    assert!(String::from_utf8_lossy(&ping.stdout).contains("OhMyMac Core"));

    let blocked = run_isolated_omm(home, &["check-safety", "/System/Applications/Safari.app"])?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("BLOCKED"));

    let hist = run_isolated_omm(home, &["history", "--summary"])?;
    assert!(hist.status.success());
    assert!(String::from_utf8_lossy(&hist.stdout).contains("Activity History Summary"));

    let bad_mod = run_isolated_omm(home, &["history", "--module", "invalid_mod"])?;
    assert_eq!(bad_mod.status.code(), Some(2));

    let add_ign = run_isolated_omm(
        home,
        &[
            "ignore",
            "add",
            "/Users/demo/SafeFolder",
            "--scope",
            "cleanup",
        ],
    )?;
    assert!(add_ign.status.success());
    assert!(String::from_utf8_lossy(&add_ign.stdout).contains("Added ignore rule"));

    let list_ign = run_isolated_omm(home, &["ignore", "list"])?;
    assert!(list_ign.status.success());
    assert!(String::from_utf8_lossy(&list_ign.stdout).contains("SafeFolder"));

    let bad_scope = run_isolated_omm(home, &["ignore", "list", "--scope", "bogus"])?;
    assert_eq!(bad_scope.status.code(), Some(2));
    Ok(())
}

/// 验证守护、防护、隔离区、隐私、邮件、云盘、维护与指标在隔离 HOME 下的文本输出与错误码。
#[test]
fn e2e_subcommands_text_and_negative_contracts_with_isolated_home()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let home = tmp.path();

    let daemon_cfg = run_isolated_omm(home, &["daemon", "alerts", "config"])?;
    assert!(daemon_cfg.status.success());
    assert!(String::from_utf8_lossy(&daemon_cfg.stdout).contains("Health Alerts:"));

    let daemon_bad = run_isolated_omm(home, &["daemon", "schedule", "run", "--task", "bogus"])?;
    assert!(!daemon_bad.status.success());

    let protect_status = run_isolated_omm(home, &["protect", "status"])?;
    assert!(protect_status.status.success());
    assert!(String::from_utf8_lossy(&protect_status.stdout).contains("Malware Protection Status"));

    let rt_status = run_isolated_omm(home, &["protect", "realtime", "status"])?;
    assert!(rt_status.status.success());
    assert!(String::from_utf8_lossy(&rt_status.stdout).contains("Real-Time Malware Monitor"));

    let q_list = run_isolated_omm(home, &["quarantine", "list"])?;
    assert!(q_list.status.success());
    assert!(String::from_utf8_lossy(&q_list.stdout).contains("Quarantine vault is empty"));

    let priv_wl = run_isolated_omm(home, &["privacy", "whitelist", "list"])?;
    assert!(priv_wl.status.success());
    assert!(String::from_utf8_lossy(&priv_wl.stdout).contains("Cookie whitelist"));

    let mail_presets = run_isolated_omm(home, &["mail", "presets"])?;
    assert!(mail_presets.status.success());
    assert!(String::from_utf8_lossy(&mail_presets.stdout).contains("Universal IMAPS 993"));

    let unsub_bad = run_isolated_omm(
        home,
        &[
            "mail",
            "validate-unsubscribe",
            "--url",
            "http://127.0.0.1/bad",
        ],
    )?;
    assert!(!unsub_bad.status.success());
    assert!(String::from_utf8_lossy(&unsub_bad.stderr).contains("REJECTED"));

    let oauth = run_isolated_omm(home, &["cloud", "oauth-providers"])?;
    assert!(oauth.status.success());
    assert!(String::from_utf8_lossy(&oauth.stdout).contains("Official OAuth 2.0 PKCE"));

    let perf_bad = run_isolated_omm(home, &["perf", "run", "nonexistent_task"])?;
    assert_eq!(perf_bad.status.code(), Some(2));

    let metrics_bg = run_isolated_omm(home, &["metrics", "--mode", "background"])?;
    assert!(metrics_bg.status.success());
    assert!(String::from_utf8_lossy(&metrics_bg.stdout).contains("System Metrics Snapshot"));

    let sample_file = home.join("shred_me.txt");
    fs::write(&sample_file, b"temporary test bytes")?;
    let shred_dry = run_isolated_omm(home, &["shred", &sample_file.to_string_lossy()])?;
    assert!(shred_dry.status.success());
    assert!(sample_file.exists());
    Ok(())
}
