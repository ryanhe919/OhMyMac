//! 覆盖守护健康告警、废纸篓残留、定时计划、恶意软件扫描、实时防护与隔离区子命令测试。

use std::fs;
use std::process::ExitCode;

use clap::Parser;
use omm_domain::HealthAlertEvaluationInput;
use omm_engine::OhMyMacEngine;
use tempfile::tempdir_in;

use crate::args::Cli;
use crate::dispatch_command;

/// 验证后台健康告警配置更新、列表查询与告警确认的正反例分支。
#[tokio::test]
async fn daemon_alerts_commands_cover_config_list_and_ack() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;
    for argv in [
        vec!["omm", "daemon", "alerts", "config"],
        vec!["omm", "--json", "daemon", "alerts", "config"],
        vec![
            "omm",
            "daemon",
            "alerts",
            "config",
            "--enabled",
            "true",
            "--low-disk-percent",
            "12",
            "--low-disk-gb",
            "20",
            "--trash-gb",
            "5",
            "--memory-percent",
            "85",
            "--memory-samples",
            "2",
            "--hung-apps",
            "true",
            "--malware",
            "true",
            "--trash-watcher",
            "true",
            "--cooldown-minutes",
            "30",
        ],
        vec!["omm", "daemon", "alerts", "list"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    let outcome = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
        startup_disk_total_bytes: 500_000_000_000,
        startup_disk_free_bytes: 5_000_000_000,
        trash_total_bytes: 10_000_000_000,
        memory_used_percent: 95,
        hung_apps: Vec::new(),
        active_malware_alert_count: 1,
        now_epoch_secs: 1_750_000_000,
    })?;
    let alert_id = outcome
        .triggered_alerts
        .first()
        .map(|a| a.id.clone())
        .ok_or("expected triggered alert")?;

    for argv in [
        vec!["omm", "daemon", "alerts", "list", "--active-only"],
        vec!["omm", "--json", "daemon", "alerts", "list"],
        vec!["omm", "daemon", "alerts", "ack", &alert_id],
        vec!["omm", "--json", "daemon", "alerts", "ack", "missing-alert"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }
    assert_eq!(
        dispatch_command(
            &engine,
            Cli::try_parse_from(["omm", "daemon", "alerts", "ack", "not-found-id"])?
        )
        .await,
        ExitCode::FAILURE
    );
    Ok(())
}

/// 验证废纸篓残留提议与只读定时计划任务子命令的正例与参数校验负例。
#[tokio::test]
async fn daemon_trash_offers_and_schedule_commands_cover_all_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let app_contents = home.join(".Trash/LeftoverDemo.app/Contents");
    let leftover_cache = home.join("Library/Caches/com.example.leftoverdemo");
    fs::create_dir_all(&app_contents)?;
    fs::create_dir_all(&leftover_cache)?;
    fs::write(
        app_contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.leftoverdemo</string><key>CFBundleName</key><string>LeftoverDemo</string></dict></plist>"#,
    )?;
    fs::write(leftover_cache.join("data.bin"), vec![7_u8; 1024])?;

    for argv in [
        vec!["omm", "daemon", "trash-offers"],
        vec!["omm", "daemon", "schedule", "list"],
        vec!["omm", "--json", "daemon", "schedule", "list"],
        vec![
            "omm",
            "daemon",
            "schedule",
            "config",
            "--task",
            "rule-check",
            "--enabled",
            "true",
            "--frequency",
            "daily",
            "--hour",
            "9",
        ],
        vec![
            "omm",
            "--json",
            "daemon",
            "schedule",
            "config",
            "--task",
            "rule-check",
            "--frequency",
            "weekly",
        ],
        vec!["omm", "daemon", "schedule", "run", "--task", "rule-check"],
        vec![
            "omm",
            "--json",
            "daemon",
            "schedule",
            "run",
            "--task",
            "rule-check",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    assert!(
        engine
            .inspect_trashed_app_now(&home.join(".Trash/LeftoverDemo.app"), Some(&home))?
            .is_some()
    );
    for argv in [
        vec!["omm", "daemon", "trash-offers", "--active-only"],
        vec!["omm", "--json", "daemon", "trash-offers"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    for bad_argv in [
        vec!["omm", "daemon", "schedule", "config", "--task", "bad-task"],
        vec![
            "omm",
            "daemon",
            "schedule",
            "config",
            "--task",
            "rule-check",
            "--frequency",
            "hourly",
        ],
        vec!["omm", "daemon", "schedule", "run", "--task", "bad-task"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(bad_argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 验证恶意软件查杀、状态、规则更新校验、实时监控配置与增量扫描子命令分支。
#[tokio::test]
async fn protect_and_realtime_commands_cover_all_branches() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let scan_dir = tmp.path().join("scan_box");
    fs::create_dir_all(&scan_dir)?;
    fs::write(scan_dir.join("benign.txt"), b"clean test file")?;
    let scan_s = scan_dir.to_string_lossy().to_string();

    for argv in [
        vec!["omm", "protect", "status"],
        vec!["omm", "--json", "protect", "status"],
        vec![
            "omm", "protect", "scan", "--mode", "quick", "--path", &scan_s,
        ],
        vec![
            "omm", "--json", "protect", "scan", "--mode", "balanced", "--path", &scan_s,
        ],
        vec!["omm", "protect", "realtime", "status"],
        vec!["omm", "--json", "protect", "realtime", "status"],
        vec!["omm", "protect", "realtime", "config"],
        vec![
            "omm",
            "protect",
            "realtime",
            "config",
            "--enabled",
            "true",
            "--frequency",
            "daily",
            "--debounce-ms",
            "300",
            "--max-files-per-sec",
            "40",
            "--auto-notify",
            "false",
        ],
        vec!["omm", "--json", "protect", "realtime", "config"],
        vec!["omm", "protect", "scan-incremental", "--path", &scan_s],
        vec![
            "omm",
            "--json",
            "protect",
            "scan-incremental",
            "--path",
            &scan_s,
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    for bad_argv in [
        vec!["omm", "protect", "scan", "--mode", "ultra"],
        vec!["omm", "protect", "update-rules"],
        vec![
            "omm",
            "protect",
            "update-rules",
            "--bundle-file",
            "/nonexistent/bundle.json",
        ],
        vec![
            "omm",
            "protect",
            "update-rules",
            "--url",
            "http://127.0.0.1/bad.json",
        ],
        vec![
            "omm",
            "protect",
            "realtime",
            "config",
            "--frequency",
            "every_minute",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(bad_argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 验证隔离区列表、隔离、无确认销毁拦截、还原加白、强制销毁与白名单增删改查。
#[tokio::test]
async fn quarantine_and_whitelist_commands_cover_full_lifecycle()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let target = tmp.path().join("suspect.bin");
    fs::write(&target, b"harmless payload for quarantine lifecycle")?;
    let file_s = target.to_string_lossy().to_string();

    for argv in [
        vec!["omm", "quarantine", "list"],
        vec!["omm", "--json", "quarantine", "list"],
        vec!["omm", "quarantine", "whitelist", "list"],
        vec!["omm", "--json", "quarantine", "whitelist", "list"],
        vec!["omm", "quarantine", "isolate", &file_s],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    let q_id = engine
        .list_quarantine_entries()?
        .first()
        .map(|e| e.id.clone())
        .ok_or("expected quarantine entry")?;
    assert_eq!(
        dispatch_command(&engine, Cli::try_parse_from(["omm", "quarantine", "list"])?).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        dispatch_command(
            &engine,
            Cli::try_parse_from(["omm", "quarantine", "delete", &q_id])?
        )
        .await,
        ExitCode::FAILURE
    );
    assert_eq!(
        dispatch_command(
            &engine,
            Cli::try_parse_from(["omm", "quarantine", "restore", &q_id, "--whitelist"])?
        )
        .await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        dispatch_command(
            &engine,
            Cli::try_parse_from(["omm", "--json", "quarantine", "isolate", &file_s])?
        )
        .await,
        ExitCode::SUCCESS
    );
    let q_id2 = engine
        .list_quarantine_entries()?
        .first()
        .map(|e| e.id.clone())
        .ok_or("expected second quarantine entry")?;
    assert_eq!(
        dispatch_command(
            &engine,
            Cli::try_parse_from(["omm", "quarantine", "delete", &q_id2, "--force"])?
        )
        .await,
        ExitCode::SUCCESS
    );
    Ok(())
}

/// 验证隔离区白名单新增、查询、JSON 删除与非法目标路径和标识的负例拦截。
#[tokio::test]
async fn quarantine_whitelist_and_negative_commands_cover_edges()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let dir_s = tmp.path().to_string_lossy().to_string();
    let hex_hash = "a".repeat(64);
    for argv in [
        vec!["omm", "quarantine", "whitelist", "add", &hex_hash],
        vec!["omm", "--json", "quarantine", "whitelist", "add", &dir_s],
        vec!["omm", "quarantine", "whitelist", "list"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }
    if let Some(first) = engine.list_malware_whitelist()?.first() {
        let rm = Cli::try_parse_from([
            "omm",
            "--json",
            "quarantine",
            "whitelist",
            "remove",
            &first.id,
        ])?;
        assert_eq!(dispatch_command(&engine, rm).await, ExitCode::SUCCESS);
    }
    for bad in [
        vec!["omm", "quarantine", "isolate", "/nonexistent/file/path"],
        vec!["omm", "quarantine", "whitelist", "add", "   "],
        vec!["omm", "quarantine", "restore", "missing-id"],
        vec!["omm", "quarantine", "delete", "missing-id", "--force"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(bad)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}
