//! 命令行 `omm daemon alerts` 与 `omm daemon schedule` 黑盒端到端测试（完全隔离 HOME）。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{
    HealthAlertConfig, HealthAlertEvent, ScheduleFrequency, ScheduledTaskKind, ScheduledTaskRule,
    ScheduledTaskRunResult,
};

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径

/// 在隔离临时主目录下执行 `omm` 子进程并返回完整输出与退出状态。
fn run_omm_isolated(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 验证 `omm daemon alerts config|list` 与 `omm daemon schedule list|config|run` 在隔离 HOME 下的完整闭环。
#[test]
fn e2e_cli_daemon_alerts_and_read_only_schedule_commands() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let sentinel_file = home.join("Documents/user_keep.txt");
    fs::create_dir_all(home.join("Documents"))?;
    fs::write(&sentinel_file, b"keep-me-intact")?;

    let cfg_default = run_omm_isolated(&home, &["daemon", "alerts", "config", "--json"])?;
    assert_eq!(cfg_default.status.code(), Some(0));
    let initial: HealthAlertConfig = serde_json::from_slice(&cfg_default.stdout)?;
    assert!(initial.enabled);
    assert_eq!(initial.cooldown_minutes, 60);

    let cfg_update = run_omm_isolated(
        &home,
        &[
            "daemon",
            "alerts",
            "config",
            "--low-disk-percent",
            "12",
            "--trash-gb",
            "8",
            "--cooldown-minutes",
            "30",
            "--json",
        ],
    )?;
    assert_eq!(cfg_update.status.code(), Some(0));
    let updated: HealthAlertConfig = serde_json::from_slice(&cfg_update.stdout)?;
    assert_eq!(updated.low_disk_free_percent_threshold, 12);
    assert_eq!(updated.trash_overflow_gb_threshold, 8);
    assert_eq!(updated.cooldown_minutes, 30);

    let alerts_list = run_omm_isolated(&home, &["daemon", "alerts", "list", "--json"])?;
    assert_eq!(alerts_list.status.code(), Some(0));
    let alerts: Vec<HealthAlertEvent> = serde_json::from_slice(&alerts_list.stdout)?;
    assert!(alerts.is_empty());

    let sched_list = run_omm_isolated(&home, &["daemon", "schedule", "list", "--json"])?;
    assert_eq!(sched_list.status.code(), Some(0));
    let rules: Vec<ScheduledTaskRule> = serde_json::from_slice(&sched_list.stdout)?;
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|r| r.read_only_enforced && !r.enabled));

    let sched_cfg = run_omm_isolated(
        &home,
        &[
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
            "5",
            "--json",
        ],
    )?;
    assert_eq!(sched_cfg.status.code(), Some(0));
    let updated_rule: ScheduledTaskRule = serde_json::from_slice(&sched_cfg.stdout)?;
    assert!(updated_rule.enabled);
    assert!(updated_rule.read_only_enforced);
    assert_eq!(updated_rule.frequency, ScheduleFrequency::Daily);
    assert_eq!(updated_rule.preferred_hour, 5);

    let sched_run = run_omm_isolated(
        &home,
        &[
            "daemon",
            "schedule",
            "run",
            "--task",
            "rule-check",
            "--json",
        ],
    )?;
    assert_eq!(sched_run.status.code(), Some(0));
    let run_res: ScheduledTaskRunResult = serde_json::from_slice(&sched_run.stdout)?;
    assert_eq!(run_res.kind, ScheduledTaskKind::MalwareRuleDbCheck);
    assert_eq!(run_res.status, "succeeded");
    assert_eq!(run_res.files_deleted_count, 0);

    let bad_task = run_omm_isolated(
        &home,
        &["daemon", "schedule", "run", "--task", "invalid-task"],
    )?;
    assert_ne!(bad_task.status.code(), Some(0));

    assert_eq!(fs::read(&sentinel_file)?, b"keep-me-intact");
    Ok(())
}
