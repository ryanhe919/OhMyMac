//! Time Machine 本地快照解析、参数白名单、权限错误识别与并发管道采集单元测试。

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Output};
use std::time::Duration;

use omm_domain::{CleanupActionKind, CleanupConfig, CleanupRiskLevel};
use omm_scanner::now_epoch_secs;

use crate::timemachine::{
    TimeMachineCommand, build_timemachine_items, format_tmutil_outcome, is_privilege_error,
    is_valid_snapshot_date, parse_local_snapshots_output, parse_timemachine_resource_id,
    run_command_capture_stdout_with_timeout,
};

/// 验证 tmutil 本地快照输出解析能提取有效记录、忽略杂项行并按最新时间倒序排列。
#[test]
fn parses_tmutil_local_snapshots_output_cleanly() {
    let sample = "\
Snapshots for disk /:
com.apple.TimeMachine.2026-12-22-101500.local
com.apple.TimeMachine.2026-12-24-083045.local
com.apple.TimeMachine.2026-12-24-083045.local
com.apple.os.update-123456789
com.apple.TimeMachine.2026-99-99-999999.local
com.apple.TimeMachine.2026-12-24-083045; rm -rf /.local
";
    let snaps = parse_local_snapshots_output(sample);
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].date_token, "2026-12-24-083045");
    assert_eq!(snaps[1].date_token, "2026-12-22-101500");
    assert!(snaps[0].created_epoch_secs.is_some());
}

/// 验证快照日期与资源标识校验器放行合法参数并严格拒绝异常与注入输入。
#[test]
fn validates_snapshot_date_and_resource_id_strictly() {
    assert!(is_valid_snapshot_date("2026-12-24-213045"));
    assert!(!is_valid_snapshot_date("2026-13-01-000000"));
    assert!(!is_valid_snapshot_date("2026-12-24-240000"));
    assert!(!is_valid_snapshot_date("2026-12-24-213045; id"));
    assert!(!is_valid_snapshot_date(""));

    assert_eq!(
        parse_timemachine_resource_id("tm:thin:default"),
        Ok(TimeMachineCommand::ThinAllDefault)
    );
    assert_eq!(
        parse_timemachine_resource_id("tm:delete:2026-12-24-213045"),
        Ok(TimeMachineCommand::DeleteSnapshot(
            "2026-12-24-213045".to_string()
        ))
    );
    assert!(parse_timemachine_resource_id("tm:delete:--flag").is_err());
    assert!(parse_timemachine_resource_id("tm:thin:custom").is_err());
}

/// 验证基于快照列表构造的清理项均具备需复核且不默认勾选的安全属性。
#[test]
fn builds_review_required_unselected_timemachine_items() {
    let snaps = parse_local_snapshots_output(
        "Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-23-120000.local\n",
    );
    let cfg = CleanupConfig::default_macos();
    let items = build_timemachine_items(&snaps, &cfg, now_epoch_secs());

    assert_eq!(items.len(), 2);
    assert_eq!(items[0].resource_id, "tm:thin:default");
    assert_eq!(items[1].resource_id, "tm:delete:2026-12-23-120000");
    for item in &items {
        assert_eq!(item.subcategory, "Time Machine 本地快照");
        assert_eq!(item.action, CleanupActionKind::TimeMachineThinSnapshots);
        assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(!item.recommended_selected);
    }
}

/// 验证权限错误识别与 tmutil 输出格式化对成功、提权受阻及常规失败返回准确回执。
#[test]
fn detects_privilege_errors_and_formats_tmutil_outcomes() {
    assert!(is_privilege_error(
        "Error: Operation requires Full Disk Access"
    ));
    assert!(is_privilege_error("Operation not permitted"));
    assert!(is_privilege_error("This verb requires root privileges."));
    assert!(!is_privilege_error("No local snapshots found"));

    let ok_output = Output {
        status: ExitStatus::from_raw(0),
        stdout: b"Thinned local snapshots:\ncom.apple.TimeMachine.2026-12-23-120000.local\n"
            .to_vec(),
        stderr: Vec::new(),
    };
    let ok_res = format_tmutil_outcome(
        "tm:thin:default",
        &TimeMachineCommand::ThinAllDefault,
        &["thinlocalsnapshots", "/", "10000000000", "4"],
        ok_output,
    );
    assert!(ok_res.succeeded);
    assert!(ok_res.message.contains("已完成"));

    let fda_output = Output {
        status: ExitStatus::from_raw(1 << 8),
        stdout: Vec::new(),
        stderr: b"Failed to delete snapshot: Full Disk Access required".to_vec(),
    };
    let fda_res = format_tmutil_outcome(
        "tm:delete:2026-12-23-120000",
        &TimeMachineCommand::DeleteSnapshot("2026-12-23-120000".to_string()),
        &["deletelocalsnapshots", "2026-12-23-120000"],
        fda_output,
    );
    assert!(!fda_res.succeeded);
    assert!(fda_res.message.contains("管理员权限"));
    assert!(fda_res.message.contains("sudo /usr/bin/tmutil"));

    let err_output = Output {
        status: ExitStatus::from_raw(2 << 8),
        stdout: Vec::new(),
        stderr: b"Snapshot date does not exist".to_vec(),
    };
    let err_res = format_tmutil_outcome(
        "tm:delete:2026-12-23-120000",
        &TimeMachineCommand::DeleteSnapshot("2026-12-23-120000".to_string()),
        &["deletelocalsnapshots", "2026-12-23-120000"],
        err_output,
    );
    assert!(!err_res.succeeded);
    assert!(err_res.message.contains("Snapshot date does not exist"));
}

/// 验证并发排空标准输出能安全读取大体积输出而不发生管道死锁。
#[test]
fn captures_large_stdout_without_pipe_deadlock() {
    let mut cmd = Command::new("/usr/bin/python3");
    cmd.args(["-c", "print('x' * 131072)"]);
    let captured = run_command_capture_stdout_with_timeout(&mut cmd, Duration::from_secs(5));
    assert!(captured.as_ref().is_some_and(|s| s.len() >= 131_072));
}
