//! 覆盖网络测速子进程控制、主网卡选择策略、多跳 SMART 探测与只读 BTM 子命令执行的内部白盒测试。

#[cfg(unix)]
use std::collections::HashMap;
use std::error::Error;
use std::fs;
#[cfg(target_os = "macos")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(target_os = "macos")]
use std::time::Duration;
use std::time::Instant;

#[cfg(target_os = "macos")]
use omm_domain::SmartHealthStatus;
use omm_domain::{MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus};
use rusqlite::Connection;
#[cfg(target_os = "macos")]
use tokio::sync::Notify;

#[cfg(target_os = "macos")]
use crate::btm_parser::{
    query_btm_records_async, query_launchctl_snapshot_async, run_bounded_readonly_cmd,
};
use crate::build_run_report;
use crate::mail_vacuum::execute_speed_up_mail_in_home_async;
#[cfg(target_os = "macos")]
use crate::metrics_network::run_network_speed_test_with_bin;
#[cfg(unix)]
use crate::metrics_network::select_primary_interface;
#[cfg(target_os = "macos")]
use crate::metrics_sensors::probe_smart_status_with_runner;
use crate::runner::MaintenanceCancelToken;
#[cfg(target_os = "macos")]
use crate::spotlight_volume::{query_volume_indexing_status_with_bin, resolve_startup_disk_name};
use crate::system_tasks::{TaskResultDraft, finalize_result, non_macos_blocked, timeout_result};

type TestResult = Result<(), Box<dyn Error>>;

/// 在临时目录中生成带 0755 权限的可执行模拟测试脚本。
#[cfg(target_os = "macos")]
fn write_exec_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证网络测速执行器在有效 JSON、错误退出、无效输出、超时、预取消与运行中取消下的行为。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn network_speed_test_with_bin_covers_success_errors_cancel_and_timeout() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let json_ok = r#"{"dl_throughput":500000000,"ul_throughput":125000000,"responsiveness":920,"interface_name":"en0"}"#;
    let ok_bin = write_exec_script(tmp.path(), "nq_ok", &format!("printf '%s' '{json_ok}'"))?;
    let bad_exit = write_exec_script(tmp.path(), "nq_fail", "echo 'offline' >&2; exit 2")?;
    let slow = write_exec_script(tmp.path(), "nq_slow", "sleep 2")?;

    let pre_flag = Arc::new(AtomicBool::new(true));
    let pre_notify = Arc::new(Notify::new());
    assert!(
        run_network_speed_test_with_bin(&ok_bin, &[], Duration::from_secs(3), pre_flag, pre_notify)
            .await
            .is_err()
    );

    let flag = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let res =
        run_network_speed_test_with_bin(&ok_bin, &[], Duration::from_secs(3), flag, notify).await?;
    assert!((res.download_mbps - 500.0).abs() < 0.1);
    assert!((res.upload_mbps - 125.0).abs() < 0.1);
    assert_eq!(res.responsiveness_rpm, Some(920));
    assert_eq!(res.interface_name.as_deref(), Some("en0"));

    let fail_res = run_network_speed_test_with_bin(
        &bad_exit,
        &[],
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Notify::new()),
    )
    .await;
    assert!(fail_res.is_err());

    let missing_res = run_network_speed_test_with_bin(
        &tmp.path().join("no_such_bin"),
        &[],
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Notify::new()),
    )
    .await;
    assert!(missing_res.is_err());

    let to_res = run_network_speed_test_with_bin(
        &slow,
        &[],
        Duration::from_millis(80),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Notify::new()),
    )
    .await;
    assert!(to_res.is_err());

    let mid_flag = Arc::new(AtomicBool::new(false));
    let mid_notify = Arc::new(Notify::new());
    let f_clone = Arc::clone(&mid_flag);
    let n_clone = Arc::clone(&mid_notify);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        f_clone.store(true, Ordering::SeqCst);
        n_clone.notify_waiters();
    });
    let cancelled_res =
        run_network_speed_test_with_bin(&slow, &[], Duration::from_secs(3), mid_flag, mid_notify)
            .await;
    assert!(cancelled_res.is_err());
    Ok(())
}

/// 验证主网络接口选择按链路状态、接口优先级与流量排序并在无 IPv4 时回退至纯链路表。
#[cfg(unix)]
#[test]
fn select_primary_interface_prioritizes_active_physical_links_and_fallbacks() {
    let mut ipv4 = HashMap::new();
    ipv4.insert("en0".to_string(), "10.0.0.2".to_string());
    ipv4.insert("en5".to_string(), "192.168.1.50".to_string());
    ipv4.insert("utun3".to_string(), "10.8.0.2".to_string());
    ipv4.insert("awdl0".to_string(), "169.254.1.2".to_string());
    ipv4.insert("custom0".to_string(), "10.1.1.1".to_string());

    let mut link = HashMap::new();
    link.insert("en0".to_string(), (1_000, 1_000, false));
    link.insert("en5".to_string(), (50_000, 20_000, true));
    link.insert("utun3".to_string(), (90_000, 10_000, true));
    link.insert("awdl0".to_string(), (999_999, 999_999, true));
    link.insert("custom0".to_string(), (80_000, 10_000, true));

    let chosen = select_primary_interface(&ipv4, &link);
    assert_eq!(chosen.interface_name.as_deref(), Some("en5"));
    assert_eq!(chosen.local_ip.as_deref(), Some("192.168.1.50"));
    assert!(chosen.link_up);

    let fallback = select_primary_interface(&HashMap::new(), &link);
    assert_eq!(fallback.interface_name.as_deref(), Some("en5"));
    assert_eq!(fallback.local_ip, None);

    let empty = select_primary_interface(&HashMap::new(), &HashMap::new());
    assert_eq!(empty.interface_name, None);
    assert!(!empty.link_up);
}

/// 验证 SMART 状态多跳追溯逻辑覆盖直出、APFS 物理盘跳查、环路中断与命令失败场景。
#[cfg(target_os = "macos")]
#[test]
fn probe_smart_status_with_runner_handles_direct_hops_cycle_and_errors() {
    let direct = probe_smart_status_with_runner(|_| Some("SMART Status: Verified\n".to_string()));
    assert_eq!(direct, SmartHealthStatus::Verified);

    let hopped = probe_smart_status_with_runner(|target| match target {
        "/" => Some("Part of Whole: disk3\n".to_string()),
        "disk3" => Some("APFS Physical Store: disk0s2\n".to_string()),
        "disk0" => Some("SMART Status: Failing\n".to_string()),
        _ => None,
    });
    assert_eq!(hopped, SmartHealthStatus::Failing);

    let cycle = probe_smart_status_with_runner(|target| match target {
        "/" => Some("Part of Whole: disk3\n".to_string()),
        "disk3" => Some("Part of Whole: disk3\n".to_string()),
        _ => None,
    });
    assert_eq!(cycle, SmartHealthStatus::Unknown);

    let missing_hop = probe_smart_status_with_runner(|target| match target {
        "/" => Some("Part of Whole: disk9\n".to_string()),
        _ => None,
    });
    assert_eq!(missing_hop, SmartHealthStatus::Unknown);

    let none_root = probe_smart_status_with_runner(|_| None);
    assert_eq!(none_root, SmartHealthStatus::Unknown);
}

/// 验证只读 BTM 子命令执行器、宿主机只读查询及卷状态与启动卷名称解析分支。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn btm_readonly_cmd_and_volume_status_helpers_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok = write_exec_script(tmp.path(), "ok", "echo 'Indexing enabled.'")?;
    let fail = write_exec_script(tmp.path(), "fail", "exit 1")?;
    let slow = write_exec_script(tmp.path(), "slow", "sleep 2")?;

    let out_ok =
        run_bounded_readonly_cmd(ok.to_string_lossy().as_ref(), &[], Duration::from_secs(2)).await;
    assert!(
        out_ok
            .as_deref()
            .is_some_and(|s| s.contains("Indexing enabled"))
    );
    assert!(
        run_bounded_readonly_cmd(fail.to_string_lossy().as_ref(), &[], Duration::from_secs(2))
            .await
            .is_none()
    );
    assert!(
        run_bounded_readonly_cmd(
            slow.to_string_lossy().as_ref(),
            &[],
            Duration::from_millis(60)
        )
        .await
        .is_none()
    );

    let status_ok = query_volume_indexing_status_with_bin(&ok, Path::new("/"));
    assert_eq!(status_ok, "已启用索引");
    let status_missing =
        query_volume_indexing_status_with_bin(&tmp.path().join("nope"), Path::new("/"));
    assert_eq!(status_missing, "探测超时");

    let snap = query_launchctl_snapshot_async().await;
    assert!(snap.running_pids.len() <= snap.loaded_labels.len());
    assert!(
        snap.loaded_labels
            .iter()
            .all(|label| !label.trim().is_empty())
    );
    let btm_records = query_btm_records_async().await;
    assert!(btm_records.iter().all(|rec| !rec.identifier.is_empty()));

    let fake_vols = tmp.path().join("Vols");
    fs::create_dir_all(&fake_vols)?;
    std::os::unix::fs::symlink("/", fake_vols.join("MyMacDisk"))?;
    assert_eq!(resolve_startup_disk_name(&fake_vols), "MyMacDisk");
    assert_eq!(
        resolve_startup_disk_name(&tmp.path().join("missing_vols")),
        "Macintosh HD"
    );
    Ok(())
}

/// 在沙盒主目录内构造合法 Apple Mail V11 Envelope Index SQLite 数据库用于测试。
fn create_sandbox_mail_db(home: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mail_data = home.join("Library/Mail/V11/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");
    let conn = Connection::open(&index_path)?;
    conn.execute_batch(
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, subject TEXT);
         INSERT INTO messages (subject) VALUES ('hello'), ('world');",
    )?;
    drop(conn);
    Ok(index_path)
}

/// 返回用于异步 Mail 沙盒测试的未运行进程探测结果。
fn probe_mail_not_running() -> Result<bool, String> {
    Ok(false)
}

/// 验证异步 Apple Mail 索引加速在缺 HOME、正常压缩与取消分支的行为。
#[tokio::test]
async fn mail_vacuum_async_and_probe_edge_branches() -> TestResult {
    let cancel = MaintenanceCancelToken::new();
    let no_home = execute_speed_up_mail_in_home_async(
        None,
        probe_mail_not_running,
        "op-no-home",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(no_home.status, MaintenanceTaskStatus::Blocked);

    let tmp = tempfile::tempdir()?;
    let _index = create_sandbox_mail_db(tmp.path())?;
    let log_count = Arc::new(AtomicUsize::new(0));
    let lc = Arc::clone(&log_count);
    let ok_res = execute_speed_up_mail_in_home_async(
        Some(tmp.path().to_path_buf()),
        probe_mail_not_running,
        "op-mail-ok",
        &cancel,
        &move |_| {
            lc.fetch_add(1, Ordering::Relaxed);
        },
    )
    .await;
    assert_eq!(ok_res.status, MaintenanceTaskStatus::Succeeded);
    assert!(log_count.load(Ordering::Relaxed) >= 2);

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let c_res = execute_speed_up_mail_in_home_async(
        Some(tmp.path().to_path_buf()),
        probe_mail_not_running,
        "op-mail-cancel",
        &cancelled,
        &|_| {},
    )
    .await;
    assert_eq!(c_res.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}

/// 验证批量维护报告聚合函数与非 macOS 阻断/超时工具函数正确统计全部任务状态。
#[test]
fn build_run_report_and_task_draft_helpers_aggregate_all_statuses() {
    let now = Instant::now();
    let blocked = non_macos_blocked(
        MaintenanceTaskId::FreeUpRam,
        "blocked",
        "detail".to_string(),
        (Some("b".to_string()), None),
        now,
        Vec::new(),
    );
    let timed_out = timeout_result(
        MaintenanceTaskId::FlushDnsCache,
        "timeout",
        None,
        None,
        now,
        Vec::new(),
    );
    let succeeded = finalize_result(
        TaskResultDraft {
            task_id: MaintenanceTaskId::SpeedUpMail,
            status: MaintenanceTaskStatus::Succeeded,
            summary: "ok".to_string(),
            detail: "ok".to_string(),
            before_metric: None,
            after_metric: None,
            reclaimed_bytes: 2048,
            requires_admin_elevation: false,
        },
        now,
        Vec::new(),
    );
    let partial = MaintenanceTaskResult {
        status: MaintenanceTaskStatus::Partial,
        reclaimed_bytes: 1024,
        ..succeeded.clone()
    };
    let cancelled = MaintenanceTaskResult {
        status: MaintenanceTaskStatus::Cancelled,
        reclaimed_bytes: 0,
        ..succeeded.clone()
    };
    let report = build_run_report(vec![blocked, timed_out, succeeded, partial, cancelled], 42);
    assert_eq!(report.succeeded_count, 2);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.blocked_count, 1);
    assert_eq!(report.total_reclaimed_bytes, 3072);
    assert_eq!(report.duration_ms, 42);
}
