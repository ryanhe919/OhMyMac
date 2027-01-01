//! 补充覆盖任务路由分发、进程信号 ESRCH、ps 子进程错误与超时、Mail 备份权限失败与日志上限的白盒测试。

use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::Duration;

use omm_domain::{MaintenanceTaskId, MaintenanceTaskStatus, ProcessSignalKind};
#[cfg(target_os = "macos")]
use rusqlite::Connection;

#[cfg(target_os = "macos")]
use crate::disk_spotlight_tasks::run_free_up_purgeable_space_with_bin;
use crate::execute_single_task;
use crate::home_periodic_tasks::inspect_user_diagnostic_logs;
use crate::mail_backup::{MailBackupSession, MailIndexLookup, find_mail_envelope_index};
use crate::mail_vacuum::execute_speed_up_mail_in_home_async;
use crate::process_control::deliver_unix_signal;
use crate::process_monitor::run_ps_command_with_bin;
use crate::runner::{MaintenanceCancelToken, MaintenanceElevationContext};

type TestResult = Result<(), Box<dyn Error>>;

/// 返回测试沙盒使用的 Mail 未运行探测结果。
fn probe_mail_idle() -> Result<bool, String> {
    Ok(false)
}

/// 验证 execute_single_task 覆盖全部八项任务路由并在预取消或安全拦截下零副作用返回。
#[tokio::test]
async fn execute_single_task_dispatches_all_eight_task_variants_safely() {
    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let elev = MaintenanceElevationContext::default();
    let noop = |_: omm_domain::MaintenanceLogEvent| {};

    let expected_platform = if cfg!(target_os = "macos") {
        MaintenanceTaskStatus::Cancelled
    } else {
        MaintenanceTaskStatus::Blocked
    };
    for task_id in [
        MaintenanceTaskId::FreeUpRam,
        MaintenanceTaskId::FlushDnsCache,
        MaintenanceTaskId::VerifyStartupDisk,
    ] {
        let res = execute_single_task(task_id, None, "op", &elev, &cancelled, &noop).await;
        assert_eq!(res.status, expected_platform);
    }
    for task_id in [
        MaintenanceTaskId::FreeUpPurgeableSpace,
        MaintenanceTaskId::SpeedUpMail,
    ] {
        let res = execute_single_task(task_id, None, "op", &elev, &cancelled, &noop).await;
        assert_eq!(res.status, MaintenanceTaskStatus::Cancelled);
    }

    let blocked = execute_single_task(
        MaintenanceTaskId::ReindexSpotlight,
        Some("/System/Volumes/Preboot"),
        "op",
        &elev,
        &cancelled,
        &noop,
    )
    .await;
    assert_eq!(blocked.status, MaintenanceTaskStatus::Blocked);

    #[cfg(target_os = "macos")]
    {
        for task_id in [
            MaintenanceTaskId::RepairHomePermissionsAndLaunchServices,
            MaintenanceTaskId::PeriodicMaintenance,
        ] {
            let res = execute_single_task(task_id, None, "op", &elev, &cancelled, &noop).await;
            assert_eq!(res.status, MaintenanceTaskStatus::Cancelled);
        }
    }
}

/// 验证 ps 采集执行器在缺失二进制、非零退出、超时与正常输出场景的边界处理及 ESRCH 信号回收。
#[tokio::test]
async fn ps_runner_errors_timeouts_and_esrch_signal_delivery_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert!(
        run_ps_command_with_bin(&tmp.path().join("missing_ps"), &[], Duration::from_secs(1))
            .await
            .is_err()
    );

    #[cfg(unix)]
    {
        let fail_ps = tmp.path().join("ps_fail.sh");
        fs::write(&fail_ps, "#!/bin/sh\nexit 2\n")?;
        fs::set_permissions(&fail_ps, fs::Permissions::from_mode(0o755))?;
        assert!(
            run_ps_command_with_bin(&fail_ps, &[], Duration::from_secs(2))
                .await
                .is_err()
        );

        let slow_ps = tmp.path().join("ps_slow.sh");
        fs::write(&slow_ps, "#!/bin/sh\nsleep 2\n")?;
        fs::set_permissions(&slow_ps, fs::Permissions::from_mode(0o755))?;
        assert!(
            run_ps_command_with_bin(&slow_ps, &[], Duration::from_millis(60))
                .await
                .is_err()
        );

        let ok_ps = tmp.path().join("ps_ok.sh");
        fs::write(&ok_ps, "#!/bin/sh\necho ok\n")?;
        fs::set_permissions(&ok_ps, fs::Permissions::from_mode(0o755))?;
        assert_eq!(
            run_ps_command_with_bin(&ok_ps, &[], Duration::from_secs(2))
                .await?
                .trim(),
            "ok"
        );

        let mut child = std::process::Command::new("/bin/sleep").arg("10").spawn()?;
        let dead_pid = child.id();
        let _ = child.kill();
        let _ = child.wait();
        let esrch = deliver_unix_signal(dead_pid, "reaped", ProcessSignalKind::GracefulTerminate)?;
        assert!(esrch.succeeded);
        assert!(esrch.message.contains("已提前退出"));
    }
    Ok(())
}

/// 验证 Mail 备份与恢复在不可读附属文件、非法目标父目录、目录覆盖失败与权限受限定位中的错误处理。
#[test]
fn mail_backup_error_paths_and_log_cap_enforcement_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let logs_dir = tmp.path().join("cap_home/Library/Logs");
    fs::create_dir_all(&logs_dir)?;
    for idx in 0..505 {
        fs::write(logs_dir.join(format!("l_{idx}.log")), b"x")?;
    }
    let cap_sum = inspect_user_diagnostic_logs(&tmp.path().join("cap_home"));
    assert_eq!(cap_sum.total_files, 500);

    let file_mail_home = tmp.path().join("file_mail_home");
    fs::create_dir_all(file_mail_home.join("Library"))?;
    fs::write(file_mail_home.join("Library/Mail"), b"not-a-dir")?;
    assert!(matches!(
        find_mail_envelope_index(&file_mail_home),
        MailIndexLookup::Unsafe(_)
    ));

    #[cfg(unix)]
    {
        let c1 = tmp.path().join("case_wal_perm");
        fs::create_dir_all(&c1)?;
        let idx1 = c1.join("Envelope Index");
        let wal1 = c1.join("Envelope Index-wal");
        fs::write(&idx1, b"db")?;
        fs::write(&wal1, b"wal")?;
        fs::set_permissions(&wal1, fs::Permissions::from_mode(0o000))?;
        let res_bak = MailBackupSession::create(&idx1);
        fs::set_permissions(&wal1, fs::Permissions::from_mode(0o600))?;
        assert!(res_bak.is_err());

        let c2 = tmp.path().join("case_restore_err");
        fs::create_dir_all(&c2)?;
        let idx2 = c2.join("Envelope Index");
        fs::write(&idx2, b"db2")?;
        let s2 = MailBackupSession::create(&idx2)?;
        assert!(s2.restore(Path::new("/")).is_err());

        let non_empty_dir = c2.join("dir_target");
        fs::create_dir_all(non_empty_dir.join("child"))?;
        assert!(s2.restore(&non_empty_dir).is_err());

        fs::write(c2.join("Envelope Index-wal"), b"residual")?;
        fs::set_permissions(&c2, fs::Permissions::from_mode(0o500))?;
        let res_rm = s2.restore(&idx2);
        fs::set_permissions(&c2, fs::Permissions::from_mode(0o700))?;
        assert!(res_rm.is_err());
        s2.cleanup()?;

        let sym_idx_home = tmp.path().join("sym_idx_home");
        let md = sym_idx_home.join("Library/Mail/V11/MailData");
        fs::create_dir_all(&md)?;
        symlink("/etc/hosts", md.join("Envelope Index"))?;
        assert!(matches!(
            find_mail_envelope_index(&sym_idx_home),
            MailIndexLookup::Unsafe(_)
        ));

        let locked_md_home = tmp.path().join("locked_md_home");
        let locked_md = locked_md_home.join("Library/Mail/V11/MailData");
        fs::create_dir_all(&locked_md)?;
        fs::write(locked_md.join("Envelope Index"), b"x")?;
        fs::set_permissions(&locked_md, fs::Permissions::from_mode(0o000))?;
        let md_lookup = find_mail_envelope_index(&locked_md_home);
        fs::set_permissions(&locked_md, fs::Permissions::from_mode(0o700))?;
        assert!(matches!(md_lookup, MailIndexLookup::PermissionDenied(_)));

        let locked_lib_home = tmp.path().join("locked_lib_home");
        let locked_lib = locked_lib_home.join("Library");
        fs::create_dir_all(locked_lib.join("Mail"))?;
        fs::set_permissions(&locked_lib, fs::Permissions::from_mode(0o000))?;
        let lib_lookup = find_mail_envelope_index(&locked_lib_home);
        fs::set_permissions(&locked_lib, fs::Permissions::from_mode(0o700))?;
        assert!(matches!(lib_lookup, MailIndexLookup::PermissionDenied(_)));
    }
    Ok(())
}

/// 验证快照瘦身运行中取消及异步 Mail 优化期间取消中断回调触发路径。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn purgeable_mid_run_cancel_and_mail_async_interrupt_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let slow = tmp.path().join("tmutil_slow.sh");
    fs::write(&slow, "#!/bin/sh\nsleep 2\n")?;
    fs::set_permissions(&slow, fs::Permissions::from_mode(0o755))?;
    let cancel = MaintenanceCancelToken::new();
    let c_clone = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        c_clone.cancel();
    });
    let res = run_free_up_purgeable_space_with_bin(
        &slow,
        Duration::from_secs(5),
        "op-mid",
        &MaintenanceElevationContext::default(),
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res.status, MaintenanceTaskStatus::Cancelled);

    let mail_home = tmp.path().join("big_mail");
    let mail_data = mail_home.join("Library/Mail/V11/MailData");
    fs::create_dir_all(&mail_data)?;
    let db_path = mail_data.join("Envelope Index");
    let conn = Connection::open(&db_path)?;
    conn.execute_batch("CREATE TABLE bulk(id INTEGER PRIMARY KEY, body TEXT);")?;
    let tx = conn.unchecked_transaction()?;
    for i in 0..8_000 {
        tx.execute(
            "INSERT INTO bulk(id, body) VALUES(?1, ?2)",
            (i, "payload-text-0123456789abcdef"),
        )?;
    }
    tx.commit()?;
    drop(conn);

    let mail_cancel = MaintenanceCancelToken::new();
    let mc = mail_cancel.clone();
    let probe_calls = std::sync::atomic::AtomicUsize::new(0);
    let mail_res = crate::mail_vacuum::execute_speed_up_mail_with_probe(
        &mail_home,
        &|| {
            if probe_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                mc.cancel();
            }
            Ok(false)
        },
        &mail_cancel,
        std::sync::Arc::new(std::sync::Mutex::new(None)),
        "op-int-det",
        &|_| {},
    );
    assert!(matches!(
        mail_res.status,
        MaintenanceTaskStatus::Cancelled | MaintenanceTaskStatus::Succeeded
    ));
    Ok(())
}

/// 验证命令执行器日志行数上限、非 UTF-8  stderr 处理以及 ps 环路祖先链与空命令解析边界。
#[cfg(unix)]
#[tokio::test]
async fn runner_log_cap_non_utf8_and_ps_cycle_edges_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let log_script = tmp.path().join("many_lines.sh");
    fs::write(
        &log_script,
        "#!/bin/sh\ni=0\nwhile [ $i -lt 210 ]; do echo \"line $i\"; i=$((i+1)); done\nprintf '\\377\\376err\\n' >&2\n",
    )?;
    fs::set_permissions(&log_script, fs::Permissions::from_mode(0o755))?;
    let mut cap_logs = Vec::new();
    let cap_out = crate::runner::run_streaming_command(
        &crate::runner::CommandSpec {
            program: &log_script,
            args: &[],
            timeout: Duration::from_secs(5),
            operation_id: "op-cap",
            task_id: MaintenanceTaskId::FreeUpRam,
        },
        &MaintenanceCancelToken::new(),
        &mut cap_logs,
        &|_| {},
    )
    .await;
    assert!(cap_out.succeeded);
    assert_eq!(cap_out.stdout_lines.len(), 200);
    assert_eq!(cap_out.stderr_lines.len(), 1);

    let ctx = crate::process_guard::SelfProcessContext {
        current_pid: 10,
        parent_pid: 20,
        ancestor_pids: std::collections::HashSet::new(),
        effective_uid: 501,
        current_user: Some("demo".to_string()),
        self_bundle_lower: None,
    };
    let ps_edge = " 10 20 501 demo 0.0 100 0:00 /Applications/A.app/Contents/MacOS/A\n\
                   20 10 501 demo 0.0 100 0:00 /Applications/A.app/Contents/MacOS/A\n\
                   30  1 501 demo 0.0 100 0:00   \n";
    let ps_snap = crate::process_monitor::parse_ps_output(ps_edge, &ctx);
    assert_eq!(ps_snap.total_process_count, 2);

    let empty_home = tmp.path().join("empty_mail_home");
    let c = MaintenanceCancelToken::new();
    let blocked = execute_speed_up_mail_in_home_async(
        Some(empty_home),
        probe_mail_idle,
        "op-empty-mail",
        &c,
        &|_| {},
    )
    .await;
    assert_eq!(blocked.status, MaintenanceTaskStatus::Blocked);
    Ok(())
}
