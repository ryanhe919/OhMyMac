//! 覆盖 Apple Mail 备份回滚与 TOCTOU 保护、命令执行器提权宽限及维护服务编排的单元测试。

use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{MaintenanceRunRequest, MaintenanceTaskId, MaintenanceTaskStatus};
use omm_maintenance::{
    CommandRunOutcome, CommandSpec, MailBackupSession, MailIndexLookup, MaintenanceCancelToken,
    MaintenanceElevationContext, MaintenanceService, execute_speed_up_mail_with_probe,
    find_mail_envelope_index, is_apple_mail_running, is_privilege_error, is_sudo_auth_cancelled,
    parse_ps_for_apple_mail, run_elevated_streaming_command, run_streaming_command,
};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 Apple Mail 备份回滚、附属文件清理、多版本定位与安全护栏行为。
#[test]
fn mail_backup_and_lookup_cover_sidecars_versions_and_symlinks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert_eq!(
        find_mail_envelope_index(tmp.path()),
        MailIndexLookup::NotFound
    );

    let mail_root = tmp.path().join("Library/Mail");
    fs::create_dir_all(mail_root.join("Vabc/MailData"))?;
    fs::create_dir_all(mail_root.join("V9/MailData"))?;
    fs::create_dir_all(mail_root.join("V11/MailData"))?;
    fs::write(mail_root.join("V9/MailData/Envelope Index"), b"v9")?;
    let v11_idx = mail_root.join("V11/MailData/Envelope Index");
    let conn = Connection::open(&v11_idx)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(x INT); INSERT INTO t VALUES(1);")?;
    drop(conn);
    fs::write(mail_root.join("V11/MailData/Envelope Index-wal"), b"wal")?;
    fs::write(mail_root.join("V11/MailData/Envelope Index-shm"), b"shm")?;

    let found = find_mail_envelope_index(tmp.path());
    assert!(matches!(
        found,
        MailIndexLookup::Found(ref p) if p.ends_with("V11/MailData/Envelope Index")
    ));

    let session = MailBackupSession::create(&v11_idx)?;
    fs::write(&v11_idx, b"corrupted")?;
    session.restore(&v11_idx)?;
    session.cleanup()?;

    let no_sidecar_idx = mail_root.join("V9/MailData/Envelope Index");
    let session2 = MailBackupSession::create(&no_sidecar_idx)?;
    let residual_wal = mail_root.join("V9/MailData/Envelope Index-wal");
    fs::write(&residual_wal, b"temp-wal")?;
    session2.restore(&no_sidecar_idx)?;
    assert!(!residual_wal.exists());
    session2.cleanup()?;

    #[cfg(unix)]
    {
        let sym_wal = mail_root.join("V9/MailData/Envelope Index-wal");
        symlink("/etc/hosts", &sym_wal)?;
        assert!(MailBackupSession::create(&no_sidecar_idx).is_err());
        fs::remove_file(&sym_wal)?;

        let sym_home = tempfile::tempdir()?;
        fs::create_dir_all(sym_home.path().join("Library"))?;
        symlink("/tmp", sym_home.path().join("Library/Mail"))?;
        assert!(matches!(
            find_mail_envelope_index(sym_home.path()),
            MailIndexLookup::Unsafe(_)
        ));
    }

    assert!(parse_ps_for_apple_mail(
        "/System/Applications/Mail.app/Contents/MacOS/Mail\n"
    ));
    assert!(!parse_ps_for_apple_mail("/usr/local/bin/sendmail\n"));
    assert!(is_apple_mail_running().is_ok());
    Ok(())
}

/// 验证 Apple Mail 索引加速在进程探测失败、VACUUM 前启动及回滚前启动的 TOCTOU 保护。
#[test]
fn mail_vacuum_probe_covers_error_and_toctou_race_guards() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mail_data = tmp.path().join("Library/Mail/V11/MailData");
    fs::create_dir_all(&mail_data)?;
    let v11_idx = mail_data.join("Envelope Index");
    let conn = Connection::open(&v11_idx)?;
    conn.execute_batch("CREATE TABLE t(x INT); INSERT INTO t VALUES(1);")?;
    drop(conn);

    let cancel = MaintenanceCancelToken::new();
    let probe_err = execute_speed_up_mail_with_probe(
        tmp.path(),
        &|| Err("ps failed".to_string()),
        &cancel,
        Arc::new(Mutex::new(None)),
        "op-err",
        &|_| {},
    );
    assert_eq!(probe_err.status, MaintenanceTaskStatus::Blocked);

    let call_num = AtomicUsize::new(0);
    let toctou_pre = execute_speed_up_mail_with_probe(
        tmp.path(),
        &|| Ok(call_num.fetch_add(1, Ordering::SeqCst) >= 1),
        &cancel,
        Arc::new(Mutex::new(None)),
        "op-toctou-1",
        &|_| {},
    );
    assert_eq!(toctou_pre.status, MaintenanceTaskStatus::Blocked);

    fs::write(&v11_idx, b"not a valid sqlite database")?;
    let call_num2 = AtomicUsize::new(0);
    let toctou_rollback = execute_speed_up_mail_with_probe(
        tmp.path(),
        &|| Ok(call_num2.fetch_add(1, Ordering::SeqCst) >= 2),
        &cancel,
        Arc::new(Mutex::new(None)),
        "op-toctou-2",
        &|_| {},
    );
    assert_eq!(toctou_rollback.status, MaintenanceTaskStatus::Failed);
    assert!(toctou_rollback.detail.contains("备份已完整保留"));
    Ok(())
}

/// 验证命令执行器边界、提权等待宽限与维护服务概览及取消编排行为。
#[tokio::test]
async fn runner_and_maintenance_service_cover_spawn_errors_askpass_wait_and_overview() -> TestResult
{
    let default_cancel = MaintenanceCancelToken::default();
    assert!(!default_cancel.is_cancelled());
    let default_elev = MaintenanceElevationContext::default();
    assert!(!default_elev.is_enabled());
    assert_eq!(default_elev.sudo_program(), Path::new("/usr/bin/sudo"));

    let out_spawn = CommandRunOutcome {
        spawn_error: Some("spawn failed".to_string()),
        ..CommandRunOutcome::default()
    };
    assert_eq!(out_spawn.combined_detail(), "spawn failed");
    let out_stdout = CommandRunOutcome {
        stdout_lines: vec!["only stdout".to_string()],
        ..CommandRunOutcome::default()
    };
    assert_eq!(out_stdout.combined_detail(), "only stdout");
    assert!(is_privilege_error("EPERM on target"));
    assert!(is_sudo_auth_cancelled("sudo: a password is required"));

    let mut logs = Vec::new();
    let spawn_err = run_streaming_command(
        &CommandSpec {
            program: Path::new("/nonexistent/ohmymac_missing_bin"),
            args: &[],
            timeout: Duration::from_secs(2),
            operation_id: "op-missing",
            task_id: MaintenanceTaskId::FreeUpRam,
        },
        &default_cancel,
        &mut logs,
        &|_| {},
    )
    .await;
    assert!(spawn_err.spawn_error.is_some());
    Ok(())
}

/// 验证提权等待宽限与维护服务异步概览及预取消任务编排行为。
#[tokio::test]
async fn elevation_askpass_grace_and_maintenance_service_overview_work() -> TestResult {
    let default_cancel = MaintenanceCancelToken::default();
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir()?;
        let fake_sudo = tmp.path().join("fake_sudo.sh");
        fs::write(&fake_sudo, "#!/bin/sh\nsleep 0.55\necho done\n")?;
        fs::set_permissions(&fake_sudo, fs::Permissions::from_mode(0o755))?;
        let askpass = tmp.path().join("askpass.sh");
        fs::write(&askpass, "#!/bin/sh\necho pw\n")?;
        fs::set_permissions(&askpass, fs::Permissions::from_mode(0o755))?;

        let awaiting = Arc::new(AtomicBool::new(true));
        let awaiting_clone = Arc::clone(&awaiting);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            awaiting_clone.store(false, Ordering::SeqCst);
        });
        let elev = MaintenanceElevationContext {
            askpass_script: Some(askpass),
            awaiting_askpass: Some(awaiting),
            sudo_bin: Some(fake_sudo),
        };
        let mut elev_logs = Vec::new();
        let elev_res = run_elevated_streaming_command(
            &CommandSpec {
                program: Path::new("/bin/echo"),
                args: &["hi"],
                timeout: Duration::from_millis(500),
                operation_id: "op-elev",
                task_id: MaintenanceTaskId::FreeUpRam,
            },
            &elev,
            &default_cancel,
            &mut elev_logs,
            &|_| {},
        )
        .await;
        assert!(elev_res.succeeded, "unexpected outcome: {elev_res:?}");
    }

    let svc = MaintenanceService;
    let ov = svc.overview_async(Some(1_700_000_000)).await;
    assert_eq!(ov.tasks.len(), 8);
    assert_eq!(ov.last_run_epoch_secs, Some(1_700_000_000));

    let pre_cancel = MaintenanceCancelToken::new();
    pre_cancel.cancel();
    let req = MaintenanceRunRequest {
        task_ids: vec![
            MaintenanceTaskId::FreeUpRam,
            MaintenanceTaskId::FlushDnsCache,
        ],
        target_volume: None,
        operation_id: Some("op-cancel".to_string()),
    };
    let report = svc.run_tasks(&req, &pre_cancel, |_| {}).await;
    assert_eq!(report.results.len(), 2);
    assert!(
        report
            .results
            .iter()
            .all(|r| r.status == MaintenanceTaskStatus::Cancelled)
    );
    Ok(())
}
