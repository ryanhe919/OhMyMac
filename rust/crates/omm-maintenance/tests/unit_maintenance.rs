//! 覆盖系统维护任务目录、内存与磁盘解析器、Mail SQLite 压缩回滚及超时取消的单元测试。

use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{MaintenanceRiskLevel, MaintenanceTaskId, MaintenanceTaskStatus};
use omm_maintenance::{
    CommandSpec, MailBackupSession, MaintenanceCancelToken, MaintenanceElevationContext,
    MaintenanceService, audit_and_repair_home_permissions, default_task_descriptors,
    execute_speed_up_mail_in, execute_speed_up_mail_with_probe, inspect_user_diagnostic_logs,
    is_privilege_error, is_sudo_auth_cancelled, parse_diskutil_apfs_list,
    parse_diskutil_verify_verdict, parse_mdutil_status, parse_proc_meminfo_output,
    parse_ps_for_apple_mail, parse_tmutil_local_snapshot_count, parse_vm_stat_output,
    read_volume_space_snapshot, recommended_task_count, run_elevated_streaming_command,
    run_streaming_command, shell_single_quote, validate_spotlight_volume_under,
};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

const SAMPLE_VM_STAT: &str = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                            200000.
Pages inactive:                           50000.
Pages speculative:                         5000.
Pages throttled:                              0.
Pages wired down:                        120000.
Pages purgeable:                          12000.
"; // 模拟 macOS Apple Silicon vm_stat 输出样例

const SAMPLE_PROC_MEMINFO: &str = "\
MemTotal:       16777216 kB
MemFree:         2097152 kB
MemAvailable:    8388608 kB
Inactive:        3145728 kB
"; // 模拟 Linux /proc/meminfo 输出样例

/// 验证八项维护任务目录完整且仅预选低风险安全维护项。
#[test]
fn catalog_contains_eight_tasks_and_only_recommends_safe_routines() {
    let tasks = default_task_descriptors();
    assert_eq!(tasks.len(), 8);
    assert_eq!(recommended_task_count(&tasks), 4);

    for task in &tasks {
        assert!(!task.title.is_empty());
        assert!(!task.summary.is_empty());
        if task.recommended_selected {
            assert_eq!(task.risk, MaintenanceRiskLevel::Safe);
            assert!(!task.requires_admin);
        }
    }

    let spotlight = tasks
        .iter()
        .find(|t| t.id == MaintenanceTaskId::ReindexSpotlight);
    assert!(spotlight.is_some_and(|t| t.supports_volume_selection && t.requires_admin));
}

/// 验证 vm_stat 与 /proc/meminfo 内存解析器及 diskutil 可清除空间解析器计算精确。
#[test]
fn memory_and_disk_parsers_extract_exact_bytes() -> TestResult {
    let total_ram: u64 = 32 * 1024 * 1024 * 1024;
    let snap = parse_vm_stat_output(SAMPLE_VM_STAT, total_ram)
        .ok_or("expected parsed vm_stat memory snapshot")?;
    assert_eq!(snap.page_size, 16_384);
    assert_eq!(snap.free_bytes, 10_000 * 16_384);
    assert_eq!(snap.inactive_bytes, 50_000 * 16_384);
    assert_eq!(snap.speculative_bytes, 5_000 * 16_384);
    assert_eq!(snap.purgeable_bytes, 12_000 * 16_384);
    assert_eq!(snap.available_bytes, (10_000 + 50_000 + 5_000) * 16_384);
    assert!(parse_vm_stat_output("not vm_stat output", total_ram).is_none());

    let linux_snap =
        parse_proc_meminfo_output(SAMPLE_PROC_MEMINFO).ok_or("expected meminfo parse")?;
    assert_eq!(linux_snap.total_bytes, 16_777_216 * 1024);
    assert_eq!(linux_snap.available_bytes, 8_388_608 * 1024);

    let apfs_sample = "\
+-- Container disk3 36AB60B7-90DA-4BCB-AB21-92FD900F4C1A
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      994662584320 B (994.7 GB)
|   Capacity In Use By Volumes:   960556576768 B (960.6 GB) (96.6% used)
|   Capacity Not Allocated:       34106007552 B (34.1 GB) (3.4% free)
";
    let apfs_cap =
        parse_diskutil_apfs_list(apfs_sample).ok_or("expected parsed apfs container capacity")?;
    assert_eq!(apfs_cap.ceiling_bytes, 994_662_584_320);
    assert_eq!(apfs_cap.in_use_bytes, 960_556_576_768);
    assert_eq!(apfs_cap.not_allocated_bytes, 34_106_007_552);
    assert!(parse_diskutil_apfs_list("no apfs container").is_none());

    let tm_out = "Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-24-010203.local\ncom.apple.TimeMachine.2026-12-24-020304.local\n";
    assert_eq!(parse_tmutil_local_snapshot_count(tm_out), 2);
    assert_eq!(
        parse_tmutil_local_snapshot_count("Snapshots for disk /:\n"),
        0
    );

    #[cfg(target_os = "macos")]
    {
        let root_disk = read_volume_space_snapshot(Path::new("/"))
            .ok_or("expected macOS root disk space snapshot")?;
        assert!(root_disk.total_bytes > 0);
        assert!(root_disk.available_bytes > 0);
        assert!(root_disk.purgeable_bytes.is_some());
        assert!(root_disk.local_snapshot_count.is_some());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = read_volume_space_snapshot(Path::new("/"));
    }
    Ok(())
}

/// 验证 mdutil 状态、ps 进程识别、diskutil 校验结论及权限错误识别解析逻辑。
#[test]
fn status_and_verdict_parsers_handle_expected_outputs() {
    assert_eq!(
        parse_mdutil_status("/:\n\tIndexing enabled.\n", ""),
        "已启用索引"
    );
    assert_eq!(
        parse_mdutil_status("/Volumes/Data:\n\tIndexing disabled.\n", ""),
        "已禁用索引"
    );
    assert_eq!(
        parse_mdutil_status("", "Operation not permitted"),
        "权限受限"
    );

    assert!(parse_ps_for_apple_mail(
        "/System/Applications/Mail.app/Contents/MacOS/Mail\n/usr/sbin/syslogd\n"
    ));
    assert!(parse_ps_for_apple_mail("Mail\n"));
    assert!(!parse_ps_for_apple_mail(
        "/usr/libexec/sendmail\n/Applications/EmailClient.app/Contents/MacOS/EmailClient\n"
    ));

    let ok_lines = vec![
        "Started file system verification on disk3s1s1".to_string(),
        "The volume / appears to be OK".to_string(),
        "File system check exit code is 0".to_string(),
    ];
    let (status, verdict, _) = parse_diskutil_verify_verdict(&ok_lines, true);
    assert_eq!(status, MaintenanceTaskStatus::Succeeded);
    assert!(verdict.contains("正常"));

    let (nonzero_status, _, _) = parse_diskutil_verify_verdict(&ok_lines, false);
    assert_eq!(nonzero_status, MaintenanceTaskStatus::Failed);

    let warn_lines = vec![
        "warning: apfs snapshot mismatch".to_string(),
        "File system check exit code is 0".to_string(),
    ];
    let (warn_status, warn_verdict, warn_detail) = parse_diskutil_verify_verdict(&warn_lines, true);
    assert_eq!(warn_status, MaintenanceTaskStatus::Partial);
    assert!(warn_verdict.contains("警告"));
    assert!(warn_detail.contains("warning:"));

    let err_lines = vec!["Error: (-69845) File system verify or repair failed".to_string()];
    let (fail_status, _, _) = parse_diskutil_verify_verdict(&err_lines, false);
    assert_eq!(fail_status, MaintenanceTaskStatus::Failed);

    assert_eq!(
        shell_single_quote("/Volumes/Ryan's SSD"),
        "'/Volumes/Ryan'\\''s SSD'"
    );
    assert!(is_privilege_error(
        "Unable to purge disk buffers: Operation not permitted"
    ));
    assert!(is_privilege_error("Must be run as root"));
    assert!(is_privilege_error(
        "/:\nError: unable to perform operation.  Try as root. (-1)"
    ));
    assert!(is_privilege_error(
        "sudo: no password was provided\nsudo: a password is required"
    ));
    assert!(is_sudo_auth_cancelled(
        "sudo: no password was provided\nsudo: a password is required"
    ));
    assert!(!is_sudo_auth_cancelled("Operation not permitted"));
    assert!(!is_privilege_error("Finished successfully"));
}

/// 验证合法的 Apple Mail SQLite 数据库在 VACUUM 后体积缩减且通过完整性校验。
#[test]
fn mail_vacuum_compacts_real_sqlite_database_and_cleans_backup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let mail_data = home.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");

    let conn = Connection::open(&index_path)?;
    conn.execute_batch(
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);
         INSERT INTO messages (body)
         WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x < 1200)
         SELECT printf('%0500d', x) FROM cnt;
         DELETE FROM messages WHERE id > 50;",
    )?;
    drop(conn);

    let before_len = fs::metadata(&index_path)?.len();
    let streamed = Mutex::new(Vec::new());
    let result = execute_speed_up_mail_in(&home, false, "op-mail-ok", &|evt| {
        if let Ok(mut guard) = streamed.lock() {
            guard.push(evt.line);
        }
    });

    assert_eq!(result.status, MaintenanceTaskStatus::Succeeded);
    let after_len = fs::metadata(&index_path)?.len();
    assert!(after_len < before_len);
    assert_eq!(result.reclaimed_bytes, before_len.saturating_sub(after_len));
    assert!(result.before_metric.is_some());
    assert!(result.after_metric.is_some());

    let leftover_backups: Vec<_> = fs::read_dir(&mail_data)?
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".ohmymac-mail-backup")
        })
        .collect();
    assert!(leftover_backups.is_empty());

    let verify_conn = Connection::open(&index_path)?;
    let row_count: i64 =
        verify_conn.query_row("SELECT COUNT(*) FROM messages;", [], |r| r.get(0))?;
    assert_eq!(row_count, 50);
    Ok(())
}

/// 验证损坏的 Apple Mail SQLite 数据库在 VACUUM 失败后原子回滚至原始字节且无备份残留。
#[test]
fn mail_vacuum_rolls_back_corrupt_database_atomically() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let mail_data = home.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");
    let wal_path = mail_data.join("Envelope Index-wal");
    let corrupt_bytes = b"not-a-valid-sqlite-header-payload-1234567890".to_vec();
    let wal_bytes = b"original-wal-payload".to_vec();
    fs::write(&index_path, &corrupt_bytes)?;
    fs::write(&wal_path, &wal_bytes)?;

    let result = execute_speed_up_mail_in(&home, false, "op-mail-corrupt", &|_| {});
    assert_eq!(result.status, MaintenanceTaskStatus::Failed);
    assert!(result.detail.contains("原子回滚"));
    assert_eq!(fs::read(&index_path)?, corrupt_bytes);
    assert_eq!(fs::read(&wal_path)?, wal_bytes);

    let session = MailBackupSession::create(&index_path)?;
    #[cfg(unix)]
    {
        let mode = fs::metadata(&session.backup_dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
    session.cleanup()?;
    Ok(())
}

/// 验证主目录权限审计修复缺失属主权限位并统计诊断日志巡检结果。
#[test]
fn home_permission_audit_and_diagnostic_log_inspection_work_in_sandbox() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let desktop = home.join("Desktop");
    let logs_dir = home.join("Library/Logs");
    let caches_dir = home.join("Library/Caches");
    fs::create_dir_all(&desktop)?;
    fs::create_dir_all(&logs_dir)?;
    fs::create_dir_all(&caches_dir)?;
    fs::write(logs_dir.join("app.log"), b"sample diagnostic log line")?;
    fs::create_dir_all(caches_dir.join("com.example.cache"))?;

    #[cfg(unix)]
    fs::set_permissions(&desktop, fs::Permissions::from_mode(0o500))?;

    let mut logs = Vec::new();
    let audit = audit_and_repair_home_permissions(&home, "op-perm", &mut logs, &|_| {});
    assert!(audit.checked_dirs >= 1);
    #[cfg(unix)]
    {
        assert_eq!(audit.repaired_dirs, 1);
        let fixed_mode = fs::metadata(&desktop)?.permissions().mode() & 0o777;
        assert_eq!(fixed_mode & 0o700, 0o700);
    }

    let diag = inspect_user_diagnostic_logs(&home);
    assert_eq!(diag.total_files, 1);
    assert!(diag.total_bytes > 0);
    assert_eq!(diag.cache_entries, 1);
    Ok(())
}

/// 验证 Spotlight 卷校验放行启动盘与受控挂载目录下的普通卷目录。
#[test]
fn spotlight_volume_validation_accepts_startup_and_mounted_child_dir() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let volumes_root = fs::canonicalize(tmp.path())?;
    let external = volumes_root.join("ExternalSSD");
    fs::create_dir_all(&external)?;

    assert_eq!(
        validate_spotlight_volume_under("/", &volumes_root)?,
        Path::new("/")
    );
    let validated = validate_spotlight_volume_under(&external.to_string_lossy(), &volumes_root)?;
    assert_eq!(validated, external);
    Ok(())
}

/// 验证外部命令执行器支持超时强制终止与运行中取消令牌即时中止并回收子进程。
#[tokio::test]
async fn streaming_runner_enforces_timeout_and_cancellation() -> TestResult {
    let sleep_bin = if Path::new("/bin/sleep").is_file() {
        Path::new("/bin/sleep")
    } else {
        Path::new("/usr/bin/sleep")
    };
    if !sleep_bin.is_file() {
        return Ok(());
    }

    let cancel = MaintenanceCancelToken::new();
    let mut logs = Vec::new();
    let timeout_outcome = run_streaming_command(
        &CommandSpec {
            program: sleep_bin,
            args: &["10"],
            timeout: Duration::from_millis(120),
            operation_id: "op-timeout",
            task_id: MaintenanceTaskId::PeriodicMaintenance,
        },
        &cancel,
        &mut logs,
        &|_| {},
    )
    .await;
    assert!(timeout_outcome.timed_out);
    assert!(!timeout_outcome.succeeded);

    let cancel_token = MaintenanceCancelToken::new();
    let trigger = cancel_token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        trigger.cancel();
    });
    let mut cancel_logs = Vec::new();
    let cancel_outcome = run_streaming_command(
        &CommandSpec {
            program: sleep_bin,
            args: &["10"],
            timeout: Duration::from_secs(10),
            operation_id: "op-cancel",
            task_id: MaintenanceTaskId::PeriodicMaintenance,
        },
        &cancel_token,
        &mut cancel_logs,
        &|_| {},
    )
    .await;
    assert!(cancel_outcome.cancelled);
    assert!(!cancel_outcome.succeeded);

    let service = MaintenanceService;
    let overview = service.overview_async(Some(1_766_000_000)).await;
    assert_eq!(overview.tasks.len(), 8);
    assert!(!overview.volumes.is_empty());
    assert_eq!(overview.last_run_epoch_secs, Some(1_766_000_000));

    let pre_cancel = MaintenanceCancelToken::new();
    pre_cancel.cancel();
    let mail_tmp = tempfile::tempdir()?;
    let mail_home = fs::canonicalize(mail_tmp.path())?;
    let mail_cancelled = execute_speed_up_mail_with_probe(
        &mail_home,
        &|| Ok(false),
        &pre_cancel,
        Arc::new(Mutex::new(None)),
        "op-mail-cancel",
        &|_| {},
    );
    assert_eq!(mail_cancelled.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}

/// 验证提权流式执行器通过 sudo -k -A -- 传递参数并在等待用户输入密码期间暂停命令超时计时。
#[cfg(unix)]
#[tokio::test]
async fn elevated_streaming_runner_pauses_timeout_while_awaiting_askpass() -> TestResult {
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = tempfile::tempdir()?;
    let fake_sudo = tmp.path().join("fake-sudo.sh");
    let fake_askpass = tmp.path().join("fake-askpass.sh");
    let ready_file = tmp.path().join("askpass-done.flag");
    fs::write(&fake_askpass, "#!/bin/sh\necho ok\n")?;
    fs::set_permissions(&fake_askpass, fs::Permissions::from_mode(0o700))?;
    fs::write(
        &fake_sudo,
        format!(
            "#!/bin/sh\n\
             if [ -z \"$SUDO_ASKPASS\" ]; then exit 2; fi\n\
             while [ ! -f '{}' ]; do sleep 0.02; done\n\
             echo \"args:$*\"\n\
             exit 0\n",
            ready_file.display()
        ),
    )?;
    fs::set_permissions(&fake_sudo, fs::Permissions::from_mode(0o700))?;

    let awaiting = Arc::new(AtomicBool::new(true));
    let awaiting_toggle = Arc::clone(&awaiting);
    let ready_clone = ready_file.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(650)).await;
        let _ = fs::write(&ready_clone, b"ok");
        awaiting_toggle.store(false, Ordering::SeqCst);
    });

    let elevation = MaintenanceElevationContext {
        askpass_script: Some(fake_askpass),
        awaiting_askpass: Some(awaiting),
        sudo_bin: Some(fake_sudo),
    };
    let cancel = MaintenanceCancelToken::new();
    let mut logs = Vec::new();
    let outcome = run_elevated_streaming_command(
        &CommandSpec {
            program: Path::new("/usr/bin/mdutil"),
            args: &["-E", "/"],
            timeout: Duration::from_millis(450),
            operation_id: "op-elev-grace",
            task_id: MaintenanceTaskId::ReindexSpotlight,
        },
        &elevation,
        &cancel,
        &mut logs,
        &|_| {},
    )
    .await;

    assert!(!outcome.timed_out, "unexpected timeout: {outcome:?}");
    assert!(outcome.succeeded, "expected success: {outcome:?}");
    assert!(
        outcome
            .stdout_lines
            .iter()
            .any(|line| line.contains("-k -A -- /usr/bin/mdutil -E /"))
    );
    Ok(())
}
