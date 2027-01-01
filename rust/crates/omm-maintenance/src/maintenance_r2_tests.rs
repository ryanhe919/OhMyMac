//! 补充覆盖 Mail 回滚/取消/权限异常、公开维护例程预取消包装、内存磁盘格式化与挂载校验的精准白盒测试。

use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use omm_domain::{MaintenanceRunRequest, MaintenanceTaskId, MaintenanceTaskStatus};
use rusqlite::Connection;
use tokio::sync::Notify;

use crate::MaintenanceService;
use crate::disk_spotlight_tasks::{
    run_free_up_purgeable_space, run_reindex_spotlight, run_verify_startup_disk,
};
use crate::home_periodic_tasks::{
    HomePermissionAuditSummary, UserToolState, audit_and_repair_home_permissions,
    build_repair_home_result, inspect_user_diagnostic_logs,
};
#[cfg(target_os = "macos")]
use crate::home_periodic_tasks::{run_periodic_maintenance, run_repair_home_and_launch_services};
use crate::mail_backup::{MailBackupSession, MailIndexLookup, find_mail_envelope_index};
use crate::mail_vacuum::{execute_speed_up_mail_async, execute_speed_up_mail_with_probe};
#[cfg(target_os = "macos")]
use crate::memory_disk::read_macos_total_ram_bytes;
use crate::memory_disk::{
    DiskSpaceSnapshot, MemorySnapshot, format_disk_metric, format_memory_bytes_compact,
    format_memory_metric, parse_proc_meminfo_output, parse_vm_stat_output,
};
#[cfg(target_os = "macos")]
use crate::metrics::is_writable_non_virtual_mount;
use crate::metrics::{discover_external_disk_metrics, run_network_speed_test};
use crate::runner::{MaintenanceCancelToken, MaintenanceElevationContext};
#[cfg(unix)]
use crate::spotlight_volume::is_distinct_mountpoint;
use crate::spotlight_volume::{is_supported_apfs_or_hfs_volume, validate_spotlight_volume_under};
use crate::system_tasks::{run_flush_dns_cache, run_free_up_ram};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证八项公开维护例程入口及测速入口在预取消与安全拦截条件下零副作用立即返回。
#[tokio::test]
async fn public_maintenance_wrappers_return_cancelled_or_blocked_without_host_mutation() {
    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let elev = MaintenanceElevationContext::default();
    let noop = |_: omm_domain::MaintenanceLogEvent| {};

    let expected_platform = if cfg!(target_os = "macos") {
        MaintenanceTaskStatus::Cancelled
    } else {
        MaintenanceTaskStatus::Blocked
    };
    assert_eq!(
        run_free_up_ram("op", &elev, &cancelled, &noop).await.status,
        expected_platform
    );
    assert_eq!(
        run_flush_dns_cache("op", &elev, &cancelled, &noop)
            .await
            .status,
        expected_platform
    );
    assert_eq!(
        run_reindex_spotlight(
            Some("/System/Volumes/Preboot"),
            "op",
            &elev,
            &cancelled,
            &noop
        )
        .await
        .status,
        MaintenanceTaskStatus::Blocked
    );
    assert_eq!(
        run_free_up_purgeable_space("op", &elev, &cancelled, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Cancelled
    );
    assert_eq!(
        run_verify_startup_disk("op", &cancelled, &noop)
            .await
            .status,
        expected_platform
    );
    assert_eq!(
        execute_speed_up_mail_async("op", &cancelled, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Cancelled
    );
    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            run_repair_home_and_launch_services("op", &cancelled, &noop)
                .await
                .status,
            MaintenanceTaskStatus::Cancelled
        );
        assert_eq!(
            run_periodic_maintenance("op", &cancelled, &noop)
                .await
                .status,
            MaintenanceTaskStatus::Cancelled
        );
    }

    let svc = MaintenanceService;
    let active = MaintenanceCancelToken::new();
    let blocked_req = MaintenanceRunRequest {
        task_ids: vec![MaintenanceTaskId::ReindexSpotlight],
        target_volume: Some("/System/Volumes/Preboot".to_string()),
        operation_id: None,
    };
    let report = svc.run_tasks(&blocked_req, &active, noop).await;
    assert_eq!(report.blocked_count, 1);

    let speed_err =
        run_network_speed_test(Arc::new(AtomicBool::new(true)), Arc::new(Notify::new())).await;
    assert!(speed_err.is_err());
}

/// 验证 Apple Mail 索引加速在缺索引、权限受限、备份失败、备份后取消与损坏自动回滚时的完整状态机。
#[test]
fn mail_vacuum_covers_not_found_fda_backup_error_cancel_and_auto_rollback() -> TestResult {
    let empty_home = tempfile::tempdir()?;
    let cancel = MaintenanceCancelToken::new();
    let nf = execute_speed_up_mail_with_probe(
        empty_home.path(),
        &|| Ok(false),
        &cancel,
        Arc::new(Mutex::new(None)),
        "op-nf",
        &|_| {},
    );
    assert_eq!(nf.status, MaintenanceTaskStatus::Blocked);

    let corrupt_home = tempfile::tempdir()?;
    let mail_data = corrupt_home.path().join("Library/Mail/V11/MailData");
    fs::create_dir_all(&mail_data)?;
    let idx = mail_data.join("Envelope Index");
    fs::write(&idx, b"not-sqlite-bytes-preserved")?;

    let rb = execute_speed_up_mail_with_probe(
        corrupt_home.path(),
        &|| Ok(false),
        &cancel,
        Arc::new(Mutex::new(None)),
        "op-rb",
        &|_| {},
    );
    assert_eq!(rb.status, MaintenanceTaskStatus::Failed);
    assert!(rb.detail.contains("回滚"));
    assert_eq!(fs::read(&idx)?, b"not-sqlite-bytes-preserved");

    let mid_cancel = MaintenanceCancelToken::new();
    let calls = AtomicUsize::new(0);
    let mid_res = execute_speed_up_mail_with_probe(
        corrupt_home.path(),
        &|| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                mid_cancel.cancel();
            }
            Ok(false)
        },
        &mid_cancel,
        Arc::new(Mutex::new(None)),
        "op-mid-cancel",
        &|_| {},
    );
    assert_eq!(mid_res.status, MaintenanceTaskStatus::Cancelled);

    let cancel_after_ok = MaintenanceCancelToken::new();
    let calls2 = AtomicUsize::new(0);
    let cancel_rb = execute_speed_up_mail_with_probe(
        corrupt_home.path(),
        &|| {
            let n = calls2.fetch_add(1, Ordering::SeqCst);
            if n == 1 {
                cancel_after_ok.cancel();
            }
            Ok(false)
        },
        &cancel_after_ok,
        Arc::new(Mutex::new(None)),
        "op-cancel-rb",
        &|_| {},
    );
    assert_eq!(cancel_rb.status, MaintenanceTaskStatus::Cancelled);

    #[cfg(unix)]
    {
        fs::set_permissions(&mail_data, fs::Permissions::from_mode(0o500))?;
        let bak_fail = execute_speed_up_mail_with_probe(
            corrupt_home.path(),
            &|| Ok(false),
            &cancel,
            Arc::new(Mutex::new(None)),
            "op-bak-fail",
            &|_| {},
        );
        fs::set_permissions(&mail_data, fs::Permissions::from_mode(0o700))?;
        assert_eq!(bak_fail.status, MaintenanceTaskStatus::Failed);

        let fda_home = tempfile::tempdir()?;
        let fda_mail = fda_home.path().join("Library/Mail");
        fs::create_dir_all(&fda_mail)?;
        fs::set_permissions(&fda_mail, fs::Permissions::from_mode(0o000))?;
        let fda_res = execute_speed_up_mail_with_probe(
            fda_home.path(),
            &|| Ok(false),
            &cancel,
            Arc::new(Mutex::new(None)),
            "op-fda",
            &|_| {},
        );
        fs::set_permissions(&fda_mail, fs::Permissions::from_mode(0o700))?;
        assert_eq!(fda_res.status, MaintenanceTaskStatus::Blocked);
        assert!(fda_res.summary.contains("FDA"));
    }
    Ok(())
}

/// 验证 MailBackupSession 与 find_mail_envelope_index 的全部异常路径与附属文件边界。
#[test]
fn mail_backup_and_lookup_cover_error_paths_and_directory_sidecars() -> TestResult {
    assert!(MailBackupSession::create(Path::new("/")).is_err());

    let tmp = tempfile::tempdir()?;
    assert!(MailBackupSession::create(&tmp.path().join("missing_index")).is_err());

    let idx = tmp.path().join("Envelope Index");
    let conn = Connection::open(&idx)?;
    conn.execute_batch("CREATE TABLE m(id INT); INSERT INTO m VALUES(1);")?;
    drop(conn);
    fs::create_dir_all(tmp.path().join("Envelope Index-wal"))?;

    let session = MailBackupSession::create(&idx)?;
    session.restore(&idx)?;
    let missing_dir = session.backup_dir.clone();
    fs::remove_dir_all(&missing_dir)?;
    assert!(session.cleanup().is_err());

    let s2_dir = tmp.path().join("case2");
    fs::create_dir_all(&s2_dir)?;
    let idx2 = s2_dir.join("Envelope Index");
    fs::write(&idx2, b"main")?;
    fs::write(s2_dir.join("Envelope Index-wal"), b"wal")?;
    let s2 = MailBackupSession::create(&idx2)?;
    fs::remove_file(s2.backup_dir.join("Envelope Index-wal"))?;
    assert!(s2.restore(&idx2).is_err());
    s2.cleanup()?;

    #[cfg(unix)]
    {
        let mail_home = tmp.path().join("mail_edge_home");
        let v11 = mail_home.join("Library/Mail/V11");
        let v10_md = mail_home.join("Library/Mail/V10/MailData");
        fs::create_dir_all(&v10_md)?;
        symlink(&v10_md, &v11)?;
        fs::create_dir_all(v10_md.join("Envelope Index"))?;
        assert_eq!(
            find_mail_envelope_index(&mail_home),
            MailIndexLookup::NotFound
        );

        let ro = tmp.path().join("ro_dir");
        fs::create_dir_all(&ro)?;
        let ro_idx = ro.join("Envelope Index");
        fs::write(&ro_idx, b"x")?;
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500))?;
        assert!(MailBackupSession::create(&ro_idx).is_err());
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 验证主目录权限结果构造、陈旧诊断日志统计、权限受限目录计数、内存磁盘格式化与挂载探测边界。
#[test]
fn home_audit_memory_disk_and_volume_helpers_cover_remaining_branches() -> TestResult {
    let now = Instant::now();
    let partial_fail = build_repair_home_result(
        UserToolState::Succeeded,
        &HomePermissionAuditSummary {
            checked_dirs: 3,
            repaired_dirs: 1,
            failed_repairs: 2,
            skipped_dirs: 0,
        },
        None,
        now,
        Vec::new(),
    );
    assert_eq!(partial_fail.status, MaintenanceTaskStatus::Partial);

    let cancelled_res = build_repair_home_result(
        UserToolState::Cancelled,
        &HomePermissionAuditSummary::default(),
        None,
        now,
        Vec::new(),
    );
    assert_eq!(cancelled_res.status, MaintenanceTaskStatus::Cancelled);

    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let logs_dir = home.join("Library/Logs");
    let caches_dir = home.join("Library/Caches");
    fs::create_dir_all(logs_dir.join("nested_subdir"))?;
    fs::create_dir_all(&caches_dir)?;
    let stale_log = logs_dir.join("old.log");
    fs::write(&stale_log, vec![b'z'; 256])?;

    #[cfg(unix)]
    {
        symlink(&stale_log, logs_dir.join("sym.log"))?;
        let sym_desktop = home.join("Desktop");
        symlink("/tmp", &sym_desktop)?;
        let _ = std::process::Command::new("touch")
            .args(["-t", "202001010000"])
            .arg(&stale_log)
            .status();
        let mut audit_logs = Vec::new();
        let audit = audit_and_repair_home_permissions(&home, "op", &mut audit_logs, &|_| {});
        assert!(audit.skipped_dirs >= 1);

        let sum = inspect_user_diagnostic_logs(&home);
        assert_eq!(sum.total_files, 1);
        assert_eq!(sum.stale_files, 1);

        fs::set_permissions(&logs_dir, fs::Permissions::from_mode(0o000))?;
        fs::set_permissions(&caches_dir, fs::Permissions::from_mode(0o000))?;
        let denied_sum = inspect_user_diagnostic_logs(&home);
        fs::set_permissions(&logs_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&caches_dir, fs::Permissions::from_mode(0o700))?;
        assert!(denied_sum.restricted_dirs >= 2);
    }
    Ok(())
}

/// 验证内存磁盘容量格式化边界、物理内存读取与 APFS/非虚拟挂载点校验分支。
#[test]
fn memory_disk_formatting_and_mount_point_validators_cover_remaining_branches() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert_eq!(format_memory_bytes_compact(512), "512 B");
    assert_eq!(format_memory_bytes_compact(2048), "2 KB");
    assert_eq!(format_memory_bytes_compact(5 * 1024 * 1024), "5.0 MB");
    assert_eq!(
        format_memory_bytes_compact(2 * 1024 * 1024 * 1024),
        "2.00 GB"
    );
    assert_eq!(
        format_memory_metric(&MemorySnapshot::default()),
        "内存指标暂不可用"
    );
    assert_eq!(format_disk_metric(None), "磁盘容量指标暂不可用");
    let plain_disk = format_disk_metric(Some(&DiskSpaceSnapshot {
        total_bytes: 1_000_000_000,
        available_bytes: 500_000_000,
        purgeable_bytes: None,
        local_snapshot_count: None,
    }));
    assert!(!plain_disk.contains('（'));
    assert!(parse_vm_stat_output("Bad: notnum.\nPages free: 1.\n", 4096).is_some());
    assert!(parse_proc_meminfo_output("MemTotal: 100 kB\nBad:\nFoo: bar\nOther: 1 kB\n").is_some());

    #[cfg(target_os = "macos")]
    assert!(read_macos_total_ram_bytes() > 0);

    #[cfg(unix)]
    {
        assert!(!is_distinct_mountpoint(Path::new("/"), None));
        assert!(is_distinct_mountpoint(Path::new("/"), Some(u64::MAX)));
    }
    assert!(is_supported_apfs_or_hfs_volume(Path::new("/")));
    #[cfg(target_os = "macos")]
    {
        assert!(!is_supported_apfs_or_hfs_volume(Path::new(
            "/nonexistent_vol_99"
        )));
        assert!(!is_writable_non_virtual_mount(Path::new("/")));
        assert!(is_writable_non_virtual_mount(tmp.path()));
        assert!(!is_writable_non_virtual_mount(Path::new("/dev")));
        assert!(!is_writable_non_virtual_mount(Path::new(
            "/nonexistent_vol_99"
        )));
    }
    let _ext = discover_external_disk_metrics();
    assert!(
        validate_spotlight_volume_under(&tmp.path().join("nope").to_string_lossy(), tmp.path())
            .is_err()
    );
    Ok(())
}
