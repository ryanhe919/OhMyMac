//! 系统性能维护安全对抗测试：验证 SIP 卷拦截、Mail 运行态强阻断、注入金丝雀与回滚备份保留。

use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{MaintenanceRunRequest, MaintenanceTaskId, MaintenanceTaskStatus};
use omm_maintenance::{
    CommandSpec, MailBackupSession, MaintenanceCancelToken, MaintenanceService,
    audit_and_repair_home_permissions, execute_speed_up_mail_in, execute_speed_up_mail_with_probe,
    is_blocked_system_volume_path, run_streaming_command, validate_spotlight_volume,
    validate_spotlight_volume_under,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证 Spotlight 卷校验严格拦截 SIP、APFS 系统保留卷、路径穿越与符号链接逃逸。
#[test]
fn security_spotlight_blocks_sip_system_volumes_traversal_and_symlink_escape() -> TestResult {
    let blocked_paths = [
        "/System",
        "/System/Volumes/VM",
        "/System/Volumes/Preboot",
        "/System/Volumes/Recovery",
        "/System/Volumes/Update",
        "/System/Volumes/Data",
        "/System/Library",
        "/private/etc",
        "/Volumes/../System/Volumes/VM",
        "/Volumes/./Data",
        "/Volumes/VM",
        "/Volumes/Preboot",
        "/Volumes/Recovery",
        "/Volumes/Update",
        "/Volumes/.timemachine",
        "/Volumes/.hidden",
        "relative/volume",
        "-E",
        "",
    ];

    for bad in blocked_paths {
        assert!(
            validate_spotlight_volume(bad).is_err(),
            "Spotlight validator must reject unsafe volume: {bad:?}"
        );
    }
    assert!(is_blocked_system_volume_path(Path::new(
        "/System/Volumes/VM"
    )));
    assert!(is_blocked_system_volume_path(Path::new(
        "/System/Volumes/Preboot"
    )));
    assert!(is_blocked_system_volume_path(Path::new(
        "/System/Volumes/Recovery"
    )));
    assert!(is_blocked_system_volume_path(Path::new(
        "/System/Volumes/Update"
    )));

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let fake_volumes = root.join("Volumes");
    let outside = root.join("OutsideSecret");
    fs::create_dir_all(&fake_volumes)?;
    fs::create_dir_all(&outside)?;

    #[cfg(unix)]
    {
        let escape_link = fake_volumes.join("EscapeLink");
        symlink(&outside, &escape_link)?;
        assert!(
            validate_spotlight_volume_under(&escape_link.to_string_lossy(), &fake_volumes).is_err()
        );
        let trailing_slash = format!("{}/", escape_link.display());
        assert!(validate_spotlight_volume_under(&trailing_slash, &fake_volumes).is_err());

        let hidden_vol = fake_volumes.join(".timemachine");
        fs::create_dir_all(&hidden_vol)?;
        assert!(
            validate_spotlight_volume_under(&hidden_vol.to_string_lossy(), &fake_volumes).is_err()
        );

        let real_vol = fake_volumes.join("ExternalSSD");
        let nested_sub = real_vol.join("Subdir");
        fs::create_dir_all(&nested_sub)?;
        assert!(
            validate_spotlight_volume_under(&nested_sub.to_string_lossy(), &fake_volumes).is_err()
        );

        let system_link = fake_volumes.join("SysLink");
        symlink("/System", &system_link)?;
        assert!(
            validate_spotlight_volume_under(&system_link.to_string_lossy(), &fake_volumes).is_err()
        );
    }
    Ok(())
}

/// 验证 Apple Mail 运行时强制阻断优化，绝不修改 Envelope Index 且不创建备份。
#[test]
fn security_mail_running_hard_blocks_and_never_touches_envelope_index() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let mail_data = home.join("Library/Mail/V11/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");
    let sentinel = b"untouched-envelope-index-sentinel-bytes".to_vec();
    fs::write(&index_path, &sentinel)?;

    let result = execute_speed_up_mail_in(&home, true, "sec-mail-running", &|_| {});
    assert_eq!(result.status, MaintenanceTaskStatus::Blocked);
    assert!(result.detail.contains("请先退出 Apple Mail 再优化索引"));
    assert_eq!(fs::read(&index_path)?, sentinel);

    let entries: Vec<_> = fs::read_dir(&mail_data)?.flatten().collect();
    assert_eq!(entries.len(), 1);
    Ok(())
}

/// 验证当 Envelope Index 或其上级为符号链接时安全护栏拒绝修改目标。
#[cfg(unix)]
#[test]
fn security_mail_vacuum_blocks_symlink_envelope_index() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let outside = home.join("secret.db");
    fs::write(&outside, b"do-not-touch")?;
    let mail_data = home.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    let link_index = mail_data.join("Envelope Index");
    symlink(&outside, &link_index)?;

    let result = execute_speed_up_mail_in(&home, false, "sec-mail-symlink", &|_| {});
    assert_eq!(result.status, MaintenanceTaskStatus::Blocked);
    assert_eq!(fs::read(&outside)?, b"do-not-touch");
    Ok(())
}

/// 验证 Shell 元字符注入载荷既被卷校验拒绝，也在直调参数数组执行器下绝不触发金丝雀落盘。
#[tokio::test]
async fn security_shell_metacharacter_injection_canary_never_executes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let canary_file = root.join("pwned-canary.txt");
    let injection_volume = format!("/Volumes/Safe; touch {}", canary_file.display());
    let subshell_volume = format!("/Volumes/$(touch {})", canary_file.display());

    assert!(validate_spotlight_volume(&injection_volume).is_err());
    assert!(validate_spotlight_volume(&subshell_volume).is_err());

    let service = MaintenanceService;
    let cancel = MaintenanceCancelToken::new();
    let report = service
        .run_tasks(
            &MaintenanceRunRequest {
                task_ids: vec![MaintenanceTaskId::ReindexSpotlight],
                target_volume: Some(injection_volume.clone()),
                operation_id: Some("sec-canary-spotlight".to_string()),
            },
            &cancel,
            |_| {},
        )
        .await;
    assert_eq!(report.blocked_count, 1);
    assert_eq!(report.results[0].status, MaintenanceTaskStatus::Blocked);
    assert!(!canary_file.exists());

    let echo_bin = if Path::new("/bin/echo").is_file() {
        Path::new("/bin/echo")
    } else {
        Path::new("/usr/bin/echo")
    };
    if echo_bin.is_file() {
        let mut logs = Vec::new();
        let outcome = run_streaming_command(
            &CommandSpec {
                program: echo_bin,
                args: &[&injection_volume, &subshell_volume],
                timeout: Duration::from_secs(5),
                operation_id: "sec-canary-argv",
                task_id: MaintenanceTaskId::PeriodicMaintenance,
            },
            &cancel,
            &mut logs,
            &|_| {},
        )
        .await;
        assert!(outcome.succeeded);
        assert!(!canary_file.exists());
    }
    Ok(())
}

/// 验证原子回滚失败时绝不删除 0700 备份目录且错误信息显式包含保留备份路径。
#[cfg(unix)]
#[test]
fn security_mail_backup_retained_and_reported_when_restore_fails() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mail_data = root.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");
    let original = b"precious-mail-index-backup-data".to_vec();
    fs::write(&index_path, &original)?;

    let session = MailBackupSession::create(&index_path)?;
    let backup_dir = session.backup_dir.clone();
    assert!(backup_dir.is_dir());

    let locked_parent = root.join("locked-target-dir");
    fs::create_dir_all(&locked_parent)?;
    let blocked_target = locked_parent.join("Envelope Index");
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o555))?;

    let restore_res = session.restore(&blocked_target);
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755))?;

    let err_msg = match restore_res {
        Err(msg) => msg,
        Ok(()) => return Err("expected restore failure on read-only target directory".into()),
    };
    assert!(err_msg.contains(&backup_dir.display().to_string()));
    assert!(backup_dir.is_dir());
    assert_eq!(fs::read(backup_dir.join("Envelope Index"))?, original);

    session.cleanup()?;
    Ok(())
}

/// 验证主目录权限审计严禁修改 .ssh、Keychains 或指向主目录外部的符号链接目录。
#[cfg(unix)]
#[test]
fn security_home_permission_audit_skips_symlinks_and_credentials() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let outside = root.join("outside-target");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&outside)?;
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o500))?;

    let desktop_link = home.join("Desktop");
    symlink(&outside, &desktop_link)?;

    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir)?;
    fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o500))?;

    let mut logs = Vec::new();
    let audit = audit_and_repair_home_permissions(&home, "sec-home-audit", &mut logs, &|_| {});
    assert_eq!(audit.repaired_dirs, 0);
    assert!(audit.skipped_dirs >= 1);

    let outside_mode = fs::metadata(&outside)?.permissions().mode() & 0o777;
    assert_eq!(outside_mode, 0o500);
    let ssh_mode = fs::metadata(&ssh_dir)?.permissions().mode() & 0o777;
    assert_eq!(ssh_mode, 0o500);

    fs::set_permissions(&outside, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// 验证 Mail 在备份后与回滚前中途启动时绝不覆盖活跃文件并完整保留 0700 备份路径。
#[test]
fn security_mail_toctou_launch_aborts_vacuum_and_preserves_backup_before_restore() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let mail_data = home.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");
    let corrupt_bytes = b"corrupt-sqlite-payload-for-toctou".to_vec();
    fs::write(&index_path, &corrupt_bytes)?;

    let before_vacuum_calls = AtomicUsize::new(0);
    let cancel = MaintenanceCancelToken::new();
    let aborted = execute_speed_up_mail_with_probe(
        &home,
        &|| Ok(before_vacuum_calls.fetch_add(1, Ordering::SeqCst) >= 1),
        &cancel,
        Arc::new(Mutex::new(None)),
        "sec-mail-toctou-pre-vacuum",
        &|_| {},
    );
    assert_eq!(aborted.status, MaintenanceTaskStatus::Blocked);
    assert_eq!(fs::read(&index_path)?, corrupt_bytes);

    let before_restore_calls = AtomicUsize::new(0);
    let preserved = execute_speed_up_mail_with_probe(
        &home,
        &|| Ok(before_restore_calls.fetch_add(1, Ordering::SeqCst) >= 2),
        &cancel,
        Arc::new(Mutex::new(None)),
        "sec-mail-toctou-pre-restore",
        &|_| {},
    );
    assert_eq!(preserved.status, MaintenanceTaskStatus::Failed);
    assert!(preserved.detail.contains(".ohmymac-mail-backup"));

    let retained_dirs: Vec<_> = fs::read_dir(&mail_data)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".ohmymac-mail-backup"))
        })
        .collect();
    assert_eq!(retained_dirs.len(), 1);
    assert_eq!(
        fs::read(retained_dirs[0].join("Envelope Index"))?,
        corrupt_bytes
    );
    fs::remove_dir_all(&retained_dirs[0])?;
    Ok(())
}

/// 验证回滚清理残余 -wal 符号链接时拒绝跟随并保留原始备份。
#[cfg(unix)]
#[test]
fn security_mail_rollback_refuses_symlink_sidecar_cleanup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mail_data = root.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    let index_path = mail_data.join("Envelope Index");
    fs::write(&index_path, b"base-index")?;

    let session = MailBackupSession::create(&index_path)?;
    let outside = root.join("precious-outside.txt");
    fs::write(&outside, b"keep-intact")?;
    symlink(&outside, mail_data.join("Envelope Index-wal"))?;

    let restore_err = match session.restore(&index_path) {
        Err(msg) => msg,
        Ok(()) => return Err("expected symlink sidecar rollback refusal".into()),
    };
    assert!(restore_err.contains(&session.backup_dir.display().to_string()));
    assert!(session.backup_dir.is_dir());
    assert_eq!(fs::read(&outside)?, b"keep-intact");
    session.cleanup()?;
    Ok(())
}
