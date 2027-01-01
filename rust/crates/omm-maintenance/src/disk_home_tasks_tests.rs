//! 覆盖 Spotlight 重建、APFS 快照瘦身、启动盘只读校验、主目录权限与定期维护的内部白盒测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::MaintenanceTaskStatus;

use crate::disk_spotlight_tasks::{
    SpotlightCommandEnv, run_free_up_purgeable_space_with_bin, run_reindex_spotlight_with_env,
    run_verify_startup_disk_with_bin,
};
use crate::home_periodic_tasks::{run_periodic_maintenance_with_env, run_repair_home_with_env};
use crate::runner::{MaintenanceCancelToken, MaintenanceElevationContext};

type TestResult = Result<(), Box<dyn Error>>;

/// 在临时沙盒中创建带可执行权限的模拟命令行脚本文件。
fn write_mock_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证 Spotlight 重建在系统卷拦截、有效卷提权成功、缺权限与取消授权下的回执。
#[tokio::test]
async fn spotlight_reindex_covers_blocked_success_and_privilege_branches() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let volumes_root = tmp.path().join("Volumes");
    let user_vol = volumes_root.join("ExternalSSD");
    fs::create_dir_all(&user_vol)?;
    let vol_str = user_vol.to_string_lossy().to_string();

    let mdutil_ok = write_mock_script(
        tmp.path(),
        "mdutil_ok",
        "if [ \"$1\" = \"-s\" ]; then echo 'Indexing enabled.'; exit 0; fi; echo 'ok'; exit 0",
    )?;
    let mdutil_priv = write_mock_script(
        tmp.path(),
        "mdutil_priv",
        "if [ \"$1\" = \"-s\" ]; then echo 'Indexing enabled.'; exit 0; fi; echo 'Operation not permitted' >&2; exit 1",
    )?;
    let mdutil_auth = write_mock_script(
        tmp.path(),
        "mdutil_auth",
        "if [ \"$1\" = \"-s\" ]; then echo 'Indexing disabled.'; exit 0; fi; echo 'no password was provided' >&2; exit 1",
    )?;
    let fake_sudo = write_mock_script(tmp.path(), "fake_sudo", "echo 'sudo ok'; exit 0")?;
    let askpass = write_mock_script(tmp.path(), "askpass", "echo secret")?;

    let plain = MaintenanceElevationContext::default();
    let elevated = MaintenanceElevationContext {
        askpass_script: Some(askpass),
        awaiting_askpass: None,
        sudo_bin: Some(fake_sudo),
    };
    let cancel = MaintenanceCancelToken::new();

    let blocked = run_reindex_spotlight_with_env(
        Some("/System/Volumes/Preboot"),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &mdutil_ok,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(blocked.status, MaintenanceTaskStatus::Blocked);

    let sp_ok = run_reindex_spotlight_with_env(
        Some(&vol_str),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &mdutil_ok,
            timeout: Duration::from_secs(5),
        },
        "op",
        &elevated,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(sp_ok.status, MaintenanceTaskStatus::Succeeded);

    let sp_priv = run_reindex_spotlight_with_env(
        Some(&vol_str),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &mdutil_priv,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(sp_priv.status, MaintenanceTaskStatus::Blocked);
    assert!(sp_priv.requires_admin_elevation);

    let sp_auth = run_reindex_spotlight_with_env(
        Some(&vol_str),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &mdutil_auth,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(sp_auth.status, MaintenanceTaskStatus::Blocked);
    Ok(())
}

/// 验证 Spotlight 重建在普通错误、超时与预取消下的异常回执行为。
#[tokio::test]
async fn spotlight_reindex_covers_failure_timeout_and_cancel() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let volumes_root = tmp.path().join("Volumes");
    let user_vol = volumes_root.join("ExternalSSD");
    fs::create_dir_all(&user_vol)?;
    let vol_str = user_vol.to_string_lossy().to_string();

    let mdutil_fail = write_mock_script(
        tmp.path(),
        "mdutil_fail",
        "if [ \"$1\" = \"-s\" ]; then echo 'No index.'; exit 0; fi; echo 'crash' >&2; exit 2",
    )?;
    let slow = write_mock_script(tmp.path(), "slow", "sleep 2")?;
    let plain = MaintenanceElevationContext::default();
    let cancel = MaintenanceCancelToken::new();

    let sp_fail = run_reindex_spotlight_with_env(
        Some(&vol_str),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &mdutil_fail,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(sp_fail.status, MaintenanceTaskStatus::Failed);

    let sp_to = run_reindex_spotlight_with_env(
        Some(&vol_str),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &slow,
            timeout: Duration::from_millis(80),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(sp_to.status, MaintenanceTaskStatus::Failed);

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let sp_c = run_reindex_spotlight_with_env(
        Some(&vol_str),
        &SpotlightCommandEnv {
            volumes_root: &volumes_root,
            mdutil_bin: &mdutil_fail,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancelled,
        &|_| {},
    )
    .await;
    assert_eq!(sp_c.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}

/// 验证 APFS 快照瘦身在直跑成功、缺权限自动提权重试、授权取消、失败、超时与取消分支的表现。
#[tokio::test]
async fn purgeable_space_covers_success_retry_privilege_timeout_and_cancel() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok = write_mock_script(tmp.path(), "ok", "echo 'Thinned'; exit 0")?;
    let priv_err = write_mock_script(tmp.path(), "priv", "echo 'Requires root' >&2; exit 1")?;
    let auth_err = write_mock_script(
        tmp.path(),
        "auth",
        "echo 'no password was provided' >&2; exit 1",
    )?;
    let fail = write_mock_script(tmp.path(), "fail", "echo 'apfs error' >&2; exit 2")?;
    let slow = write_mock_script(tmp.path(), "slow", "sleep 2")?;
    let fake_sudo = write_mock_script(tmp.path(), "sudo", "echo 'elevated ok'; exit 0")?;
    let askpass = write_mock_script(tmp.path(), "askpass", "echo secret")?;

    let plain = MaintenanceElevationContext::default();
    let elevated = MaintenanceElevationContext {
        askpass_script: Some(askpass),
        awaiting_askpass: None,
        sudo_bin: Some(fake_sudo),
    };
    let cancel = MaintenanceCancelToken::new();
    let long = Duration::from_secs(5);
    let noop = |_: omm_domain::MaintenanceLogEvent| {};

    assert_eq!(
        run_free_up_purgeable_space_with_bin(&ok, long, "op", &plain, &cancel, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Succeeded
    );
    let retry =
        run_free_up_purgeable_space_with_bin(&priv_err, long, "op", &elevated, &cancel, &noop)
            .await;
    assert_eq!(retry.status, MaintenanceTaskStatus::Succeeded);
    assert!(retry.logs.iter().any(|l| l.contains("sudo -A")));
    assert_eq!(
        run_free_up_purgeable_space_with_bin(&priv_err, long, "op", &plain, &cancel, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Blocked
    );
    assert_eq!(
        run_free_up_purgeable_space_with_bin(&auth_err, long, "op", &plain, &cancel, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Blocked
    );
    assert_eq!(
        run_free_up_purgeable_space_with_bin(&fail, long, "op", &plain, &cancel, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Failed
    );
    assert_eq!(
        run_free_up_purgeable_space_with_bin(
            &slow,
            Duration::from_millis(80),
            "op",
            &plain,
            &cancel,
            &noop
        )
        .await
        .status,
        MaintenanceTaskStatus::Failed
    );

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    assert_eq!(
        run_free_up_purgeable_space_with_bin(&ok, long, "op", &plain, &cancelled, &noop)
            .await
            .status,
        MaintenanceTaskStatus::Cancelled
    );
    Ok(())
}

/// 验证启动盘只读校验例程在正常、非致命警告、失败、超时与取消分支下的状态输出。
#[tokio::test]
async fn verify_startup_disk_covers_success_warning_failure_timeout_and_cancel() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok = write_mock_script(tmp.path(), "ok", "echo 'Volume appears OK'; exit 0")?;
    let warn = write_mock_script(tmp.path(), "warn", "echo 'warning: minor note'; exit 0")?;
    let fail = write_mock_script(tmp.path(), "fail", "echo 'error: fs bad' >&2; exit 2")?;
    let slow = write_mock_script(tmp.path(), "slow", "sleep 2")?;
    let cancel = MaintenanceCancelToken::new();

    let v_ok =
        run_verify_startup_disk_with_bin(&ok, Duration::from_secs(5), "op", &cancel, &|_| {}).await;
    assert_eq!(v_ok.status, MaintenanceTaskStatus::Succeeded);

    let v_warn =
        run_verify_startup_disk_with_bin(&warn, Duration::from_secs(5), "op", &cancel, &|_| {})
            .await;
    assert_eq!(v_warn.status, MaintenanceTaskStatus::Partial);

    let v_fail =
        run_verify_startup_disk_with_bin(&fail, Duration::from_secs(5), "op", &cancel, &|_| {})
            .await;
    assert_eq!(v_fail.status, MaintenanceTaskStatus::Failed);

    let v_to =
        run_verify_startup_disk_with_bin(&slow, Duration::from_millis(80), "op", &cancel, &|_| {})
            .await;
    assert_eq!(v_to.status, MaintenanceTaskStatus::Failed);

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let v_c =
        run_verify_startup_disk_with_bin(&ok, Duration::from_secs(5), "op", &cancelled, &|_| {})
            .await;
    assert_eq!(v_c.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}

/// 验证主目录权限审计修复与 Launch Services 重建在工具存在、缺失、失败、超时与取消下的行为。
#[tokio::test]
async fn home_repair_covers_all_lsregister_and_audit_states() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(home.join("Desktop"))?;
    fs::set_permissions(home.join("Desktop"), fs::Permissions::from_mode(0o500))?;

    let ok = write_mock_script(tmp.path(), "tool_ok", "exit 0")?;
    let fail = write_mock_script(tmp.path(), "tool_fail", "echo err >&2; exit 1")?;
    let slow = write_mock_script(tmp.path(), "tool_slow", "sleep 2")?;
    let missing = tmp.path().join("does_not_exist");
    let cancel = MaintenanceCancelToken::new();

    let r_ok = run_repair_home_with_env(
        Some(&home),
        &ok,
        Duration::from_secs(5),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(r_ok.status, MaintenanceTaskStatus::Succeeded);
    assert_eq!(
        fs::metadata(home.join("Desktop"))?.permissions().mode() & 0o700,
        0o700
    );

    let r_missing = run_repair_home_with_env(
        None,
        &missing,
        Duration::from_secs(5),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(r_missing.status, MaintenanceTaskStatus::Partial);

    let r_fail = run_repair_home_with_env(
        Some(&home),
        &fail,
        Duration::from_secs(5),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(r_fail.status, MaintenanceTaskStatus::Partial);

    let r_to = run_repair_home_with_env(
        Some(&home),
        &slow,
        Duration::from_millis(80),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(r_to.status, MaintenanceTaskStatus::Failed);

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let r_c = run_repair_home_with_env(
        Some(&home),
        &ok,
        Duration::from_secs(5),
        "op",
        &cancelled,
        &|_| {},
    )
    .await;
    assert_eq!(r_c.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}

/// 验证现代定期维护例程在字体缓存工具存在、缺失、失败、超时与取消下的行为。
#[tokio::test]
async fn periodic_maintenance_covers_all_atsutil_states() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(home.join("Library/Logs/DiagnosticReports"))?;
    fs::create_dir_all(home.join("Library/Caches/SampleCache"))?;
    fs::write(home.join("Library/Logs/recent.log"), vec![b'a'; 128])?;

    let ok = write_mock_script(tmp.path(), "tool_ok", "exit 0")?;
    let fail = write_mock_script(tmp.path(), "tool_fail", "echo err >&2; exit 1")?;
    let slow = write_mock_script(tmp.path(), "tool_slow", "sleep 2")?;
    let missing = tmp.path().join("does_not_exist");
    let cancel = MaintenanceCancelToken::new();

    let m_ok = run_periodic_maintenance_with_env(
        Some(&home),
        &ok,
        Duration::from_secs(5),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(m_ok.status, MaintenanceTaskStatus::Succeeded);

    let m_missing = run_periodic_maintenance_with_env(
        None,
        &missing,
        Duration::from_secs(5),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(m_missing.status, MaintenanceTaskStatus::Succeeded);

    let m_fail = run_periodic_maintenance_with_env(
        Some(&home),
        &fail,
        Duration::from_secs(5),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(m_fail.status, MaintenanceTaskStatus::Partial);

    let m_to = run_periodic_maintenance_with_env(
        Some(&home),
        &slow,
        Duration::from_millis(80),
        "op",
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(m_to.status, MaintenanceTaskStatus::Failed);

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let m_c = run_periodic_maintenance_with_env(
        Some(&home),
        &ok,
        Duration::from_secs(5),
        "op",
        &cancelled,
        &|_| {},
    )
    .await;
    assert_eq!(m_c.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}
