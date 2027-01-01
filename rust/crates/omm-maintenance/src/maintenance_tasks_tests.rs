//! 覆盖系统释放内存与刷新 DNS 缓存例程的成功、提权、权限阻断、超时与取消白盒测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::MaintenanceTaskStatus;

use crate::runner::{MaintenanceCancelToken, MaintenanceElevationContext};
use crate::system_tasks::{
    DnsCommandBins, run_flush_dns_cache_with_bins, run_free_up_ram_with_bin,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 在临时沙盒中创建带可执行权限的模拟命令行脚本文件。
fn write_mock_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证释放内存任务在正常成功、提权成功、授权取消与缺少管理员权限分支的行为。
#[tokio::test]
async fn free_up_ram_covers_success_elevation_and_privilege_blocks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok_bin = write_mock_script(tmp.path(), "purge_ok", "echo purged; exit 0")?;
    let auth_cancel = write_mock_script(
        tmp.path(),
        "purge_auth_cancel",
        "echo 'sudo: no password was provided' >&2; exit 1",
    )?;
    let priv_err = write_mock_script(
        tmp.path(),
        "purge_priv",
        "echo 'Unable to purge disk buffers: Operation not permitted' >&2; exit 1",
    )?;
    let empty_err = write_mock_script(tmp.path(), "purge_empty", "exit 1")?;
    let fake_sudo = write_mock_script(tmp.path(), "fake_sudo", "echo elevated; exit 0")?;
    let askpass = write_mock_script(tmp.path(), "askpass", "echo secret")?;

    let cancel = MaintenanceCancelToken::new();
    let plain = MaintenanceElevationContext::default();
    let res_ok = run_free_up_ram_with_bin(
        &ok_bin,
        Duration::from_secs(5),
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_ok.status, MaintenanceTaskStatus::Succeeded);
    assert!(!res_ok.requires_admin_elevation);

    let elevated = MaintenanceElevationContext {
        askpass_script: Some(askpass),
        awaiting_askpass: None,
        sudo_bin: Some(fake_sudo),
    };
    let res_elev = run_free_up_ram_with_bin(
        &ok_bin,
        Duration::from_secs(5),
        "op",
        &elevated,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_elev.status, MaintenanceTaskStatus::Succeeded);
    assert!(res_elev.logs.iter().any(|l| l.contains("sudo -A")));

    let res_auth = run_free_up_ram_with_bin(
        &auth_cancel,
        Duration::from_secs(5),
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_auth.status, MaintenanceTaskStatus::Blocked);
    assert!(res_auth.requires_admin_elevation);

    let res_priv = run_free_up_ram_with_bin(
        &priv_err,
        Duration::from_secs(5),
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_priv.status, MaintenanceTaskStatus::Blocked);

    let res_empty = run_free_up_ram_with_bin(
        &empty_err,
        Duration::from_secs(5),
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_empty.status, MaintenanceTaskStatus::Blocked);
    Ok(())
}

/// 验证释放内存任务在非权限错误、超时与预取消分支的回执状态。
#[tokio::test]
async fn free_up_ram_covers_failure_timeout_and_cancel() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let other_err = write_mock_script(
        tmp.path(),
        "purge_other",
        "echo 'unexpected disk error' >&2; exit 2",
    )?;
    let slow_bin = write_mock_script(tmp.path(), "purge_slow", "sleep 2")?;
    let plain = MaintenanceElevationContext::default();
    let cancel = MaintenanceCancelToken::new();

    let res_other = run_free_up_ram_with_bin(
        &other_err,
        Duration::from_secs(5),
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_other.status, MaintenanceTaskStatus::Failed);
    assert!(!res_other.requires_admin_elevation);

    let res_to = run_free_up_ram_with_bin(
        &slow_bin,
        Duration::from_millis(80),
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(res_to.status, MaintenanceTaskStatus::Failed);
    assert!(res_to.summary.contains("超时"));

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let res_c = run_free_up_ram_with_bin(
        &other_err,
        Duration::from_secs(5),
        "op",
        &plain,
        &cancelled,
        &|_| {},
    )
    .await;
    assert_eq!(res_c.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}

/// 验证刷新 DNS 缓存在双阶段成功、提权、权限不足部分完成与授权取消场景下的行为。
#[tokio::test]
async fn flush_dns_cache_covers_success_elevation_and_partial() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok = write_mock_script(tmp.path(), "ok", "exit 0")?;
    let priv_err = write_mock_script(
        tmp.path(),
        "priv",
        "echo 'No matching processes belonging to you were found' >&2; exit 1",
    )?;
    let auth_cancel = write_mock_script(
        tmp.path(),
        "auth",
        "echo 'sudo: a password is required' >&2; exit 1",
    )?;
    let fake_sudo = write_mock_script(tmp.path(), "sudo", "echo \"$*\"; exit 0")?;
    let askpass = write_mock_script(tmp.path(), "askpass", "echo secret")?;
    let plain = MaintenanceElevationContext::default();
    let cancel = MaintenanceCancelToken::new();

    let both_ok = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &ok,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(both_ok.status, MaintenanceTaskStatus::Succeeded);

    let elevated = MaintenanceElevationContext {
        askpass_script: Some(askpass),
        awaiting_askpass: None,
        sudo_bin: Some(fake_sudo),
    };
    let elev_ok = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &ok,
            timeout: Duration::from_secs(5),
        },
        "op",
        &elevated,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(elev_ok.status, MaintenanceTaskStatus::Succeeded);
    assert!(elev_ok.logs.iter().any(|l| l.contains("_mdnsresponder")));

    let partial_priv = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &priv_err,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(partial_priv.status, MaintenanceTaskStatus::Partial);
    assert!(partial_priv.requires_admin_elevation);

    let partial_auth = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &auth_cancel,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(partial_auth.status, MaintenanceTaskStatus::Partial);
    assert!(partial_auth.summary.contains("取消"));
    Ok(())
}

/// 验证刷新 DNS 缓存在通用失败、两阶段超时及两阶段取消场景下的安全退出。
#[tokio::test]
async fn flush_dns_cache_covers_failures_timeouts_and_cancellations() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let ok = write_mock_script(tmp.path(), "ok", "exit 0")?;
    let fail = write_mock_script(tmp.path(), "fail", "echo 'dns broken' >&2; exit 2")?;
    let slow = write_mock_script(tmp.path(), "slow", "sleep 2")?;
    let plain = MaintenanceElevationContext::default();
    let cancel = MaintenanceCancelToken::new();

    let failed = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &fail,
            killall: &fail,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(failed.status, MaintenanceTaskStatus::Failed);

    let s1_to = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &slow,
            killall: &ok,
            timeout: Duration::from_millis(80),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(s1_to.status, MaintenanceTaskStatus::Failed);

    let s2_to = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &slow,
            timeout: Duration::from_millis(80),
        },
        "op",
        &plain,
        &cancel,
        &|_| {},
    )
    .await;
    assert_eq!(s2_to.status, MaintenanceTaskStatus::Failed);

    let cancelled = MaintenanceCancelToken::new();
    cancelled.cancel();
    let s1_cancel = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &ok,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &cancelled,
        &|_| {},
    )
    .await;
    assert_eq!(s1_cancel.status, MaintenanceTaskStatus::Cancelled);

    let step2_cancel = MaintenanceCancelToken::new();
    let c2 = step2_cancel.clone();
    let s2_cancel_res = run_flush_dns_cache_with_bins(
        &DnsCommandBins {
            dscacheutil: &ok,
            killall: &slow,
            timeout: Duration::from_secs(5),
        },
        "op",
        &plain,
        &step2_cancel,
        &move |evt| {
            if evt.line.contains("-HUP") {
                c2.cancel();
            }
        },
    )
    .await;
    assert_eq!(s2_cancel_res.status, MaintenanceTaskStatus::Cancelled);
    Ok(())
}
