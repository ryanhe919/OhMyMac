//! 通过沙盒伪脚本覆盖 Homebrew 过期/固定/清理、MAS 更新、launchctl、tccutil 与安装包流式执行测试。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{ActivityModule, DomainError, LaunchItemScope, OperationLogEvent};
use tempfile::tempdir;
use tokio::process::Command;

use crate::OhMyMacEngine;
use crate::launchctl::{LaunchItemToggleRequest, execute_tccutil_reset_with_bin};
use crate::process_exec::LogCallback;

/// 在指定临时目录内写入带 0755 执行权限的沙盒 Shell 测试桩脚本。
fn write_mock_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, std::io::Error> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证 Homebrew 过期查询、版本固定与定向缓存清理在成功、失败与缺失二进制下的完整分支。
#[tokio::test]
async fn brew_outdated_pin_and_cleanup_with_mock_scripts() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;

    let ok_outdated = write_mock_script(
        tmp.path(),
        "brew_outdated_ok.sh",
        "#!/bin/sh\nprintf '{\"formulae\":[{\"name\":\"ripgrep\",\"installed_versions\":[\"14.0\"],\"current_version\":\"14.1\",\"pinned\":false}],\"casks\":[]}\\n'\n",
    )?;
    let fail_script = write_mock_script(
        tmp.path(),
        "brew_fail.sh",
        "#!/bin/sh\necho 'simulated brew stderr' >&2\nexit 1\n",
    )?;
    let ok_cleanup = write_mock_script(
        tmp.path(),
        "brew_cleanup_ok.sh",
        "#!/bin/sh\necho 'Removing: /tmp/old.bottle'\necho ''\nexit 0\n",
    )?;
    let missing = tmp.path().join("no_such_brew");

    let entries = engine
        .check_brew_outdated_with_bin(&ok_outdated, true)
        .await?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].token, "ripgrep");
    assert!(matches!(
        engine
            .check_brew_outdated_with_bin(&fail_script, false)
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));
    assert!(matches!(
        engine.check_brew_outdated_with_bin(&missing, false).await,
        Err(DomainError::ProviderFailure { .. })
    ));

    engine
        .run_brew_pin_with_bin(&ok_cleanup, "ripgrep", false, true)
        .await?;
    engine
        .run_brew_pin_with_bin(&ok_cleanup, "firefox", true, false)
        .await?;
    assert!(matches!(
        engine
            .run_brew_pin_with_bin(&fail_script, "ripgrep", false, true)
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));
    assert!(matches!(
        engine
            .run_brew_pin_with_bin(&missing, "ripgrep", false, false)
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));

    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let cleaned_ok = engine
        .run_brew_cleanup_tokens_with_bin(
            &ok_cleanup,
            "op-clean-ok".to_string(),
            vec!["ripgrep".to_string()],
            move |e| {
                if let Ok(mut g) = logs_ref.lock() {
                    g.push(e);
                }
            },
        )
        .await?;
    assert!(cleaned_ok);
    assert!(logs.lock().map_err(|_| "lock")?.len() >= 3);

    let cleaned_fail = engine
        .run_brew_cleanup_tokens_with_bin(
            &fail_script,
            "op-clean-fail".to_string(),
            vec!["ripgrep".to_string()],
            |_| {},
        )
        .await?;
    assert!(!cleaned_fail);
    assert!(matches!(
        engine
            .run_brew_cleanup_tokens_with_bin(
                &missing,
                "op-clean-miss".to_string(),
                vec!["ripgrep".to_string()],
                |_| {},
            )
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));
    Ok(())
}

/// 验证 MAS 商店过期检查、安装更新流式进度、失败退回、取消中断与缺失二进制报错。
#[tokio::test]
async fn mas_outdated_and_streaming_commands_with_mock_scripts()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;

    let mas_ok = write_mock_script(
        tmp.path(),
        "mas_ok.sh",
        "#!/bin/sh\nif [ \"$1\" = \"outdated\" ]; then\n  echo '497799835 Xcode (15.4 -> 16.0)'\nelse\n  echo 'Downloading Xcode'\n  echo 'Installing Xcode'\n  echo 'Upgraded Xcode'\nfi\nexit 0\n",
    )?;
    let mas_fail = write_mock_script(
        tmp.path(),
        "mas_fail.sh",
        "#!/bin/sh\necho 'not signed in' >&2\nexit 1\n",
    )?;
    let mas_slow = write_mock_script(
        tmp.path(),
        "mas_slow.sh",
        "#!/bin/sh\necho 'Downloading slow'\nsleep 10\n",
    )?;
    let missing = tmp.path().join("no_such_mas");

    let outdated = engine.check_mas_outdated_with_bin(&mas_ok).await?;
    assert_eq!(outdated.len(), 1);
    assert!(
        engine
            .check_mas_outdated_with_bin(&mas_fail)
            .await?
            .is_empty()
    );
    assert!(matches!(
        engine.check_mas_outdated_with_bin(&missing).await,
        Err(DomainError::ProviderFailure { .. })
    ));

    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let ok = engine
        .run_mas_command_with_bin(
            &mas_ok,
            "op-mas-ok".to_string(),
            "upgrade",
            vec![497_799_835],
            move |e| {
                if let Ok(mut g) = logs_ref.lock() {
                    g.push(e);
                }
            },
        )
        .await?;
    assert!(ok);
    assert!(
        logs.lock()
            .map_err(|_| "lock")?
            .iter()
            .any(|e| e.progress == Some(0.92))
    );

    let failed = engine
        .run_mas_command_with_bin(
            &mas_fail,
            "op-mas-fail".to_string(),
            "install",
            vec![497_799_835],
            |_| {},
        )
        .await?;
    assert!(!failed);
    assert!(matches!(
        engine
            .run_mas_command_with_bin(
                &missing,
                "op-mas-miss".to_string(),
                "upgrade",
                vec![497_799_835],
                |_| {},
            )
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));

    let eng_arc = Arc::new(engine);
    let cancel_eng = Arc::clone(&eng_arc);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_eng.cancel_operation("op-mas-cancel");
    });
    let cancelled = eng_arc
        .run_mas_command_with_bin(
            &mas_slow,
            "op-mas-cancel".to_string(),
            "upgrade",
            vec![497_799_835],
            |_| {},
        )
        .await?;
    assert!(!cancelled);
    Ok(())
}

/// 验证 launchctl 两阶段启停、主步骤失败提前中止、stderr 上报与 tccutil 重置命令执行。
#[tokio::test]
async fn launchctl_and_tccutil_mock_execution_cover_all_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;
    let plist = tmp.path().join("com.example.worker.plist");
    fs::write(&plist, b"<plist/>")?;

    let lc_ok = write_mock_script(tmp.path(), "lc_ok.sh", "#!/bin/sh\nexit 0\n")?;
    let lc_fail = write_mock_script(
        tmp.path(),
        "lc_fail.sh",
        "#!/bin/sh\necho 'service disabled error' >&2\nexit 1\n",
    )?;
    let missing = tmp.path().join("no_such_bin");

    let req_ok = LaunchItemToggleRequest {
        operation_id: "op-lc-ok".to_string(),
        label: "com.example.worker".to_string(),
        plist_path: plist.clone(),
        scope: LaunchItemScope::UserAgent,
        enabled: true,
    };
    assert!(
        engine
            .execute_launch_toggle_with_bin(&lc_ok, req_ok, &plist, |_| {}, None)
            .await?
    );

    let req_fail = LaunchItemToggleRequest {
        operation_id: "op-lc-fail".to_string(),
        label: "com.example.worker".to_string(),
        plist_path: plist.clone(),
        scope: LaunchItemScope::UserAgent,
        enabled: false,
    };
    assert!(
        !engine
            .execute_launch_toggle_with_bin(&lc_fail, req_fail, &plist, |_| {}, None)
            .await?
    );
    assert_eq!(
        engine
            .list_activities(10, Some(ActivityModule::Performance))?
            .len(),
        2
    );

    let req_miss = LaunchItemToggleRequest {
        operation_id: "op-lc-miss".to_string(),
        label: "com.example.worker".to_string(),
        plist_path: plist.clone(),
        scope: LaunchItemScope::UserAgent,
        enabled: true,
    };
    assert!(matches!(
        engine
            .execute_launch_toggle_with_bin(&missing, req_miss, &plist, |_| {}, None)
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));

    execute_tccutil_reset_with_bin(&lc_ok, "Camera", "com.example.demo").await?;
    assert!(matches!(
        execute_tccutil_reset_with_bin(&lc_fail, "Camera", "com.example.demo").await,
        Err(DomainError::ProviderFailure { .. })
    ));
    assert!(matches!(
        execute_tccutil_reset_with_bin(&missing, "Camera", "com.example.demo").await,
        Err(DomainError::ProviderFailure { .. })
    ));
    Ok(())
}

/// 构造带独立进程组与管道输出的标准测试命令对象。
fn piped_group_command(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    cmd
}

/// 验证系统安装包流式子进程进度解析、成功、失败、取消终止与启动失败处理。
#[tokio::test]
async fn pkg_installer_child_flow_covers_progress_cancel_and_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;

    let pkg_ok = write_mock_script(
        tmp.path(),
        "inst_ok.sh",
        "#!/bin/sh\necho 'installer:%25.0'\necho 'installer:%100.0' >&2\nexit 0\n",
    )?;
    let pkg_fail = write_mock_script(tmp.path(), "inst_fail.sh", "#!/bin/sh\nexit 1\n")?;
    let pkg_slow = write_mock_script(tmp.path(), "inst_slow.sh", "#!/bin/sh\nsleep 10\n")?;

    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let on_log: LogCallback = Arc::new(move |e| {
        if let Ok(mut g) = logs_ref.lock() {
            g.push(e);
        }
    });

    let sig_ok = engine.register_cancellation("op-pkg-ok");
    assert!(
        engine
            .run_installer_command_flow(
                "op-pkg-ok".to_string(),
                piped_group_command(&pkg_ok),
                Arc::clone(&on_log),
                sig_ok,
                true,
            )
            .await?
    );
    assert!(
        logs.lock()
            .map_err(|_| "lock")?
            .iter()
            .any(|e| e.progress == Some(1.0))
    );

    let sig_fail = engine.register_cancellation("op-pkg-fail");
    assert!(
        !engine
            .run_installer_command_flow(
                "op-pkg-fail".to_string(),
                piped_group_command(&pkg_fail),
                Arc::clone(&on_log),
                sig_fail,
                true,
            )
            .await?
    );

    let sig_cancel = engine.register_cancellation("op-pkg-cancel");
    let sig_trigger = Arc::clone(&sig_cancel);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        sig_trigger.trigger();
    });
    assert!(
        !engine
            .run_installer_command_flow(
                "op-pkg-cancel".to_string(),
                piped_group_command(&pkg_slow),
                Arc::clone(&on_log),
                sig_cancel,
                false,
            )
            .await?
    );

    let sig_miss = engine.register_cancellation("op-pkg-miss");
    assert!(matches!(
        engine
            .run_installer_command_flow(
                "op-pkg-miss".to_string(),
                Command::new(tmp.path().join("no_such_installer")),
                on_log,
                sig_miss,
                false,
            )
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));
    Ok(())
}
