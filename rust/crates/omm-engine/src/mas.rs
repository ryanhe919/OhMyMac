//! Mac App Store 软件过期检查与安装升级调度。

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use omm_domain::{DomainError, MasOutdatedEntry, OperationLogEvent};
use omm_providers::HomebrewProvider;
use tokio::process::Command;

use crate::OhMyMacEngine;
use crate::process_exec::{
    LogCallback, apply_homebrew_env, emit_finished_log, emit_status_log, finish_pipe_tasks,
    spawn_line_reader, terminate_process_group,
};

const MAS_OUTDATED_TIMEOUT_SECS: u64 = 30; // 查询商店可更新软件列表的超时秒数

impl OhMyMacEngine {
    /// 查询本机已安装 Mac App Store 应用的可更新列表。
    pub async fn check_mas_outdated(&self) -> Result<Vec<MasOutdatedEntry>, DomainError> {
        let Some(mas_bin) = HomebrewProvider::find_mas_binary() else {
            return Ok(Vec::new());
        };
        self.check_mas_outdated_with_bin(&mas_bin).await
    }

    /// 使用指定 mas 可执行文件查询 Mac App Store 可更新应用列表。
    pub(crate) async fn check_mas_outdated_with_bin(
        &self,
        mas_bin: &Path,
    ) -> Result<Vec<MasOutdatedEntry>, DomainError> {
        let mut cmd = Command::new(mas_bin);
        cmd.arg("outdated").kill_on_drop(true);
        apply_homebrew_env(&mut cmd);

        let output =
            tokio::time::timeout(Duration::from_secs(MAS_OUTDATED_TIMEOUT_SECS), cmd.output())
                .await
                .map_err(|_| DomainError::ProviderFailure {
                    provider: "mas".to_string(),
                    message: "mas outdated 执行超时".to_string(),
                })?
                .map_err(|e| DomainError::ProviderFailure {
                    provider: "mas".to_string(),
                    message: format!("无法运行 mas outdated: {e}"),
                })?;

        if !output.status.success() {
            return Ok(Vec::new());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_mas_outdated_output(&stdout))
    }

    /// 执行 Mac App Store 应用的安装或更新操作并流式上报日志。
    pub async fn run_mas_command<F>(
        &self,
        operation_id: String,
        subcommand: &str,
        app_ids: Vec<u64>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        if app_ids.is_empty() || (subcommand != "upgrade" && subcommand != "install") {
            return Err(DomainError::InvalidArgument(
                "invalid mas command or empty app_ids".to_string(),
            ));
        }
        let Some(mas_bin) = HomebrewProvider::find_mas_binary() else {
            return Err(DomainError::ProviderFailure {
                provider: "mas".to_string(),
                message: "本机未安装 mas CLI（可执行 brew install mas 安装）".to_string(),
            });
        };
        self.run_mas_command_with_bin(&mas_bin, operation_id, subcommand, app_ids, on_log)
            .await
    }

    /// 使用指定 mas 可执行文件执行商店安装或更新并流式上报进度与取消控制。
    pub(crate) async fn run_mas_command_with_bin<F>(
        &self,
        mas_bin: &Path,
        operation_id: String,
        subcommand: &str,
        app_ids: Vec<u64>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let on_log: LogCallback = Arc::new(on_log);
        let cancel_signal = self.register_cancellation(&operation_id);
        let id_args: Vec<String> = app_ids.iter().map(ToString::to_string).collect();
        emit_status_log(
            &on_log,
            &operation_id,
            format!("$ mas {subcommand} {}", id_args.join(" ")),
            Some(0.10),
        );

        let mut cmd = build_mas_command(mas_bin, subcommand, &id_args);
        let mut child = cmd.spawn().map_err(|err| {
            self.cleanup_cancellation(&operation_id);
            DomainError::ProviderFailure {
                provider: "mas".to_string(),
                message: format!("无法启动 mas {subcommand}: {err}"),
            }
        })?;

        let child_pid = child.id();
        let out_task = spawn_line_reader(
            child.stdout.take(),
            operation_id.clone(),
            "stdout",
            Arc::clone(&on_log),
            estimate_mas_line_progress,
        );
        let err_task = spawn_line_reader(
            child.stderr.take(),
            operation_id.clone(),
            "stderr",
            Arc::clone(&on_log),
            |_| None,
        );

        let (succeeded, cancelled) = tokio::select! {
            status = child.wait() => (status.map(|s| s.success()).unwrap_or(false), false),
            _ = cancel_signal.cancelled() => {
                let _ = terminate_process_group(&mut child, child_pid).await;
                (false, true)
            }
        };

        finish_pipe_tasks(cancelled, out_task, err_task).await;
        self.cleanup_cancellation(&operation_id);

        if succeeded {
            self.invalidate_outdated_software_cache();
        }
        let final_line = format_mas_final_message(succeeded, cancelled);
        emit_finished_log(&on_log, operation_id, final_line, succeeded);
        Ok(succeeded)
    }
}

/// 构造带输出管道与进程组隔离的商店命令行任务。
pub(crate) fn build_mas_command(
    mas_bin: &std::path::Path,
    subcommand: &str,
    id_args: &[String],
) -> Command {
    let mut cmd = Command::new(mas_bin);
    cmd.arg(subcommand)
        .args(id_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    apply_homebrew_env(&mut cmd);
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    cmd
}

/// 根据商店命令行输出估算当前安装或更新进度。
pub(crate) fn estimate_mas_line_progress(line: &str) -> Option<f64> {
    if line.contains("Installed") || line.contains("Upgraded") {
        Some(0.92)
    } else if line.contains("Installing") {
        Some(0.70)
    } else if line.contains("Downloading") {
        Some(0.35)
    } else {
        None
    }
}

/// 根据执行结果生成商店软件更新的最终提示文案。
pub(crate) fn format_mas_final_message(succeeded: bool, cancelled: bool) -> String {
    if cancelled {
        "App Store 更新已由用户取消".to_string()
    } else if succeeded {
        "App Store 软件更新完成".to_string()
    } else {
        "App Store 软件更新失败，请确认已在 App Store 登录或查看上方日志".to_string()
    }
}

/// 解析可更新商店应用列表的文本输出。
pub(crate) fn parse_mas_outdated_output(stdout: &str) -> Vec<MasOutdatedEntry> {
    stdout.lines().filter_map(parse_mas_outdated_line).collect()
}

/// 解析单行商店可更新应用记录。
fn parse_mas_outdated_line(line: &str) -> Option<MasOutdatedEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let app_id = parts.next()?.parse::<u64>().ok()?;
    let rest = parts.next()?.trim();
    let open = rest.rfind('(')?;
    let close = rest.rfind(')')?;
    if close <= open {
        return None;
    }
    let name = rest[..open].trim().to_string();
    let (old_v, new_v) = rest[open + 1..close].split_once("->")?;
    Some(MasOutdatedEntry {
        app_id,
        name,
        installed_version: old_v.trim().to_string(),
        latest_version: new_v.trim().to_string(),
    })
}
