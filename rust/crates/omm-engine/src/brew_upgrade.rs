//! Homebrew 升级、纳管与安装命令编排。

use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use omm_domain::{DomainError, OperationLogEvent};
use omm_providers::HomebrewProvider;
use tokio::process::Command;

use crate::OhMyMacEngine;
use crate::askpass::{AskpassBridge, SudoAskpassCallback};
use crate::brew_progress::{BrewProgressTracker, DownloadMonitorConfig, spawn_download_monitor};
use crate::process_exec::{
    LogCallback, apply_homebrew_env, emit_finished_log, emit_status_log, finish_pipe_tasks,
    resolve_homebrew_cache_dir, spawn_line_reader, terminate_process_group,
};

const DEFAULT_MONITOR_INTERVAL_MS: u64 = 1200; // 下载进度监控轮询间隔毫秒数
const INITIAL_BREW_PROGRESS: f64 = 0.05; // 任务启动时的初始进度值

/// Homebrew Cask 纳管安装请求参数。
#[derive(Debug, Clone)]
pub struct BrewAdoptCaskRequest {
    pub operation_id: String,
    pub token: String,
    pub appdir: Option<PathBuf>,
    pub force_overwrite: bool,
}

/// Homebrew 软件包安装请求参数。
#[derive(Debug, Clone)]
pub struct BrewInstallRequest {
    pub operation_id: String,
    pub token: String,
    pub is_cask: bool,
    pub appdir: Option<PathBuf>,
}

/// 区分升级、纳管与新安装的内部包管理命令模式。
pub(crate) enum BrewCommandMode {
    Upgrade {
        is_cask: bool,
    },
    AdoptCask {
        appdir: Option<PathBuf>,
        force_overwrite: bool,
    },
    Install {
        is_cask: bool,
        appdir: Option<PathBuf>,
    },
}

/// 聚合单次 Homebrew 流式命令执行所需的运行配置。
pub(crate) struct BrewCommandConfig {
    pub(crate) operation_id: String,
    pub(crate) mode: BrewCommandMode,
    pub(crate) tokens: Vec<String>,
    pub(crate) brew_bin: PathBuf,
    pub(crate) cache_dir: Option<PathBuf>,
    pub(crate) monitor_interval: Duration,
}

impl OhMyMacEngine {
    /// 执行无管理员密码回调的 Homebrew 软件包升级任务。
    pub async fn run_brew_upgrade<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        self.run_brew_upgrade_with_askpass(operation_id, tokens, is_cask, on_log, None)
            .await
    }

    /// 执行支持管理员授权与实时进度监控的 Homebrew 升级任务。
    pub async fn run_brew_upgrade_with_askpass<F>(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let brew_bin = require_brew_binary()?;
        let config = BrewCommandConfig {
            operation_id,
            mode: BrewCommandMode::Upgrade { is_cask },
            tokens,
            brew_bin,
            cache_dir: resolve_homebrew_cache_dir(),
            monitor_interval: Duration::from_millis(DEFAULT_MONITOR_INTERVAL_MS),
        };
        let succeeded = self
            .run_brew_command_with_config(config, askpass, on_log)
            .await?;
        if succeeded {
            self.invalidate_outdated_software_cache();
        }
        Ok(succeeded)
    }

    /// 将已有独立应用纳管为 Homebrew Cask 并可选执行覆盖更新。
    pub async fn run_brew_adopt_cask_with_askpass<F>(
        &self,
        request: BrewAdoptCaskRequest,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let brew_bin = require_brew_binary()?;
        if let Some(ref dir) = request.appdir {
            validate_brew_appdir(dir)?;
        }
        let config = BrewCommandConfig {
            operation_id: request.operation_id,
            mode: BrewCommandMode::AdoptCask {
                appdir: request.appdir,
                force_overwrite: request.force_overwrite,
            },
            tokens: vec![request.token],
            brew_bin,
            cache_dir: resolve_homebrew_cache_dir(),
            monitor_interval: Duration::from_millis(DEFAULT_MONITOR_INTERVAL_MS),
        };
        let succeeded = self
            .run_brew_command_with_config(config, askpass, on_log)
            .await?;
        if succeeded {
            self.invalidate_outdated_software_cache();
        }
        Ok(succeeded)
    }

    /// 安装指定的 Homebrew Formula 或 Cask 软件包。
    pub async fn run_brew_install_with_askpass<F>(
        &self,
        request: BrewInstallRequest,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let brew_bin = require_brew_binary()?;
        if let Some(ref dir) = request.appdir {
            validate_brew_appdir(dir)?;
        }
        let config = BrewCommandConfig {
            operation_id: request.operation_id,
            mode: BrewCommandMode::Install {
                is_cask: request.is_cask,
                appdir: request.appdir,
            },
            tokens: vec![request.token],
            brew_bin,
            cache_dir: resolve_homebrew_cache_dir(),
            monitor_interval: Duration::from_millis(DEFAULT_MONITOR_INTERVAL_MS),
        };
        let succeeded = self
            .run_brew_command_with_config(config, askpass, on_log)
            .await?;
        if succeeded {
            self.invalidate_outdated_software_cache();
        }
        Ok(succeeded)
    }

    /// 按给定运行配置执行流式 Homebrew 命令并管理取消与下载监控。
    pub(crate) async fn run_brew_command_with_config<F>(
        &self,
        config: BrewCommandConfig,
        askpass: Option<SudoAskpassCallback>,
        on_log: F,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        validate_brew_tokens(&config.tokens)?;

        let on_log: LogCallback = Arc::new(on_log);
        let cancel_signal = self.register_cancellation(&config.operation_id);
        let askpass_bridge = match askpass {
            Some(handler) => Some(
                AskpassBridge::start(
                    config.operation_id.clone(),
                    handler,
                    Arc::clone(&on_log),
                    Arc::clone(&cancel_signal),
                )
                .inspect_err(|_| self.cleanup_cancellation(&config.operation_id))?,
            ),
            None => None,
        };

        let args = build_brew_command_args(&config.mode, &config.tokens);
        emit_status_log(
            &on_log,
            &config.operation_id,
            format!("$ brew {}", args.join(" ")),
            Some(INITIAL_BREW_PROGRESS),
        );

        let mut cmd = build_brew_command(
            &config.brew_bin,
            &args,
            config.cache_dir.as_ref(),
            askpass_bridge.as_ref(),
        );
        let mut child = cmd.spawn().map_err(|err| {
            self.cleanup_cancellation(&config.operation_id);
            DomainError::ProviderFailure {
                provider: "homebrew".to_string(),
                message: format!("无法启动 brew upgrade: {err}"),
            }
        })?;

        let child_pid = child.id();
        let tracker = Arc::new(Mutex::new(BrewProgressTracker::new(config.tokens.len())));
        let tracker_out = Arc::clone(&tracker);
        let out_task = spawn_line_reader(
            child.stdout.take(),
            config.operation_id.clone(),
            "stdout",
            Arc::clone(&on_log),
            move |line| tracker_out.lock().ok().and_then(|mut t| t.on_line(line)),
        );
        let tracker_err = Arc::clone(&tracker);
        let err_task = spawn_line_reader(
            child.stderr.take(),
            config.operation_id.clone(),
            "stderr",
            Arc::clone(&on_log),
            move |line| tracker_err.lock().ok().and_then(|mut t| t.on_line(line)),
        );
        let monitor_task = spawn_download_monitor(DownloadMonitorConfig {
            operation_id: config.operation_id.clone(),
            cache_dir: config.cache_dir,
            monitor_interval: config.monitor_interval,
            tokens: config.tokens,
            tracker,
            on_log: Arc::clone(&on_log),
        });

        let (succeeded, cancelled) = tokio::select! {
            status = child.wait() => (status.map(|s| s.success()).unwrap_or(false), false),
            _ = cancel_signal.cancelled() => {
                let _ = terminate_process_group(&mut child, child_pid).await;
                (false, true)
            }
        };

        monitor_task.abort();
        finish_pipe_tasks(cancelled, out_task, err_task).await;
        drop(askpass_bridge);
        self.cleanup_cancellation(&config.operation_id);

        let final_line = format_brew_final_message(&config.mode, succeeded, cancelled);
        emit_finished_log(&on_log, config.operation_id, final_line, succeeded);
        Ok(succeeded)
    }
}

/// 获取可用的 Homebrew 可执行文件路径，缺失时返回错误。
fn require_brew_binary() -> Result<PathBuf, DomainError> {
    HomebrewProvider::find_brew_binary().ok_or_else(|| DomainError::ProviderFailure {
        provider: "homebrew".to_string(),
        message: "未检测到 Homebrew 可执行文件".to_string(),
    })
}

/// 校验待操作的 Homebrew 软件包标识符列表是否非空且全部合法。
pub(crate) fn validate_brew_tokens(tokens: &[String]) -> Result<(), DomainError> {
    if tokens.is_empty() {
        return Err(DomainError::InvalidArgument(
            "at least one brew token is required".to_string(),
        ));
    }
    for token in tokens {
        if !is_valid_brew_token(token) {
            return Err(DomainError::InvalidArgument(format!(
                "invalid brew token: {token}"
            )));
        }
    }
    Ok(())
}

/// 按命令模式与目标软件包列表组装 Homebrew 命令行参数。
pub(crate) fn build_brew_command_args(mode: &BrewCommandMode, tokens: &[String]) -> Vec<String> {
    let mut args = match mode {
        BrewCommandMode::Upgrade { is_cask } => {
            let mut v = vec!["upgrade".to_string()];
            if *is_cask {
                v.push("--cask".to_string());
            }
            v
        }
        BrewCommandMode::AdoptCask {
            appdir,
            force_overwrite,
        } => {
            let mut v = vec![
                "install".to_string(),
                "--cask".to_string(),
                if *force_overwrite {
                    "--force".to_string()
                } else {
                    "--adopt".to_string()
                },
            ];
            append_custom_appdir(&mut v, appdir.as_ref());
            v
        }
        BrewCommandMode::Install { is_cask, appdir } => {
            let mut v = vec!["install".to_string()];
            if *is_cask {
                v.push("--cask".to_string());
                append_custom_appdir(&mut v, appdir.as_ref());
            }
            v
        }
    };
    args.extend(tokens.iter().cloned());
    args
}

/// 在目标应用目录非默认目录时追加自定义安装目录参数。
fn append_custom_appdir(args: &mut Vec<String>, appdir: Option<&PathBuf>) {
    let Some(dir) = appdir else {
        return;
    };
    let normalized = dir.to_string_lossy();
    let trimmed = normalized.trim_end_matches('/');
    if !trimmed.is_empty() && trimmed != "/Applications" && dir.is_absolute() {
        args.push(format!("--appdir={trimmed}"));
    }
}

/// 构造带缓存目录、授权桥接与进程组隔离的 Homebrew 命令。
fn build_brew_command(
    brew_bin: &Path,
    args: &[String],
    cache_dir: Option<&PathBuf>,
    askpass_bridge: Option<&AskpassBridge>,
) -> Command {
    let mut cmd = Command::new(brew_bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    apply_homebrew_env(&mut cmd);
    if let Some(dir) = cache_dir {
        cmd.env("HOMEBREW_CACHE", dir);
    }
    if let Some(bridge) = askpass_bridge {
        cmd.env("SUDO_ASKPASS", bridge.script_path());
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    cmd
}

/// 根据命令模式与终止状态生成最终结果提示文案。
pub(crate) fn format_brew_final_message(
    mode: &BrewCommandMode,
    succeeded: bool,
    cancelled: bool,
) -> String {
    if cancelled {
        return "任务已由用户取消".to_string();
    }
    match (mode, succeeded) {
        (BrewCommandMode::AdoptCask { .. }, true) => "Homebrew Cask 纳管并更新完成".to_string(),
        (BrewCommandMode::Install { .. }, true) => "Homebrew 安装完成".to_string(),
        (BrewCommandMode::Upgrade { .. }, true) => "Homebrew 升级完成".to_string(),
        (BrewCommandMode::AdoptCask { .. }, false) => {
            "Homebrew Cask 纳管更新失败，请查看上方日志".to_string()
        }
        (BrewCommandMode::Install { .. }, false) => "Homebrew 安装失败，请查看上方日志".to_string(),
        (BrewCommandMode::Upgrade { .. }, false) => "Homebrew 升级失败，请查看上方日志".to_string(),
    }
}

/// 严格校验 Homebrew 软件包标识符以拦截路径穿越与本地脚本路径。
pub(crate) fn is_valid_brew_token(token: &str) -> bool {
    if token.is_empty()
        || token.starts_with('-')
        || token.starts_with('/')
        || token.starts_with('.')
        || token.contains("..")
        || token.to_ascii_lowercase().ends_with(".rb")
    {
        return false;
    }
    let segments: Vec<&str> = token.split('/').collect();
    if segments.len() != 1 && segments.len() != 3 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '+' | '-'))
    })
}

/// 校验自定义应用安装目录是否位于允许的应用程序根目录内。
pub(crate) fn validate_brew_appdir(dir: &Path) -> Result<(), DomainError> {
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::InvalidArgument(format!(
            "非法的 appdir 路径: {}",
            dir.display()
        )));
    }
    let normalized = dir.to_string_lossy().trim_end_matches('/').to_string();
    let mut allowed_roots = vec!["/Applications".to_string()];
    if let Some(home) = std::env::var_os("HOME") {
        let user_apps = PathBuf::from(home).join("Applications");
        allowed_roots.push(
            user_apps
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string(),
        );
    }
    let ok = allowed_roots.iter().any(|root| {
        normalized.eq_ignore_ascii_case(root)
            || normalized
                .to_ascii_lowercase()
                .starts_with(&format!("{}/", root.to_ascii_lowercase()))
    });
    if !ok {
        return Err(DomainError::ProtectedPath {
            path: dir.to_path_buf(),
            reason: "appdir 仅允许位于 /Applications 或 ~/Applications 下".to_string(),
        });
    }
    Ok(())
}
