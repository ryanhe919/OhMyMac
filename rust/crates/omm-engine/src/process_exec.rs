//! 外部命令行环境配置、进程组控制与系统安装包执行。

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use omm_domain::{DomainError, OperationLogEvent};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::task::JoinHandle;

use crate::OhMyMacEngine;
use crate::askpass::{AskpassBridge, SudoAskpassCallback};

/// 异步操作实时日志回调类型。
pub(crate) type LogCallback = Arc<dyn Fn(OperationLogEvent) + Send + Sync>;

const HOMEBREW_PATH_PREFIXES: &[&str] =
    &["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"]; // 补充到子进程搜索路径的默认工具目录
const INSTALLER_BASE_PROGRESS: f64 = 0.68; // 系统安装包执行阶段起始进度
const INSTALLER_PROGRESS_SPAN: f64 = 0.30; // 系统安装包执行阶段进度跨度
const SIGINT_WAIT_MILLIS: u64 = 1200; // 中断信号发送后的主进程等待毫秒数
const SIGKILL_WAIT_MILLIS: u64 = 500; // 强杀信号发送后的主进程等待毫秒数
const SIGTERM_WAIT_MILLIS: u64 = 120; // 清理残留进程组前的等待毫秒数
const PKGUTIL_SIGNATURE_TIMEOUT_SECS: u64 = 10; // Rust 引擎边界复核安装包签名的超时秒数
const SUDO_INVALIDATE_TIMEOUT_SECS: u64 = 3; // 安装结束后清空 sudo 凭据缓存的超时秒数

impl OhMyMacEngine {
    /// 以管理员权限执行本地安装包并流式回传安装进度与日志。
    pub async fn run_pkg_installer_with_askpass<F>(
        &self,
        operation_id: String,
        pkg_path: PathBuf,
        on_log: F,
        askpass: Option<SudoAskpassCallback>,
    ) -> Result<bool, DomainError>
    where
        F: Fn(OperationLogEvent) + Send + Sync + 'static,
    {
        let canonical_pkg = validate_pkg_path(&pkg_path)?;
        let Some(handler) = askpass else {
            return Err(DomainError::InvalidArgument(
                "以管理员权限运行系统安装包时必须提供显式授权回调".to_string(),
            ));
        };
        verify_pkg_signature_at_engine_boundary(&canonical_pkg).await?;

        let on_log: LogCallback = Arc::new(on_log);
        let cancel_signal = self.register_cancellation(&operation_id);
        let askpass_bridge = AskpassBridge::start(
            operation_id.clone(),
            handler,
            Arc::clone(&on_log),
            Arc::clone(&cancel_signal),
        )
        .inspect_err(|_| self.cleanup_cancellation(&operation_id))?;

        emit_status_log(
            &on_log,
            &operation_id,
            format!(
                "$ sudo -k -A /usr/sbin/installer -verboseR -pkg '{}' -target /",
                canonical_pkg.to_string_lossy()
            ),
            Some(INSTALLER_BASE_PROGRESS),
        );

        let cmd = build_pkg_installer_command(&canonical_pkg, Some(&askpass_bridge));
        let succeeded = self
            .run_installer_command_flow(operation_id, cmd, on_log, cancel_signal, true)
            .await?;
        drop(askpass_bridge);
        invalidate_sudo_timestamp().await;
        Ok(succeeded)
    }

    /// 启动安装器子进程、流式解析百分比进度并在取消时回收整个进程组。
    pub(crate) async fn run_installer_command_flow(
        &self,
        operation_id: String,
        mut cmd: Command,
        on_log: LogCallback,
        cancel_signal: Arc<crate::cancellation::CancellationSignal>,
        invalidate_cache_on_success: bool,
    ) -> Result<bool, DomainError> {
        let mut child = cmd.spawn().map_err(|err| {
            self.cleanup_cancellation(&operation_id);
            DomainError::ProviderFailure {
                provider: "installer".to_string(),
                message: format!("无法启动系统安装器: {err}"),
            }
        })?;

        let child_pid = child.id();
        let out_task = spawn_line_reader(
            child.stdout.take(),
            operation_id.clone(),
            "stdout",
            Arc::clone(&on_log),
            parse_installer_progress,
        );
        let err_task = spawn_line_reader(
            child.stderr.take(),
            operation_id.clone(),
            "stderr",
            Arc::clone(&on_log),
            parse_installer_progress,
        );

        let (succeeded, cancelled, root_kill_denied) = tokio::select! {
            status = child.wait() => (status.map(|s| s.success()).unwrap_or(false), false, false),
            _ = cancel_signal.cancelled() => {
                let killed = terminate_process_group(&mut child, child_pid).await;
                (false, true, !killed)
            }
        };

        finish_pipe_tasks(cancelled, out_task, err_task).await;
        self.cleanup_cancellation(&operation_id);
        if succeeded && invalidate_cache_on_success {
            self.invalidate_outdated_software_cache();
        }

        let final_line = format_installer_final_message(succeeded, cancelled, root_kill_denied);
        emit_finished_log(&on_log, operation_id, final_line, succeeded);
        Ok(succeeded)
    }
}

/// 校验本地安装包路径为非符号链接常规文件、绝对路径、无目录穿越且扩展名合法。
pub(crate) fn validate_pkg_path(pkg_path: &Path) -> Result<PathBuf, DomainError> {
    if !pkg_path.is_absolute()
        || pkg_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::InvalidArgument(format!(
            "安装包路径必须为绝对路径且禁止包含 . 或 .. 目录穿越：{}",
            pkg_path.display()
        )));
    }
    let meta = fs::symlink_metadata(pkg_path).map_err(|_| {
        DomainError::InvalidArgument(format!("无效的安装包路径：{}", pkg_path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(DomainError::InvalidArgument(format!(
            "禁止以管理员权限执行符号链接安装包：{}",
            pkg_path.display()
        )));
    }
    let ext = pkg_path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !meta.is_file() || (ext != "pkg" && ext != "mpkg") {
        return Err(DomainError::InvalidArgument(format!(
            "无效的安装包路径：{}",
            pkg_path.display()
        )));
    }
    fs::canonicalize(pkg_path).map_err(|_| {
        DomainError::InvalidArgument(format!("无法规范化安装包路径：{}", pkg_path.display()))
    })
}

/// 在 Rust FFI 引擎边界独立调用 pkgutil 校验安装包的 Apple 开发者签名链。
async fn verify_pkg_signature_at_engine_boundary(pkg_path: &Path) -> Result<(), DomainError> {
    let mut cmd = Command::new("/usr/sbin/pkgutil");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .arg("--check-signature")
        .arg(pkg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(
        Duration::from_secs(PKGUTIL_SIGNATURE_TIMEOUT_SECS),
        cmd.output(),
    )
    .await
    .map_err(|_| DomainError::ProviderFailure {
        provider: "pkgutil".to_string(),
        message: "校验安装包签名超时".to_string(),
    })?
    .map_err(|err| DomainError::ProviderFailure {
        provider: "pkgutil".to_string(),
        message: format!("无法执行安装包签名校验: {err}"),
    })?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success()
        || !combined.contains("signed by a developer certificate issued by Apple for distribution")
    {
        return Err(DomainError::ProtectedPath {
            path: pkg_path.to_path_buf(),
            reason: "安装包未通过 Apple 开发者信任链签名校验，已拒绝特权安装".to_string(),
        });
    }
    Ok(())
}

/// 在特权安装完成后主动失效当前会话的 sudo 时间戳缓存以防凭据残余复用。
async fn invalidate_sudo_timestamp() {
    let mut cmd = Command::new("/usr/bin/sudo");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .arg("-k")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let _ = tokio::time::timeout(
        Duration::from_secs(SUDO_INVALIDATE_TIMEOUT_SECS),
        cmd.status(),
    )
    .await;
}

/// 构造带授权环境与进程组隔离的系统安装器命令。
pub(crate) fn build_pkg_installer_command(
    pkg_path: &Path,
    askpass_bridge: Option<&AskpassBridge>,
) -> Command {
    let mut cmd = Command::new("/usr/bin/sudo");
    cmd.env_remove("SUDO_ASKPASS")
        .arg("-k")
        .arg("-A")
        .arg("/usr/sbin/installer")
        .arg("-verboseR")
        .arg("-pkg")
        .arg(pkg_path)
        .arg("-target")
        .arg("/")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(bridge) = askpass_bridge {
        cmd.env("SUDO_ASKPASS", bridge.script_path());
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    cmd
}

/// 根据安装器终止原因生成最终状态文案。
pub(crate) fn format_installer_final_message(
    succeeded: bool,
    cancelled: bool,
    root_kill_denied: bool,
) -> String {
    if cancelled && root_kill_denied {
        "系统安装器已进入特权安装阶段（无法从普通用户强行中止），请在完成或退出后刷新检查版本"
            .to_string()
    } else if cancelled {
        "安装已由用户取消".to_string()
    } else if succeeded {
        "系统安装包更新完成".to_string()
    } else {
        "系统安装包更新失败，请查看上方日志".to_string()
    }
}

/// 发送进行中的状态日志事件。
pub(crate) fn emit_status_log(
    on_log: &LogCallback,
    operation_id: &str,
    line: String,
    progress: Option<f64>,
) {
    on_log(OperationLogEvent {
        operation_id: operation_id.to_string(),
        stream: "status".to_string(),
        line,
        progress,
        is_finished: false,
        succeeded: None,
    });
}

/// 发送任务结束时的最终状态日志事件。
pub(crate) fn emit_finished_log(
    on_log: &LogCallback,
    operation_id: String,
    line: String,
    succeeded: bool,
) {
    on_log(OperationLogEvent {
        operation_id,
        stream: "status".to_string(),
        line,
        progress: Some(if succeeded { 1.0 } else { 0.0 }),
        is_finished: true,
        succeeded: Some(succeeded),
    });
}

/// 启动子进程输出管道的逐行读取与日志转发任务。
pub(crate) fn spawn_line_reader<R, P>(
    pipe: Option<R>,
    operation_id: String,
    stream: &'static str,
    on_log: LogCallback,
    progress_fn: P,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    P: Fn(&str) -> Option<f64> + Send + 'static,
{
    tokio::spawn(async move {
        let Some(reader_pipe) = pipe else {
            return;
        };
        let mut lines = BufReader::new(reader_pipe).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let progress = progress_fn(&line);
            on_log(OperationLogEvent {
                operation_id: operation_id.clone(),
                stream: stream.to_string(),
                line,
                progress,
                is_finished: false,
                succeeded: None,
            });
        }
    })
}

/// 按是否取消收尾标准输出与标准错误读取任务。
pub(crate) async fn finish_pipe_tasks(
    cancelled: bool,
    out_task: JoinHandle<()>,
    err_task: JoinHandle<()>,
) {
    if cancelled {
        out_task.abort();
        err_task.abort();
    } else {
        let _ = out_task.await;
        let _ = err_task.await;
    }
}

/// 从系统安装器输出行中提取映射后的总体进度值。
pub(crate) fn parse_installer_progress(line: &str) -> Option<f64> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("installer:%")
        && let Ok(pct) = rest.trim().parse::<f64>()
    {
        let clamped = (pct / 100.0).clamp(0.0, 1.0);
        return Some(INSTALLER_BASE_PROGRESS + INSTALLER_PROGRESS_SPAN * clamped);
    }
    None
}

/// 为包管理子进程补齐非交互运行所需的环境变量与搜索路径。
pub(crate) fn apply_homebrew_env(cmd: &mut Command) {
    cmd.env("HOMEBREW_NO_AUTO_UPDATE", "1");
    cmd.env("HOMEBREW_NO_ENV_HINTS", "1");
    cmd.env("HOMEBREW_CURL_RETRIES", "3");

    let existing_path = std::env::var("PATH").unwrap_or_default();
    let mut parts: Vec<&str> = Vec::new();
    for prefix in HOMEBREW_PATH_PREFIXES {
        if !existing_path.split(':').any(|p| p == *prefix) {
            parts.push(prefix);
        }
    }
    if !existing_path.is_empty() {
        parts.push(&existing_path);
    }
    if !parts.is_empty() {
        cmd.env("PATH", parts.join(":"));
    }
}

/// 解析当前环境下生效的 Homebrew 下载缓存根目录。
pub(crate) fn resolve_homebrew_cache_dir() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os("HOMEBREW_CACHE")
        && !custom.is_empty()
    {
        return Some(PathBuf::from(custom));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Caches/Homebrew"))
}

/// 终止指定子进程及其所属进程组中的全部衍生进程。
pub(crate) async fn terminate_process_group(
    child: &mut tokio::process::Child,
    child_pid: Option<u32>,
) -> bool {
    #[cfg(unix)]
    if let Some(pid) = child_pid {
        return terminate_unix_process_group(child, pid).await;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
    true
}

/// 在 Unix 平台上分阶段向子进程组发送终止信号并回收进程。
#[cfg(unix)]
async fn terminate_unix_process_group(child: &mut tokio::process::Child, pid: u32) -> bool {
    let pgid = -(pid as libc::pid_t);
    if !send_signal_checking_perm(pgid, libc::SIGINT) {
        return false;
    }
    let leader_exited =
        tokio::time::timeout(Duration::from_millis(SIGINT_WAIT_MILLIS), child.wait())
            .await
            .is_ok();
    if !leader_exited {
        if !send_signal_checking_perm(pgid, libc::SIGKILL) {
            return false;
        }
        let _ =
            tokio::time::timeout(Duration::from_millis(SIGKILL_WAIT_MILLIS), child.wait()).await;
    }
    cleanup_remaining_process_group(pgid).await;
    true
}

/// 向目标进程组发送信号并反馈是否因权限不足被拒绝。
#[cfg(unix)]
fn send_signal_checking_perm(pgid: libc::pid_t, signal: libc::c_int) -> bool {
    let rc = unsafe { libc::kill(pgid, signal) };
    if rc != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EPERM {
            return false;
        }
    }
    true
}

/// 清理主进程退出后仍存活的同组子进程。
#[cfg(unix)]
async fn cleanup_remaining_process_group(pgid: libc::pid_t) {
    if unsafe { libc::kill(pgid, 0) } != 0 {
        return;
    }
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }
    tokio::time::sleep(Duration::from_millis(SIGTERM_WAIT_MILLIS)).await;
    if unsafe { libc::kill(pgid, 0) } == 0 {
        unsafe {
            libc::kill(pgid, libc::SIGKILL);
        }
    }
}
