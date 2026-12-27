//! 提供零 Shell 拼接、有界超时、实时双向管道流式日志与取消强杀回收的外部命令执行器。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use omm_domain::{MaintenanceLogEvent, MaintenanceTaskId};
use omm_scanner::now_epoch_secs;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

const MAX_CAPTURED_LOG_LINES: usize = 200; // 单任务结果回执中最多保留的日志行数上限
const POST_EXIT_DRAIN_MS: u64 = 250; // 子进程退出后等待管道余量排空的最大毫秒数
const SUDO_BIN: &str = "/usr/bin/sudo"; // macOS 管理员提权命令固定绝对路径
const MAX_ASKPASS_WAIT_SECS: u64 = 300; // 等待用户完成管理员密码授权的最长宽限秒数
const ASKPASS_POLL_MS: u64 = 50; // 等待用户授权期间刷新超时截止时间的轮询间隔毫秒数

const PRIVILEGE_ERROR_MARKERS: &[&str] = &[
    // 识别系统命令因缺少管理员权限或提权失败的关键错误特征
    "operation not permitted",
    "permission denied",
    "requires root",
    "must be run as root",
    "must be root",
    "try as root",
    "super-user",
    "unable to purge",
    "not privileged",
    "requires administrator",
    "not authorized",
    "authorization",
    "no matching processes belonging to you",
    "no password was provided",
    "a password is required",
    "incorrect password attempts",
    "not in the sudoers",
    "eperm",
];

const SUDO_AUTH_CANCELLED_MARKERS: &[&str] = &[
    // 识别用户主动取消或未提供 sudo 管理员密码授权的错误特征
    "no password was provided",
    "a password is required",
];

/// 封装系统维护命令执行期间可选的管理员提权辅助脚本与等待授权超时暂停状态。
#[derive(Clone, Default)]
pub struct MaintenanceElevationContext {
    /// 由引擎为本次批量维护生成的临时 SUDO_ASKPASS 脚本路径。
    pub askpass_script: Option<PathBuf>,
    /// 指示当前是否正在等待用户于密码弹窗完成授权以暂停命令超时计时。
    pub awaiting_askpass: Option<Arc<AtomicBool>>,
    /// 可选自定义 sudo 可执行文件路径（默认 /usr/bin/sudo，供单元测试注入）。
    pub sudo_bin: Option<PathBuf>,
}

impl MaintenanceElevationContext {
    /// 返回当前上下文是否已启用管理员提权辅助脚本。
    pub fn is_enabled(&self) -> bool {
        self.askpass_script.is_some()
    }

    /// 返回实际用于执行管理员提权的 sudo 二进制路径。
    pub fn sudo_program(&self) -> &Path {
        self.sudo_bin
            .as_deref()
            .unwrap_or_else(|| Path::new(SUDO_BIN))
    }
}

/// 聚合子进程运行期取消令牌与等待管理员密码输入宽限标记。
struct PipeRunGuard<'a> {
    cancel: &'a MaintenanceCancelToken,
    awaiting_askpass: Option<&'a AtomicBool>,
}

/// 跨异步任务共享的维护操作取消信号状态。
struct CancelState {
    cancelled: AtomicBool,
    notify: Notify,
}

/// 控制单次批量维护任务及其外部子进程提前中止的可克隆取消令牌。
#[derive(Clone)]
pub struct MaintenanceCancelToken {
    state: Arc<CancelState>,
}

impl Default for MaintenanceCancelToken {
    /// 创建初始未触发取消状态的默认取消令牌。
    fn default() -> Self {
        Self::new()
    }
}

impl MaintenanceCancelToken {
    /// 创建新的未取消维护任务令牌实例。
    pub fn new() -> Self {
        Self {
            state: Arc::new(CancelState {
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }

    /// 触发取消标记并立即唤醒全部正在等待的任务与子进程执行器。
    pub fn cancel(&self) {
        self.state.cancelled.store(true, Ordering::SeqCst);
        self.state.notify.notify_waiters();
    }

    /// 查询当前令牌是否已被触发取消。
    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::SeqCst)
    }

    /// 异步挂起直至当前取消令牌被触发。
    pub async fn cancelled(&self) {
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// 描述一次无 Shell 外部命令流式执行的完整调用规格。
pub struct CommandSpec<'a> {
    /// 待执行二进制文件的绝对路径。
    pub program: &'a Path,
    /// 直接传递给操作系统的参数数组（严禁经由 Shell 展开）。
    pub args: &'a [&'a str],
    /// 单次子进程执行允许的最长持续时间。
    pub timeout: Duration,
    /// 关联的批量维护操作编号。
    pub operation_id: &'a str,
    /// 关联的维护任务枚举标识。
    pub task_id: MaintenanceTaskId,
}

/// 封装外部命令流式执行结束后的退出状态、超时取消标记与输出采集结果。
#[derive(Debug, Default)]
pub struct CommandRunOutcome {
    /// 子进程退出码（正常退出时有值）。
    pub exit_code: Option<i32>,
    /// 子进程是否以零退出码顺利完成。
    pub succeeded: bool,
    /// 子进程是否因超过时限被强制终止并回收。
    pub timed_out: bool,
    /// 子进程是否因收到取消令牌被强制终止并回收。
    pub cancelled: bool,
    /// 采集保留的标准输出行列表。
    pub stdout_lines: Vec<String>,
    /// 采集保留的标准错误行列表。
    pub stderr_lines: Vec<String>,
    /// 启动子进程失败时的错误描述。
    pub spawn_error: Option<String>,
}

impl CommandRunOutcome {
    /// 合并标准错误与标准输出中首段有效文本作为诊断详情。
    pub fn combined_detail(&self) -> String {
        if let Some(ref err) = self.spawn_error {
            return err.clone();
        }
        let stderr = self.stderr_lines.join("\n");
        if !stderr.trim().is_empty() {
            return stderr;
        }
        self.stdout_lines.join("\n")
    }
}

/// 实时构造并向回调推送一条系统维护日志事件，同时写入结果回执缓存。
pub fn emit_log<F>(
    operation_id: &str,
    task_id: MaintenanceTaskId,
    stream: &str,
    line: impl Into<String>,
    logs: &mut Vec<String>,
    on_log: &F,
) where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let text = line.into();
    if logs.len() < MAX_CAPTURED_LOG_LINES {
        logs.push(text.clone());
    }
    on_log(MaintenanceLogEvent {
        operation_id: operation_id.to_string(),
        task_id,
        stream: stream.to_string(),
        line: text,
        timestamp_epoch_secs: now_epoch_secs(),
    });
}

/// 判断子进程错误文本是否表明缺少管理员权限或需提权执行。
pub fn is_privilege_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    PRIVILEGE_ERROR_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// 判断子进程错误文本是否表明用户取消或未提供 sudo 管理员授权密码。
pub fn is_sudo_auth_cancelled(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SUDO_AUTH_CANCELLED_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// 以参数数组直调方式异步执行外部命令，实时排空双管道并在超时或取消时强杀回收进程。
pub async fn run_streaming_command<F>(
    spec: &CommandSpec<'_>,
    cancel: &MaintenanceCancelToken,
    logs: &mut Vec<String>,
    on_log: &F,
) -> CommandRunOutcome
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let mut cmd = Command::new(spec.program);
    cmd.args(spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let guard = PipeRunGuard {
        cancel,
        awaiting_askpass: None,
    };
    spawn_and_drive_command(cmd, spec, &guard, logs, on_log).await
}

/// 按可选提权上下文以零 Shell 方式执行外部命令，启用提权时通过 sudo -k -A 挂载 askpass 脚本。
pub async fn run_elevated_streaming_command<F>(
    spec: &CommandSpec<'_>,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    logs: &mut Vec<String>,
    on_log: &F,
) -> CommandRunOutcome
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let Some(script_path) = elevation.askpass_script.as_deref() else {
        return run_streaming_command(spec, cancel, logs, on_log).await;
    };

    let mut cmd = Command::new(elevation.sudo_program());
    cmd.arg("-k")
        .arg("-A")
        .arg("--")
        .arg(spec.program)
        .args(spec.args)
        .env("SUDO_ASKPASS", script_path)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let guard = PipeRunGuard {
        cancel,
        awaiting_askpass: elevation.awaiting_askpass.as_deref(),
    };
    spawn_and_drive_command(cmd, spec, &guard, logs, on_log).await
}

/// 启动预配置外部命令并驱动双向管道读取、超时宽限、取消强杀与协程回收。
async fn spawn_and_drive_command<F>(
    mut cmd: Command,
    spec: &CommandSpec<'_>,
    guard: &PipeRunGuard<'_>,
    logs: &mut Vec<String>,
    on_log: &F,
) -> CommandRunOutcome
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    if guard.cancel.is_cancelled() {
        return CommandRunOutcome {
            cancelled: true,
            ..CommandRunOutcome::default()
        };
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let msg = format!("无法启动 {}：{err}", spec.program.display());
            emit_log(
                spec.operation_id,
                spec.task_id,
                "stderr",
                &msg,
                logs,
                on_log,
            );
            return CommandRunOutcome {
                spawn_error: Some(msg),
                ..CommandRunOutcome::default()
            };
        }
    };

    let (tx, rx) = mpsc::unbounded_channel::<(&'static str, String)>();
    let out_task = child
        .stdout
        .take()
        .map(|pipe| spawn_pipe_reader(pipe, "stdout", tx.clone()));
    let err_task = child
        .stderr
        .take()
        .map(|pipe| spawn_pipe_reader(pipe, "stderr", tx.clone()));
    drop(tx);

    let mut outcome = drive_child_with_pipes(&mut child, rx, spec, guard, logs, on_log).await;
    finish_reader_tasks(&mut outcome, out_task, err_task).await;
    outcome
}

/// 在主协程内并行监控子进程退出、流式日志通道、等待授权期间的超时宽限与取消信号。
async fn drive_child_with_pipes<F>(
    child: &mut tokio::process::Child,
    mut rx: mpsc::UnboundedReceiver<(&'static str, String)>,
    spec: &CommandSpec<'_>,
    guard: &PipeRunGuard<'_>,
    logs: &mut Vec<String>,
    on_log: &F,
) -> CommandRunOutcome
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let mut outcome = CommandRunOutcome::default();
    let started_at = Instant::now();
    let mut deadline = started_at + spec.timeout;
    let mut was_awaiting = false;
    let mut exited = false;
    let mut pipes_closed = false;

    while !exited || !pipes_closed {
        let is_awaiting = !exited && should_extend_for_askpass(guard, started_at);
        if is_awaiting || was_awaiting {
            deadline = Instant::now() + spec.timeout;
        }
        was_awaiting = is_awaiting;
        let active_deadline = if exited {
            deadline.min(Instant::now() + Duration::from_millis(POST_EXIT_DRAIN_MS))
        } else if is_awaiting {
            Instant::now() + Duration::from_millis(ASKPASS_POLL_MS).min(spec.timeout)
        } else {
            deadline
        };

        tokio::select! {
            biased;
            _ = guard.cancel.cancelled(), if !exited => {
                outcome.cancelled = true;
                let _ = child.kill().await;
                break;
            }
            _ = sleep_until(active_deadline) => {
                if !exited && should_extend_for_askpass(guard, started_at) {
                    deadline = Instant::now() + spec.timeout;
                    was_awaiting = true;
                    continue;
                }
                if !exited && was_awaiting {
                    deadline = Instant::now() + spec.timeout;
                    was_awaiting = false;
                    continue;
                }
                if !exited && Instant::now() < deadline {
                    continue;
                }
                if !exited {
                    outcome.timed_out = true;
                    let _ = child.kill().await;
                }
                break;
            }
            msg = rx.recv(), if !pipes_closed => {
                match msg {
                    Some((stream, line)) => {
                        record_stream_line(&mut outcome, stream, &line);
                        emit_log(spec.operation_id, spec.task_id, stream, line, logs, on_log);
                    }
                    None => pipes_closed = true,
                }
            }
            status_res = child.wait(), if !exited => {
                exited = true;
                match status_res {
                    Ok(status) => {
                        outcome.exit_code = status.code();
                        outcome.succeeded = status.success();
                    }
                    Err(err) => {
                        outcome.spawn_error = Some(format!("等待子进程退出失败：{err}"));
                    }
                }
            }
        }
    }

    outcome
}

/// 判断子进程是否正等待用户于授权弹窗输入密码且仍处于最长等待宽限窗口内。
fn should_extend_for_askpass(guard: &PipeRunGuard<'_>, started_at: Instant) -> bool {
    guard
        .awaiting_askpass
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
        && started_at.elapsed() < Duration::from_secs(MAX_ASKPASS_WAIT_SECS)
}

/// 将单行流式子进程输出按流类型记录至有界输出缓存。
fn record_stream_line(outcome: &mut CommandRunOutcome, stream: &str, line: &str) {
    let target = if stream == "stderr" {
        &mut outcome.stderr_lines
    } else {
        &mut outcome.stdout_lines
    };
    if target.len() < MAX_CAPTURED_LOG_LINES {
        target.push(line.to_string());
    }
}

/// 启动按换行切分并兼容非 UTF-8 字节序列的异步管道读取任务。
fn spawn_pipe_reader<R>(
    pipe: R,
    stream: &'static str,
    tx: mpsc::UnboundedSender<(&'static str, String)>,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut reader = BufReader::new(pipe);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let text = String::from_utf8_lossy(&buf)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    if !text.is_empty() && tx.send((stream, text)).is_err() {
                        break;
                    }
                }
            }
        }
    })
}

/// 在子进程终止或超时取消后及时回收或中止管道读取任务以防协程泄漏。
async fn finish_reader_tasks(
    outcome: &mut CommandRunOutcome,
    out_task: Option<JoinHandle<()>>,
    err_task: Option<JoinHandle<()>>,
) {
    let force_abort = outcome.timed_out || outcome.cancelled;
    for handle in [out_task, err_task].into_iter().flatten() {
        if force_abort {
            handle.abort();
        } else {
            let mut handle = handle;
            if tokio::time::timeout(Duration::from_millis(POST_EXIT_DRAIN_MS), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }
}
