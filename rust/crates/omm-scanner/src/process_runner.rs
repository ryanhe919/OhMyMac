//! 提供带超时强杀、显式进程回收与双向管道排空的同步及异步外部命令安全执行封装。

use std::io::Read;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::time::timeout;

const POLL_SLEEP_MILLIS: u64 = 20; // 同步等待子进程退出的轮询间隔毫秒数

/// 在限定超时下同步运行子进程并并发排空标准输出与错误管道以防死锁。
pub fn run_command_output_sync(
    program: &Path,
    args: &[&str],
    limit: Duration,
) -> Result<Output, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("无法启动 {}：{err}", program.display()))?;

    let mut out_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "无法接管子进程标准输出管道".to_string())?;
    let mut err_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "无法接管子进程标准错误管道".to_string())?;

    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(POLL_SLEEP_MILLIS));
            }
            Ok(None) => {
                reap_sync_child(&mut child, out_reader, err_reader);
                return Err(format!("执行 {} 超时，已安全终止子进程", program.display()));
            }
            Err(err) => {
                reap_sync_child(&mut child, out_reader, err_reader);
                return Err(format!("等待 {} 退出状态失败：{err}", program.display()));
            }
        }
    };

    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// 在限定超时下异步运行子进程，并发排空双向管道并在超时后显式强杀且等待 waitpid 回收。
pub async fn run_command_output_async(
    program: &Path,
    args: &[&str],
    limit: Duration,
) -> Result<Output, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("无法启动 {}：{err}", program.display()))?;
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "无法接管子进程标准输出管道".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "无法接管子进程标准错误管道".to_string())?;

    let read_stdout = async {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    };
    let read_stderr = async {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        buf
    };

    let timed = timeout(limit, async {
        tokio::join!(child.wait(), read_stdout, read_stderr)
    })
    .await;

    match timed {
        Ok((Ok(status), stdout, stderr)) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        Ok((Err(err), _, _)) => {
            let _ = child.kill().await;
            Err(format!("等待 {} 退出失败：{err}", program.display()))
        }
        Err(_) => {
            let _ = child.kill().await;
            Err(format!(
                "执行 {} 超时，已安全终止并回收子进程",
                program.display()
            ))
        }
    }
}

/// 强制终止同步子进程并等待其退出且汇合管道读取线程以防僵尸进程与泄漏。
fn reap_sync_child(
    child: &mut std::process::Child,
    out_reader: std::thread::JoinHandle<Vec<u8>>,
    err_reader: std::thread::JoinHandle<Vec<u8>>,
) {
    let _ = child.kill();
    let _ = child.wait();
    let _ = out_reader.join();
    let _ = err_reader.join();
}
