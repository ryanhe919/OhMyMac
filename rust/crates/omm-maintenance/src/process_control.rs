//! 带实时身份二次核验与不可绕过系统保护护栏的进程优雅退出及强制终止控制器。

use std::path::PathBuf;

use omm_domain::{DomainError, ProcessActionResult, ProcessSignalKind};

use crate::process_guard::{SelfProcessContext, validate_terminable_process_with_context};
use crate::process_monitor::lookup_live_process_async;

/// 实时复验目标 PID 身份与系统保护护栏后向其发送优雅退出或强制终止信号。
pub async fn terminate_process(
    pid: u32,
    signal: ProcessSignalKind,
) -> Result<ProcessActionResult, DomainError> {
    let ctx = SelfProcessContext::current();
    precheck_static_pid(pid, ctx.current_pid)?;

    let live_sample = lookup_live_process_async(pid)
        .await?
        .ok_or_else(|| DomainError::InvalidArgument(format!("进程 PID {pid} 不存在或已退出")))?;

    validate_terminable_process_with_context(&live_sample, &ctx)?;
    deliver_unix_signal(pid, &live_sample.name, signal)
}

/// 在发起实时查询与发送信号前先静态拦截 PID 0、PID 1、自身 PID 与非法范围编号。
fn precheck_static_pid(pid: u32, current_pid: u32) -> Result<(), DomainError> {
    if pid == 0 {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from("pid:0"),
            reason: "系统内核进程 kernel_task (PID 0) 不可终止".to_string(),
        });
    }
    if pid == 1 {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from("pid:1"),
            reason: "系统核心初始化进程 launchd (PID 1) 不可终止".to_string(),
        });
    }
    if pid == current_pid {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(format!("pid:{pid}")),
            reason: "OhMyMac 自身进程不可终止".to_string(),
        });
    }
    if pid > i32::MAX as u32 {
        return Err(DomainError::InvalidArgument(format!(
            "无效的进程编号：{pid}"
        )));
    }
    Ok(())
}

/// 在 Unix 平台上向已通过护栏复验的进程发送 SIGTERM 或 SIGKILL 信号并返回结构化回执。
#[cfg(unix)]
fn deliver_unix_signal(
    pid: u32,
    process_name: &str,
    signal: ProcessSignalKind,
) -> Result<ProcessActionResult, DomainError> {
    let (raw_sig, action_label) = match signal {
        ProcessSignalKind::GracefulTerminate => (libc::SIGTERM, "已发送优雅退出信号 (SIGTERM)"),
        ProcessSignalKind::ForceKill => (libc::SIGKILL, "已发送强制终止信号 (SIGKILL)"),
    };

    let rc = unsafe { libc::kill(pid as libc::pid_t, raw_sig) };
    if rc == 0 {
        return Ok(ProcessActionResult {
            pid,
            process_name: process_name.to_string(),
            succeeded: true,
            message: format!("{action_label} 至 {process_name} (PID {pid})"),
        });
    }

    let err = std::io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if errno == libc::ESRCH {
        return Ok(ProcessActionResult {
            pid,
            process_name: process_name.to_string(),
            succeeded: true,
            message: format!("进程 {process_name} (PID {pid}) 已提前退出"),
        });
    }
    if errno == libc::EPERM {
        return Ok(ProcessActionResult {
            pid,
            process_name: process_name.to_string(),
            succeeded: false,
            message: format!("权限不足，无法终止进程 {process_name} (PID {pid})"),
        });
    }

    Ok(ProcessActionResult {
        pid,
        process_name: process_name.to_string(),
        succeeded: false,
        message: format!("终止进程 {process_name} (PID {pid}) 失败：{err}"),
    })
}

/// 在非 Unix 平台上返回不支持进程信号控制的失败回执。
#[cfg(not(unix))]
fn deliver_unix_signal(
    pid: u32,
    process_name: &str,
    _signal: ProcessSignalKind,
) -> Result<ProcessActionResult, DomainError> {
    Ok(ProcessActionResult {
        pid,
        process_name: process_name.to_string(),
        succeeded: false,
        message: "当前操作系统不支持 Unix 进程信号控制".to_string(),
    })
}
