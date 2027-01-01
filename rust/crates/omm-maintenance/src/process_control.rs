//! 带实时身份、祖先链与 PID 复用二次核验及不可绕过系统保护护栏的进程终止控制器。

use std::path::{Path, PathBuf};

use omm_domain::{DomainError, ProcessActionResult, ProcessSample, ProcessSignalKind};

use crate::process_guard::{
    SelfProcessContext, normalize_lower_path, validate_terminable_process_with_context,
};
use crate::process_monitor::lookup_live_process_with_context_async;

/// 实时复验目标 PID、祖先链、预期身份防复用与系统保护护栏后发送优雅退出或强制终止信号。
pub async fn terminate_process(
    pid: u32,
    signal: ProcessSignalKind,
    expected_name: Option<&str>,
    expected_executable_path: Option<&str>,
) -> Result<ProcessActionResult, DomainError> {
    let base_ctx = SelfProcessContext::current();
    precheck_static_pid(pid, &base_ctx)?;

    let (live_opt, enriched_ctx) = lookup_live_process_with_context_async(pid).await?;
    let live_sample = live_opt
        .ok_or_else(|| DomainError::InvalidArgument(format!("进程 PID {pid} 不存在或已退出")))?;

    validate_terminable_process_with_context(&live_sample, &enriched_ctx)?;
    verify_expected_identity(&live_sample, expected_name, expected_executable_path)?;
    deliver_unix_signal(pid, &live_sample.name, signal)
}

/// 核对实时进程名称与可执行路径是否与调用方快照一致以防 PID 复用误杀。
pub fn verify_expected_identity(
    live: &ProcessSample,
    expected_name: Option<&str>,
    expected_executable_path: Option<&str>,
) -> Result<(), DomainError> {
    if let Some(exp_exe) = expected_executable_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expected_norm = normalize_lower_path(Path::new(exp_exe));
        let live_norm = live
            .executable_path
            .as_deref()
            .map(|p| normalize_lower_path(Path::new(p)));
        if live_norm.as_deref() != Some(expected_norm.as_str()) {
            return Err(DomainError::InvalidArgument(format!(
                "目标进程 PID {} 身份已变化（疑似 PID 复用，可执行路径不匹配），已安全中止",
                live.pid
            )));
        }
    }
    if let Some(exp_name) = expected_name.map(str::trim).filter(|s| !s.is_empty()) {
        let matches_name = live.name.eq_ignore_ascii_case(exp_name);
        let matches_leaf = live
            .executable_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name().and_then(|s| s.to_str()))
            .is_some_and(|leaf| leaf.eq_ignore_ascii_case(exp_name));
        let matches_bundle_stem = live
            .executable_path
            .as_deref()
            .and_then(|p| {
                Path::new(p).ancestors().find_map(|anc| {
                    anc.extension()
                        .and_then(|e| e.to_str())
                        .filter(|e| e.eq_ignore_ascii_case("app"))
                        .and_then(|_| anc.file_stem())
                        .and_then(|s| s.to_str())
                })
            })
            .is_some_and(|stem| stem.eq_ignore_ascii_case(exp_name));
        if !matches_name && !matches_leaf && !matches_bundle_stem {
            return Err(DomainError::InvalidArgument(format!(
                "目标进程 PID {} 身份已变化（疑似 PID 复用：预期 {}，当前 {}），已安全中止",
                live.pid, exp_name, live.name
            )));
        }
    }
    Ok(())
}

/// 在发起实时查询与发送信号前先静态拦截 PID 0、PID 1、自身 PID、父 PID 与越界编号。
fn precheck_static_pid(pid: u32, ctx: &SelfProcessContext) -> Result<(), DomainError> {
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
    if pid > i32::MAX as u32 {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(format!("pid:{pid}")),
            reason: format!("越界进程编号 PID {pid} 禁止发送信号"),
        });
    }
    if pid == ctx.current_pid || (ctx.parent_pid > 1 && pid == ctx.parent_pid) {
        return Err(DomainError::ProtectedPath {
            path: PathBuf::from(format!("pid:{pid}")),
            reason: "OhMyMac 自身或父进程不可终止".to_string(),
        });
    }
    Ok(())
}

/// 在 Unix 平台上向已通过护栏复验的进程发送 SIGTERM 或 SIGKILL 信号并返回结构化回执。
#[cfg(unix)]
pub(crate) fn deliver_unix_signal(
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
pub(crate) fn deliver_unix_signal(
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
