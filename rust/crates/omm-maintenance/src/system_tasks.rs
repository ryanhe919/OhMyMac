//! 实现释放内存与刷新 DNS 缓存维护例程以及共享的结果回执构造工具。

use std::path::Path;
use std::time::{Duration, Instant};

use omm_domain::{
    MaintenanceLogEvent, MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus,
};

use crate::memory_disk::{
    MemorySnapshot, format_bytes_compact, format_memory_metric, read_host_memory_snapshot,
};
use crate::runner::{
    CommandRunOutcome, CommandSpec, MaintenanceCancelToken, MaintenanceElevationContext, emit_log,
    is_privilege_error, is_sudo_auth_cancelled, run_elevated_streaming_command,
    run_streaming_command,
};

const PURGE_BIN: &str = "/usr/sbin/purge"; // macOS 磁盘缓存内存清理工具绝对路径
const DSCACHEUTIL_BIN: &str = "/usr/bin/dscacheutil"; // macOS 目录服务缓存管理工具绝对路径
const KILLALL_BIN: &str = "/usr/bin/killall"; // macOS 进程信号发送工具绝对路径
const KILLALL_ELEVATED_ARGS: &[&str] = &["-u", "_mdnsresponder", "-HUP", "mDNSResponder"]; // 提权模式下限定向 _mdnsresponder 发送重载信号的参数列表
const PURGE_TIMEOUT: Duration = Duration::from_secs(30); // purge 内存释放超时上限
const DNS_STEP_TIMEOUT: Duration = Duration::from_secs(15); // DNS 刷新单步命令超时上限

/// 封装构造单项维护任务结果回执的共享状态参数。
pub(crate) struct TaskResultDraft {
    pub(crate) task_id: MaintenanceTaskId,
    pub(crate) status: MaintenanceTaskStatus,
    pub(crate) summary: String,
    pub(crate) detail: String,
    pub(crate) before_metric: Option<String>,
    pub(crate) after_metric: Option<String>,
    pub(crate) reclaimed_bytes: u64,
    pub(crate) requires_admin_elevation: bool,
}

/// 将草稿状态、计时起点与日志列表组装为标准维护任务结果回执。
pub(crate) fn finalize_result(
    draft: TaskResultDraft,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    MaintenanceTaskResult {
        task_id: draft.task_id,
        status: draft.status,
        summary: draft.summary,
        detail: draft.detail,
        before_metric: draft.before_metric,
        after_metric: draft.after_metric,
        reclaimed_bytes: draft.reclaimed_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        requires_admin_elevation: draft.requires_admin_elevation,
        logs,
    }
}

/// 封装刷新 DNS 缓存例程所需的两个系统命令路径及超时配置。
pub(crate) struct DnsCommandBins<'a> {
    pub(crate) dscacheutil: &'a Path,
    pub(crate) killall: &'a Path,
    pub(crate) timeout: Duration,
}

/// 采集前后内存统计并按可选提权上下文执行 /usr/sbin/purge，未授权时返回真实内存对比与提权指引。
pub async fn run_free_up_ram<F>(
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    run_free_up_ram_with_bin(
        Path::new(PURGE_BIN),
        PURGE_TIMEOUT,
        operation_id,
        elevation,
        cancel,
        on_log,
    )
    .await
}

/// 使用指定 purge 可执行文件路径与超时上限执行内存释放并采集前后对比回执。
pub(crate) async fn run_free_up_ram_with_bin<F>(
    purge_bin: &Path,
    timeout: Duration,
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let started = Instant::now();
    let mut logs = Vec::new();
    let task_id = MaintenanceTaskId::FreeUpRam;
    let before = read_host_memory_snapshot();
    let before_metric = Some(format_memory_metric(&before));
    emit_log(
        operation_id,
        task_id,
        "status",
        format!("执行前内存状态：{}", format_memory_metric(&before)),
        &mut logs,
        on_log,
    );

    if !cfg!(target_os = "macos") {
        let msg = "当前运行环境非 macOS，仅返回实时内存采样，跳过 /usr/sbin/purge。".to_string();
        emit_log(operation_id, task_id, "status", &msg, &mut logs, on_log);
        return non_macos_blocked(
            task_id,
            "仅 macOS 支持 purge 内存清理",
            msg,
            (before_metric.clone(), before_metric),
            started,
            logs,
        );
    }

    let cmd_preview = if elevation.is_enabled() {
        format!("$ sudo -A {}", purge_bin.display())
    } else {
        format!("$ {}", purge_bin.display())
    };
    emit_log(
        operation_id,
        task_id,
        "status",
        cmd_preview,
        &mut logs,
        on_log,
    );
    let spec = CommandSpec {
        program: purge_bin,
        args: &[],
        timeout,
        operation_id,
        task_id,
    };
    let outcome = run_elevated_streaming_command(&spec, elevation, cancel, &mut logs, on_log).await;
    let after = read_host_memory_snapshot();
    emit_log(
        operation_id,
        task_id,
        "status",
        format!("执行后内存状态：{}", format_memory_metric(&after)),
        &mut logs,
        on_log,
    );

    interpret_purge_outcome(&before, &after, &outcome, started, logs)
}

/// 根据 purge 命令执行结果与前后内存快照生成最终任务回执。
fn interpret_purge_outcome(
    before: &MemorySnapshot,
    after: &MemorySnapshot,
    outcome: &CommandRunOutcome,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    let task_id = MaintenanceTaskId::FreeUpRam;
    let before_metric = Some(format_memory_metric(before));
    let after_metric = Some(format_memory_metric(after));
    let reclaimed = after.available_bytes.saturating_sub(before.available_bytes);

    if outcome.cancelled {
        return cancelled_result(task_id, before_metric, after_metric, started, logs);
    }
    if outcome.timed_out {
        return timeout_result(
            task_id,
            "执行 /usr/sbin/purge 超时，已安全终止",
            before_metric,
            after_metric,
            started,
            logs,
        );
    }
    if outcome.succeeded {
        return finalize_result(
            TaskResultDraft {
                task_id,
                status: MaintenanceTaskStatus::Succeeded,
                summary: format!(
                    "已完成磁盘缓存释放，可用内存增加 {}",
                    format_bytes_compact(reclaimed)
                ),
                detail: format!(
                    "已执行 /usr/sbin/purge：{} -> {}（内存为易失性指标，不计入累计磁盘释放字节）",
                    format_memory_metric(before),
                    format_memory_metric(after)
                ),
                before_metric,
                after_metric,
                reclaimed_bytes: 0,
                requires_admin_elevation: false,
            },
            started,
            logs,
        );
    }

    let detail = outcome.combined_detail();
    let auth_cancelled = is_sudo_auth_cancelled(&detail);
    let needs_admin = auth_cancelled || is_privilege_error(&detail) || detail.is_empty();
    let (summary, resolved_detail) = if auth_cancelled {
        (
            "已取消管理员授权，未执行 purge".to_string(),
            format!(
                "已采集实时前后内存统计；未获得管理员授权，可重新运行并完成密码授权，或在终端执行 `sudo {PURGE_BIN}`。"
            ),
        )
    } else if needs_admin {
        (
            "需要管理员权限执行 purge".to_string(),
            format!(
                "已采集实时前后内存统计；调用 /usr/sbin/purge 需要管理员权限，请在终端执行 `sudo {PURGE_BIN}`。原始信息：{detail}"
            ),
        )
    } else {
        ("执行内存释放失败".to_string(), detail)
    };
    finalize_result(
        TaskResultDraft {
            task_id,
            status: if needs_admin {
                MaintenanceTaskStatus::Blocked
            } else {
                MaintenanceTaskStatus::Failed
            },
            summary,
            detail: resolved_detail,
            before_metric,
            after_metric,
            reclaimed_bytes: 0,
            requires_admin_elevation: needs_admin,
        },
        started,
        logs,
    )
}

/// 依次执行 dscacheutil -flushcache 与按需提权的 mDNSResponder 重载信号并反馈最终结果。
pub async fn run_flush_dns_cache<F>(
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let bins = DnsCommandBins {
        dscacheutil: Path::new(DSCACHEUTIL_BIN),
        killall: Path::new(KILLALL_BIN),
        timeout: DNS_STEP_TIMEOUT,
    };
    run_flush_dns_cache_with_bins(&bins, operation_id, elevation, cancel, on_log).await
}

/// 使用可注入命令路径执行两阶段 DNS 缓存刷新并汇总最终状态回执。
pub(crate) async fn run_flush_dns_cache_with_bins<F>(
    bins: &DnsCommandBins<'_>,
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let started = Instant::now();
    let mut logs = Vec::new();
    let task_id = MaintenanceTaskId::FlushDnsCache;
    let before_metric = Some("DNS 缓存待刷新".to_string());

    if !cfg!(target_os = "macos") {
        let msg = "当前运行环境非 macOS，跳过 dscacheutil 与 mDNSResponder 刷新。".to_string();
        emit_log(operation_id, task_id, "status", &msg, &mut logs, on_log);
        return non_macos_blocked(
            task_id,
            "仅 macOS 支持系统 DNS 缓存刷新",
            msg,
            (before_metric, None),
            started,
            logs,
        );
    }

    emit_log(
        operation_id,
        task_id,
        "status",
        format!("$ {} -flushcache", bins.dscacheutil.display()),
        &mut logs,
        on_log,
    );
    let step1 = run_streaming_command(
        &CommandSpec {
            program: bins.dscacheutil,
            args: &["-flushcache"],
            timeout: bins.timeout,
            operation_id,
            task_id,
        },
        cancel,
        &mut logs,
        on_log,
    )
    .await;
    if step1.cancelled {
        return cancelled_result(task_id, before_metric, None, started, logs);
    }
    if step1.timed_out {
        return timeout_result(
            task_id,
            "执行 dscacheutil 超时，已安全终止",
            before_metric,
            None,
            started,
            logs,
        );
    }

    let step2_args: &[&str] = if elevation.is_enabled() {
        KILLALL_ELEVATED_ARGS
    } else {
        &["-HUP", "mDNSResponder"]
    };
    let prefix = if elevation.is_enabled() {
        "sudo -A "
    } else {
        ""
    };
    let preview = format!(
        "$ {prefix}{} {}",
        bins.killall.display(),
        step2_args.join(" ")
    );
    emit_log(operation_id, task_id, "status", preview, &mut logs, on_log);
    let step2_spec = CommandSpec {
        program: bins.killall,
        args: step2_args,
        timeout: bins.timeout,
        operation_id,
        task_id,
    };
    let step2 =
        run_elevated_streaming_command(&step2_spec, elevation, cancel, &mut logs, on_log).await;

    interpret_dns_outcomes(&step1, &step2, before_metric, started, logs)
}

/// 根据 dscacheutil 与 mDNSResponder 两阶段结果构造 DNS 刷新最终回执。
fn interpret_dns_outcomes(
    step1: &CommandRunOutcome,
    step2: &CommandRunOutcome,
    before_metric: Option<String>,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    let task_id = MaintenanceTaskId::FlushDnsCache;
    if step2.cancelled {
        return cancelled_result(task_id, before_metric, None, started, logs);
    }
    if step2.timed_out {
        return timeout_result(
            task_id,
            "重载 mDNSResponder 超时，已安全终止",
            before_metric,
            None,
            started,
            logs,
        );
    }
    if step1.succeeded && step2.succeeded {
        return finalize_result(
            TaskResultDraft {
                task_id,
                status: MaintenanceTaskStatus::Succeeded,
                summary: "已刷新目录服务缓存并重载 mDNSResponder".to_string(),
                detail: "dscacheutil -flushcache 与 killall -HUP mDNSResponder 均执行成功。"
                    .to_string(),
                before_metric,
                after_metric: Some("DNS 缓存已完整刷新".to_string()),
                reclaimed_bytes: 0,
                requires_admin_elevation: false,
            },
            started,
            logs,
        );
    }

    let err2 = step2.combined_detail();
    if step1.succeeded && is_privilege_error(&err2) {
        let auth_cancelled = is_sudo_auth_cancelled(&err2);
        let (summary, detail) = if auth_cancelled {
            (
                "已刷新用户目录缓存，已取消 mDNSResponder 管理员授权".to_string(),
                format!(
                    "dscacheutil -flushcache 已成功执行；未获得 mDNSResponder 重载授权，可重新运行并授权，或在终端运行 `sudo {KILLALL_BIN} -HUP mDNSResponder`。"
                ),
            )
        } else {
            (
                "已刷新用户目录缓存，重载 mDNSResponder 需管理员权限".to_string(),
                format!(
                    "dscacheutil -flushcache 已成功执行；向 mDNSResponder 发送 HUP 信号需要管理员权限，可在终端运行 `sudo {KILLALL_BIN} -HUP mDNSResponder`。原始信息：{err2}"
                ),
            )
        };
        return finalize_result(
            TaskResultDraft {
                task_id,
                status: MaintenanceTaskStatus::Partial,
                summary,
                detail,
                before_metric,
                after_metric: Some("已刷新 dscacheutil（mDNSResponder 需提权）".to_string()),
                reclaimed_bytes: 0,
                requires_admin_elevation: true,
            },
            started,
            logs,
        );
    }

    let combined = format!("{} {}", step1.combined_detail(), err2)
        .trim()
        .to_string();
    finalize_result(
        TaskResultDraft {
            task_id,
            status: MaintenanceTaskStatus::Failed,
            summary: "刷新 DNS 缓存失败".to_string(),
            detail: combined,
            before_metric,
            after_metric: None,
            reclaimed_bytes: 0,
            requires_admin_elevation: false,
        },
        started,
        logs,
    )
}

/// 构造在非 macOS 平台上安全跳过 macOS 专属系统命令的阻断回执。
pub(crate) fn non_macos_blocked(
    task_id: MaintenanceTaskId,
    summary: &str,
    detail: String,
    metrics: (Option<String>, Option<String>),
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    finalize_result(
        TaskResultDraft {
            task_id,
            status: MaintenanceTaskStatus::Blocked,
            summary: summary.to_string(),
            detail,
            before_metric: metrics.0,
            after_metric: metrics.1,
            reclaimed_bytes: 0,
            requires_admin_elevation: false,
        },
        started,
        logs,
    )
}

/// 构造任务被用户取消时的统一结果回执。
pub(crate) fn cancelled_result(
    task_id: MaintenanceTaskId,
    before_metric: Option<String>,
    after_metric: Option<String>,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    finalize_result(
        TaskResultDraft {
            task_id,
            status: MaintenanceTaskStatus::Cancelled,
            summary: "维护任务已被用户取消".to_string(),
            detail: "已及时终止关联子进程并回收系统资源。".to_string(),
            before_metric,
            after_metric,
            reclaimed_bytes: 0,
            requires_admin_elevation: false,
        },
        started,
        logs,
    )
}

/// 构造任务执行超时时的统一结果回执。
pub(crate) fn timeout_result(
    task_id: MaintenanceTaskId,
    summary: &str,
    before_metric: Option<String>,
    after_metric: Option<String>,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    finalize_result(
        TaskResultDraft {
            task_id,
            status: MaintenanceTaskStatus::Failed,
            summary: summary.to_string(),
            detail: format!("{summary}，已强制终止并回收子进程。"),
            before_metric,
            after_metric,
            reclaimed_bytes: 0,
            requires_admin_elevation: false,
        },
        started,
        logs,
    )
}
