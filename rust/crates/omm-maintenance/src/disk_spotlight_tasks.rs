//! 实现 Spotlight 重建、APFS 可清除空间快照瘦身与启动磁盘只读校验三项磁盘维护例程。

use std::path::Path;
use std::time::{Duration, Instant};

use omm_domain::{
    MaintenanceLogEvent, MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus,
};

use crate::memory_disk::{
    DiskSpaceSnapshot, format_bytes_compact, format_disk_metric, read_volume_space_snapshot,
};
use crate::runner::{
    CommandRunOutcome, CommandSpec, MaintenanceCancelToken, MaintenanceElevationContext, emit_log,
    is_privilege_error, is_sudo_auth_cancelled, run_elevated_streaming_command,
    run_streaming_command,
};
use crate::spotlight_volume::{
    query_volume_indexing_status_with_bin, validate_spotlight_volume_under,
};
use crate::system_tasks::{
    TaskResultDraft, cancelled_result, finalize_result, non_macos_blocked, timeout_result,
};

const MDUTIL_BIN: &str = "/usr/bin/mdutil"; // macOS Spotlight 索引管理工具绝对路径
const TMUTIL_BIN: &str = "/usr/bin/tmutil"; // macOS Time Machine 本地快照工具绝对路径
const DISKUTIL_BIN: &str = "/usr/sbin/diskutil"; // macOS 磁盘校验只读工具绝对路径
const THIN_PURGE_TARGET_BYTES: &str = "10000000000"; // 请求瘦身本地 APFS 快照的字节目标上限
const THIN_URGENCY_LEVEL: &str = "4"; // 本地 APFS 快照瘦身紧急等级参数

const SPOTLIGHT_TIMEOUT: Duration = Duration::from_secs(30); // Spotlight 重建索引命令超时上限
const TMUTIL_TIMEOUT: Duration = Duration::from_secs(60); // Time Machine 快照瘦身超时上限
const VERIFY_DISK_TIMEOUT: Duration = Duration::from_secs(180); // 只读校验启动盘超时上限

/// 封装 Spotlight 索引重建所需的挂载根目录、mdutil 可执行路径与超时配置。
pub(crate) struct SpotlightCommandEnv<'a> {
    pub(crate) volumes_root: &'a Path,
    pub(crate) mdutil_bin: &'a Path,
    pub(crate) timeout: Duration,
}

/// 严格校验目标卷后查询状态并按可选提权上下文调用 mdutil -E 重建 Spotlight 索引。
pub async fn run_reindex_spotlight<F>(
    target_volume: Option<&str>,
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let env = SpotlightCommandEnv {
        volumes_root: Path::new("/Volumes"),
        mdutil_bin: Path::new(MDUTIL_BIN),
        timeout: SPOTLIGHT_TIMEOUT,
    };
    run_reindex_spotlight_with_env(target_volume, &env, operation_id, elevation, cancel, on_log)
        .await
}

/// 使用可注入挂载根目录与 mdutil 路径执行 Spotlight 索引重建并采集前后状态。
pub(crate) async fn run_reindex_spotlight_with_env<F>(
    target_volume: Option<&str>,
    env: &SpotlightCommandEnv<'_>,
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
    let task_id = MaintenanceTaskId::ReindexSpotlight;
    let raw_volume = target_volume.unwrap_or("/");
    let validated = match validate_spotlight_volume_under(raw_volume, env.volumes_root) {
        Ok(path) => path,
        Err(reason) => {
            emit_log(operation_id, task_id, "stderr", &reason, &mut logs, on_log);
            return finalize_result(
                TaskResultDraft {
                    task_id,
                    status: MaintenanceTaskStatus::Blocked,
                    summary: "安全护栏已拦截非法或系统保留卷".to_string(),
                    detail: reason,
                    before_metric: Some(format!("目标卷：{raw_volume}")),
                    after_metric: None,
                    reclaimed_bytes: 0,
                    requires_admin_elevation: false,
                },
                started,
                logs,
            );
        }
    };

    let vol_str = validated.to_string_lossy().to_string();
    let before_status = query_volume_indexing_status_with_bin(env.mdutil_bin, &validated);
    let before_metric = Some(format!("{vol_str} · {before_status}"));
    emit_log(
        operation_id,
        task_id,
        "status",
        format!("卷 {vol_str} 当前 Spotlight 状态：{before_status}"),
        &mut logs,
        on_log,
    );

    if !cfg!(target_os = "macos") {
        let msg = "当前运行环境非 macOS，跳过 /usr/bin/mdutil -E。".to_string();
        emit_log(operation_id, task_id, "status", &msg, &mut logs, on_log);
        return non_macos_blocked(
            task_id,
            "仅 macOS 支持 Spotlight 重建",
            msg,
            (before_metric, None),
            started,
            logs,
        );
    }

    let preview = if elevation.is_enabled() {
        format!("$ sudo -A {} -E {vol_str}", env.mdutil_bin.display())
    } else {
        format!("$ {} -E {vol_str}", env.mdutil_bin.display())
    };
    emit_log(operation_id, task_id, "status", preview, &mut logs, on_log);
    let outcome = run_elevated_streaming_command(
        &CommandSpec {
            program: env.mdutil_bin,
            args: &["-E", &vol_str],
            timeout: env.timeout,
            operation_id,
            task_id,
        },
        elevation,
        cancel,
        &mut logs,
        on_log,
    )
    .await;

    interpret_spotlight_outcome(
        env.mdutil_bin,
        &validated,
        before_metric,
        &outcome,
        started,
        logs,
    )
}

/// 根据 mdutil -E 执行结果构造 Spotlight 索引重建回执。
fn interpret_spotlight_outcome(
    mdutil_bin: &Path,
    validated: &Path,
    before_metric: Option<String>,
    outcome: &CommandRunOutcome,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    let task_id = MaintenanceTaskId::ReindexSpotlight;
    let vol_str = validated.to_string_lossy();
    if outcome.cancelled {
        return cancelled_result(task_id, before_metric, None, started, logs);
    }
    if outcome.timed_out {
        return timeout_result(
            task_id,
            "重建 Spotlight 索引超时，已安全终止",
            before_metric,
            None,
            started,
            logs,
        );
    }
    if outcome.succeeded {
        let after_status = query_volume_indexing_status_with_bin(mdutil_bin, validated);
        return finalize_result(
            TaskResultDraft {
                task_id,
                status: MaintenanceTaskStatus::Succeeded,
                summary: format!("已触发卷 {vol_str} 的 Spotlight 索引重建"),
                detail: format!("mdutil -E {vol_str} 已成功受理，系统将在后台逐步重建索引。"),
                before_metric,
                after_metric: Some(format!("{vol_str} · {after_status}")),
                reclaimed_bytes: 0,
                requires_admin_elevation: false,
            },
            started,
            logs,
        );
    }

    let detail = outcome.combined_detail();
    let auth_cancelled = is_sudo_auth_cancelled(&detail);
    let needs_admin = auth_cancelled || is_privilege_error(&detail);
    let (summary, resolved_detail) = if auth_cancelled {
        (
            "已取消管理员授权，未重建 Spotlight 索引".to_string(),
            format!(
                "已校验目标卷 {vol_str} 合法性；未获得管理员授权，可重新运行并完成密码授权，或在终端运行 `sudo {MDUTIL_BIN} -E {}`。",
                shell_single_quote(&vol_str)
            ),
        )
    } else if needs_admin {
        (
            "重建 Spotlight 索引需要管理员权限".to_string(),
            format!(
                "已校验目标卷 {vol_str} 合法性；执行索引重建需要管理员权限，请在终端运行 `sudo {MDUTIL_BIN} -E {}`。原始信息：{detail}",
                shell_single_quote(&vol_str)
            ),
        )
    } else {
        (format!("卷 {vol_str} 的 Spotlight 重建失败"), detail)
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
            after_metric: None,
            reclaimed_bytes: 0,
            requires_admin_elevation: needs_admin,
        },
        started,
        logs,
    )
}

/// 采集启动盘 APFS 容量并安全调用 tmutil thinlocalsnapshots 释放可清除空间，权限受限时按需提权重试。
pub async fn run_free_up_purgeable_space<F>(
    operation_id: &str,
    elevation: &MaintenanceElevationContext,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    run_free_up_purgeable_space_with_bin(
        Path::new(TMUTIL_BIN),
        TMUTIL_TIMEOUT,
        operation_id,
        elevation,
        cancel,
        on_log,
    )
    .await
}

/// 使用指定 tmutil 路径与超时上限执行 APFS 本地快照瘦身及按需提权重试。
pub(crate) async fn run_free_up_purgeable_space_with_bin<F>(
    tmutil_bin: &Path,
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
    let task_id = MaintenanceTaskId::FreeUpPurgeableSpace;
    let before = read_volume_space_snapshot(Path::new("/"));
    let before_metric = Some(format_disk_metric(before.as_ref()));
    emit_log(
        operation_id,
        task_id,
        "status",
        format!("执行前启动卷空间：{}", format_disk_metric(before.as_ref())),
        &mut logs,
        on_log,
    );

    if cancel.is_cancelled() {
        return cancelled_result(task_id, before_metric, None, started, logs);
    }
    if !cfg!(target_os = "macos") {
        let msg = "当前运行环境非 macOS，仅采集卷容量统计，跳过 tmutil 快照瘦身。".to_string();
        emit_log(operation_id, task_id, "status", &msg, &mut logs, on_log);
        return non_macos_blocked(
            task_id,
            "仅 macOS 支持 APFS 本地快照瘦身",
            msg,
            (before_metric.clone(), before_metric),
            started,
            logs,
        );
    }

    let args = [
        "thinlocalsnapshots",
        "/",
        THIN_PURGE_TARGET_BYTES,
        THIN_URGENCY_LEVEL,
    ];
    emit_log(
        operation_id,
        task_id,
        "status",
        format!("$ {} {}", tmutil_bin.display(), args.join(" ")),
        &mut logs,
        on_log,
    );
    let spec = CommandSpec {
        program: tmutil_bin,
        args: &args,
        timeout,
        operation_id,
        task_id,
    };
    let mut outcome = run_streaming_command(&spec, cancel, &mut logs, on_log).await;
    if !outcome.succeeded
        && !outcome.cancelled
        && !outcome.timed_out
        && elevation.is_enabled()
        && is_privilege_error(&outcome.combined_detail())
    {
        emit_log(
            operation_id,
            task_id,
            "status",
            format!("$ sudo -A {} {}", tmutil_bin.display(), args.join(" ")),
            &mut logs,
            on_log,
        );
        outcome = run_elevated_streaming_command(&spec, elevation, cancel, &mut logs, on_log).await;
    }

    let after = read_volume_space_snapshot(Path::new("/"));
    interpret_purgeable_outcome(
        before.as_ref(),
        after.as_ref(),
        &args,
        &outcome,
        started,
        logs,
    )
}

/// 根据 tmutil 本地快照瘦身输出与前后容量快照构造最终回执。
fn interpret_purgeable_outcome(
    before: Option<&DiskSpaceSnapshot>,
    after: Option<&DiskSpaceSnapshot>,
    args: &[&str],
    outcome: &CommandRunOutcome,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    let task_id = MaintenanceTaskId::FreeUpPurgeableSpace;
    let before_metric = Some(format_disk_metric(before));
    let after_metric = Some(format_disk_metric(after));
    let reclaimed = match (before, after) {
        (Some(b), Some(a)) => a.available_bytes.saturating_sub(b.available_bytes),
        _ => 0,
    };

    if outcome.cancelled {
        return cancelled_result(task_id, before_metric, after_metric, started, logs);
    }
    if outcome.timed_out {
        return timeout_result(
            task_id,
            "本地快照瘦身超时（60 秒），已安全终止",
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
                    "已完成本地快照瘦身，可用空间变化 +{}",
                    format_bytes_compact(reclaimed)
                ),
                detail: "已通过 tmutil thinlocalsnapshots 安全请求 APFS 回收可清除快照空间，全程未创建任何临时大文件。"
                    .to_string(),
                before_metric,
                after_metric,
                reclaimed_bytes: reclaimed,
                requires_admin_elevation: false,
            },
            started,
            logs,
        );
    }

    let detail = outcome.combined_detail();
    let auth_cancelled = is_sudo_auth_cancelled(&detail);
    let needs_admin = auth_cancelled || is_privilege_error(&detail);
    let (summary, resolved_detail) = if auth_cancelled {
        (
            "已取消管理员授权，未完成快照瘦身".to_string(),
            format!(
                "未获得管理员授权，可重新运行并完成密码授权，或在终端执行 `sudo {TMUTIL_BIN} {}`。",
                args.join(" ")
            ),
        )
    } else if needs_admin {
        (
            "瘦身本地快照需要管理员权限".to_string(),
            format!(
                "请在终端执行 `sudo {TMUTIL_BIN} {}`。原始信息：{detail}",
                args.join(" ")
            ),
        )
    } else {
        ("本地快照瘦身失败".to_string(), detail)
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

/// 严格以只读方式运行 diskutil verifyVolume / 流式采集进度并输出结构化健康结论。
pub async fn run_verify_startup_disk<F>(
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    run_verify_startup_disk_with_bin(
        Path::new(DISKUTIL_BIN),
        VERIFY_DISK_TIMEOUT,
        operation_id,
        cancel,
        on_log,
    )
    .await
}

/// 使用指定 diskutil 路径与超时上限执行只读启动磁盘校验并解析结构化结论。
pub(crate) async fn run_verify_startup_disk_with_bin<F>(
    diskutil_bin: &Path,
    timeout: Duration,
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let started = Instant::now();
    let mut logs = Vec::new();
    let task_id = MaintenanceTaskId::VerifyStartupDisk;
    let before_metric = Some("启动卷 / 待只读校验".to_string());

    if !cfg!(target_os = "macos") {
        let msg = "当前运行环境非 macOS，跳过只读 diskutil verifyVolume / 校验。".to_string();
        emit_log(operation_id, task_id, "status", &msg, &mut logs, on_log);
        return non_macos_blocked(
            task_id,
            "仅 macOS 支持启动盘只读校验",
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
        format!("$ {} verifyVolume /（只读模式）", diskutil_bin.display()),
        &mut logs,
        on_log,
    );
    let outcome = run_streaming_command(
        &CommandSpec {
            program: diskutil_bin,
            args: &["verifyVolume", "/"],
            timeout,
            operation_id,
            task_id,
        },
        cancel,
        &mut logs,
        on_log,
    )
    .await;

    if outcome.cancelled {
        return cancelled_result(task_id, before_metric, None, started, logs);
    }
    if outcome.timed_out {
        return timeout_result(
            task_id,
            "启动盘只读校验超时，已安全终止",
            before_metric,
            None,
            started,
            logs,
        );
    }

    let mut combined_lines = outcome.stdout_lines.clone();
    combined_lines.extend(outcome.stderr_lines.clone());
    let (status, verdict, detail) =
        parse_diskutil_verify_verdict(&combined_lines, outcome.succeeded);
    finalize_result(
        TaskResultDraft {
            task_id,
            status,
            summary: verdict.clone(),
            detail,
            before_metric,
            after_metric: Some(verdict),
            reclaimed_bytes: 0,
            requires_admin_elevation: false,
        },
        started,
        logs,
    )
}

/// 解析 diskutil verifyVolume 输出行提取结构化校验结论与状态（绝不将非零退出码误判为成功）。
pub fn parse_diskutil_verify_verdict(
    lines: &[String],
    succeeded: bool,
) -> (MaintenanceTaskStatus, String, String) {
    let joined = lines.join("\n");
    let lower = joined.to_ascii_lowercase();
    if !succeeded {
        return (
            MaintenanceTaskStatus::Failed,
            "启动磁盘校验报告异常，建议进入恢复模式使用磁盘工具修复".to_string(),
            if joined.trim().is_empty() {
                "diskutil verifyVolume / 返回非零退出码".to_string()
            } else {
                joined
            },
        );
    }
    if lower.contains("warning:") && !lower.contains("error:") {
        return (
            MaintenanceTaskStatus::Partial,
            "启动磁盘只读校验通过但存在非致命警告".to_string(),
            joined,
        );
    }
    (
        MaintenanceTaskStatus::Succeeded,
        "启动磁盘文件系统校验正常".to_string(),
        "严格只读执行 diskutil verifyVolume / 未发现文件系统错误，未修改任何系统卷数据。"
            .to_string(),
    )
}

/// 将卷路径以 POSIX 单引号安全转义用于终端提权命令指引展示。
pub fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}
