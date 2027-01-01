//! 实现用户域 Launch Services 重建、主目录顶层权限安全审计修复及现代 macOS 定期维护例程。

use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use omm_domain::{
    MacOsSafetyGuard, MaintenanceLogEvent, MaintenanceTaskId, MaintenanceTaskResult,
    MaintenanceTaskStatus, SafetyGuard,
};
use omm_scanner::{days_since, file_disk_bytes, mtime_epoch_secs, now_epoch_secs};

use crate::memory_disk::format_bytes_compact;
use crate::runner::{CommandSpec, MaintenanceCancelToken, emit_log, run_streaming_command};
use crate::system_tasks::{cancelled_result, timeout_result};

const LSREGISTER_BIN: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"; // macOS Launch Services 注册表工具绝对路径
const ATSUTIL_BIN: &str = "/usr/bin/atsutil"; // macOS 字体缓存管理工具绝对路径
const LSREGISTER_TIMEOUT: Duration = Duration::from_secs(60); // 重建用户域 Launch Services 超时上限
const ATSUTIL_TIMEOUT: Duration = Duration::from_secs(30); // 重置用户字体缓存超时上限
const OWNER_RWX_BITS: u32 = 0o700; // 用户目录属主必需的读写执行权限掩码
const STALE_LOG_DAYS_THRESHOLD: u32 = 30; // 诊断日志归档轮转巡检的老旧天数阈值
const MAX_LOG_INSPECT_FILES: usize = 500; // 单次诊断日志巡检最多统计的文件上限

const SAFE_HOME_AUDIT_SUBDIRS: &[&str] = &[
    // 允许执行属主权限审计与修复的安全用户顶层目录白名单
    "Desktop",
    "Documents",
    "Downloads",
    "Pictures",
    "Movies",
    "Music",
    "Public",
    "Library",
    "Library/Caches",
    "Library/Preferences",
    "Library/Application Support",
];

/// 描述主目录顶层权限安全审计与修复的统计摘要。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HomePermissionAuditSummary {
    /// 已审计的合法用户目录总数。
    pub checked_dirs: u32,
    /// 修复了缺失属主读写执行位的目录数量。
    pub repaired_dirs: u32,
    /// 修复目录权限时遇到权限不足等错误未能成功的目录数量。
    pub failed_repairs: u32,
    /// 因符号链接、越界、受保护凭据或属主不匹配而安全跳过的目录数量。
    pub skipped_dirs: u32,
}

/// 描述用户诊断日志与缓存安全巡检的只读统计结果。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiagnosticLogSummary {
    /// 扫描到的用户日志与诊断报告文件数量。
    pub total_files: u32,
    /// 超过 30 天的陈旧日志与诊断报告数量。
    pub stale_files: u32,
    /// 用户日志目录总磁盘占用字节数。
    pub total_bytes: u64,
    /// 用户缓存目录直接子条目数量。
    pub cache_entries: u32,
    /// 巡检过程中遇到权限不足跳过的目录数量。
    pub restricted_dirs: u32,
}

/// 重建当前用户域 Launch Services 注册表并审计修复用户主目录顶层安全权限。
pub async fn run_repair_home_and_launch_services<F>(
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let home = std::env::var_os("HOME").map(PathBuf::from);
    run_repair_home_with_env(
        home.as_deref(),
        Path::new(LSREGISTER_BIN),
        LSREGISTER_TIMEOUT,
        operation_id,
        cancel,
        on_log,
    )
    .await
}

/// 使用指定主目录与 lsregister 可执行路径执行用户域重建与主目录顶层权限审计。
pub(crate) async fn run_repair_home_with_env<F>(
    home: Option<&Path>,
    lsregister_bin: &Path,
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
    let task_id = MaintenanceTaskId::RepairHomePermissionsAndLaunchServices;
    let before_metric = Some("用户域 Launch Services + 主目录权限待审计".to_string());

    let ls_ok = run_optional_user_tool(
        &UserToolSpec {
            task_id,
            bin: lsregister_bin,
            args: &["-kill", "-r", "-domain", "user"],
            preview: "$ lsregister -kill -r -domain user",
            missing_note: Some("未检测到 lsregister 工具，跳过 Launch Services 重建步骤。"),
            timeout,
        },
        operation_id,
        cancel,
        &mut logs,
        on_log,
    )
    .await;
    if ls_ok == UserToolState::Cancelled {
        return cancelled_result(task_id, before_metric, None, started, logs);
    }
    if ls_ok == UserToolState::TimedOut {
        return timeout_result(
            task_id,
            "重建用户域 Launch Services 超时，已安全终止",
            before_metric,
            None,
            started,
            logs,
        );
    }

    let audit = home
        .map(|dir| audit_and_repair_home_permissions(dir, operation_id, &mut logs, on_log))
        .unwrap_or_default();
    build_repair_home_result(ls_ok, &audit, before_metric, started, logs)
}

/// 根据 Launch Services 重建结果与主目录权限审计统计组装最终回执。
pub(crate) fn build_repair_home_result(
    ls_ok: UserToolState,
    audit: &HomePermissionAuditSummary,
    before_metric: Option<String>,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    let after_metric = Some(format!(
        "审计 {} 项，修复 {} 项权限",
        audit.checked_dirs, audit.repaired_dirs
    ));
    let (status, summary) = match ls_ok {
        UserToolState::Succeeded if audit.failed_repairs == 0 => (
            MaintenanceTaskStatus::Succeeded,
            format!(
                "已重建用户域 Launch Services 并审计 {} 项主目录权限（修复 {} 项）",
                audit.checked_dirs, audit.repaired_dirs
            ),
        ),
        UserToolState::Succeeded => (
            MaintenanceTaskStatus::Partial,
            format!(
                "已重建用户域 Launch Services，主目录权限审计修复 {} 项、失败 {} 项",
                audit.repaired_dirs, audit.failed_repairs
            ),
        ),
        UserToolState::NotAvailable => (
            MaintenanceTaskStatus::Partial,
            format!(
                "已完成 {} 项主目录权限安全审计（修复 {} 项，失败 {} 项），当前环境无 lsregister",
                audit.checked_dirs, audit.repaired_dirs, audit.failed_repairs
            ),
        ),
        UserToolState::Failed => (
            MaintenanceTaskStatus::Partial,
            format!(
                "已完成主目录权限审计（修复 {} 项，失败 {} 项），但 Launch Services 重建返回异常",
                audit.repaired_dirs, audit.failed_repairs
            ),
        ),
        UserToolState::Cancelled | UserToolState::TimedOut => (
            MaintenanceTaskStatus::Cancelled,
            "维护任务已中止".to_string(),
        ),
    };

    MaintenanceTaskResult {
        task_id: MaintenanceTaskId::RepairHomePermissionsAndLaunchServices,
        status,
        summary,
        detail: format!(
            "Launch Services 严格限定 `-domain user`（绝不触碰系统域）；主目录权限审计检查 {} 项、修复 {} 项、失败 {} 项、安全跳过 {} 项。",
            audit.checked_dirs, audit.repaired_dirs, audit.failed_repairs, audit.skipped_dirs
        ),
        before_metric,
        after_metric,
        reclaimed_bytes: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        requires_admin_elevation: false,
        logs,
    }
}

/// 封装主目录权限安全审计过程中的共享上下文状态。
struct HomeAuditContext<'a, F> {
    canon_home: &'a Path,
    guard: MacOsSafetyGuard,
    summary: HomePermissionAuditSummary,
    operation_id: &'a str,
    logs: &'a mut Vec<String>,
    on_log: &'a F,
}

/// 严格校验规范路径归属 $HOME 与 MacOsSafetyGuard 边界后审计并修复用户目录属主权限。
pub fn audit_and_repair_home_permissions<F>(
    home: &Path,
    operation_id: &str,
    logs: &mut Vec<String>,
    on_log: &F,
) -> HomePermissionAuditSummary
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let Ok(canon_home) = fs::canonicalize(home) else {
        return HomePermissionAuditSummary::default();
    };
    let mut ctx = HomeAuditContext {
        canon_home: &canon_home,
        guard: MacOsSafetyGuard,
        summary: HomePermissionAuditSummary::default(),
        operation_id,
        logs,
        on_log,
    };

    for rel in SAFE_HOME_AUDIT_SUBDIRS {
        let candidate = canon_home.join(rel);
        audit_single_home_dir(&candidate, &mut ctx);
    }

    ctx.summary
}

/// 审计单个用户目录的符号链接安全、规范归属、安全护栏与当前属主权限位并按需修复。
fn audit_single_home_dir<F>(candidate: &Path, ctx: &mut HomeAuditContext<'_, F>)
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        ctx.summary.skipped_dirs = ctx.summary.skipped_dirs.saturating_add(1);
        return;
    }
    let Ok(canon_dir) = fs::canonicalize(candidate) else {
        ctx.summary.skipped_dirs = ctx.summary.skipped_dirs.saturating_add(1);
        return;
    };
    if !canon_dir.starts_with(ctx.canon_home)
        || ctx
            .guard
            .validate_removable(&canon_dir.join(".omm_probe"))
            .is_err()
    {
        ctx.summary.skipped_dirs = ctx.summary.skipped_dirs.saturating_add(1);
        return;
    }

    #[cfg(unix)]
    {
        if meta.uid() != unsafe { libc::geteuid() } {
            ctx.summary.skipped_dirs = ctx.summary.skipped_dirs.saturating_add(1);
            return;
        }
        ctx.summary.checked_dirs = ctx.summary.checked_dirs.saturating_add(1);
        let mode = meta.permissions().mode();
        if (mode & OWNER_RWX_BITS) != OWNER_RWX_BITS {
            let fixed = (mode & 0o7777) | OWNER_RWX_BITS;
            let task = MaintenanceTaskId::RepairHomePermissionsAndLaunchServices;
            match fs::set_permissions(&canon_dir, fs::Permissions::from_mode(fixed)) {
                Ok(()) => {
                    ctx.summary.repaired_dirs = ctx.summary.repaired_dirs.saturating_add(1);
                    let msg = format!(
                        "已修复目录属主权限：{} ({:o} -> {:o})",
                        canon_dir.display(),
                        mode & 0o7777,
                        fixed & 0o7777
                    );
                    emit_log(ctx.operation_id, task, "status", msg, ctx.logs, ctx.on_log);
                }
                Err(err) => {
                    ctx.summary.failed_repairs = ctx.summary.failed_repairs.saturating_add(1);
                    let msg = format!("修复目录属主权限失败：{}（{err}）", canon_dir.display());
                    emit_log(ctx.operation_id, task, "stderr", msg, ctx.logs, ctx.on_log);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        ctx.summary.checked_dirs = ctx.summary.checked_dirs.saturating_add(1);
    }
}

/// 执行适配现代 macOS 15/26 的安全定期维护：用户字体缓存重置与诊断日志安全巡检。
pub async fn run_periodic_maintenance<F>(
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let home = std::env::var_os("HOME").map(PathBuf::from);
    run_periodic_maintenance_with_env(
        home.as_deref(),
        Path::new(ATSUTIL_BIN),
        ATSUTIL_TIMEOUT,
        operation_id,
        cancel,
        on_log,
    )
    .await
}

/// 使用指定主目录与 atsutil 可执行路径执行用户字体缓存重置与诊断日志巡检。
pub(crate) async fn run_periodic_maintenance_with_env<F>(
    home: Option<&Path>,
    atsutil_bin: &Path,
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
    let task_id = MaintenanceTaskId::PeriodicMaintenance;
    let before_metric = Some("现代 macOS 字体缓存与用户日志巡检".to_string());

    let (font_failed, font_reset_note) = match run_optional_user_tool(
        &UserToolSpec {
            task_id,
            bin: atsutil_bin,
            args: &["databases", "-removeUser"],
            preview: "$ /usr/bin/atsutil databases -removeUser",
            missing_note: None,
            timeout,
        },
        operation_id,
        cancel,
        &mut logs,
        on_log,
    )
    .await
    {
        UserToolState::Succeeded => (false, "已重置当前用户字体缓存（atsutil -removeUser）"),
        UserToolState::NotAvailable => (false, "当前环境未检测到 atsutil，已跳过字体缓存重置"),
        UserToolState::Failed => (
            true,
            "重置用户字体缓存返回非零状态，已继续完成只读诊断日志巡检",
        ),
        UserToolState::Cancelled => {
            return cancelled_result(task_id, before_metric, None, started, logs);
        }
        UserToolState::TimedOut => {
            return timeout_result(
                task_id,
                "重置用户字体缓存超时，已安全终止",
                before_metric,
                None,
                started,
                logs,
            );
        }
    };

    let log_summary = home.map(inspect_user_diagnostic_logs).unwrap_or_default();
    emit_log(
        operation_id,
        task_id,
        "status",
        format!(
            "诊断日志巡检：共 {} 个日志文件（总计 {}，超过 {} 天 {} 个），用户缓存条目 {} 项",
            log_summary.total_files,
            format_bytes_compact(log_summary.total_bytes),
            STALE_LOG_DAYS_THRESHOLD,
            log_summary.stale_files,
            log_summary.cache_entries
        ),
        &mut logs,
        on_log,
    );
    build_periodic_result(
        before_metric,
        font_failed,
        font_reset_note,
        &log_summary,
        started,
        logs,
    )
}

/// 组装现代定期维护任务的最终结果回执。
fn build_periodic_result(
    before_metric: Option<String>,
    font_failed: bool,
    font_reset_note: &str,
    log_summary: &DiagnosticLogSummary,
    started: Instant,
    logs: Vec<String>,
) -> MaintenanceTaskResult {
    let after_metric = Some(format!(
        "{} 个日志（{} 旧日志）· {} 项缓存",
        log_summary.total_files, log_summary.stale_files, log_summary.cache_entries
    ));
    let (status, summary) = if font_failed {
        (
            MaintenanceTaskStatus::Partial,
            format!(
                "现代定期维护部分完成：字体缓存重置失败，已巡检 {} 个日志与 {} 项缓存",
                log_summary.total_files, log_summary.cache_entries
            ),
        )
    } else {
        (
            MaintenanceTaskStatus::Succeeded,
            format!(
                "已完成现代定期维护：巡检 {} 个诊断日志与 {} 项用户缓存",
                log_summary.total_files, log_summary.cache_entries
            ),
        )
    };
    MaintenanceTaskResult {
        task_id: MaintenanceTaskId::PeriodicMaintenance,
        status,
        summary,
        detail: format!(
            "{font_reset_note}；用户诊断日志共 {} 个（占用 {}，其中 {} 个超过 {} 天）；全程不依赖已废弃的旧版 periodic daily/weekly/monthly 脚本。",
            log_summary.total_files,
            format_bytes_compact(log_summary.total_bytes),
            log_summary.stale_files,
            STALE_LOG_DAYS_THRESHOLD
        ),
        before_metric,
        after_metric,
        reclaimed_bytes: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        requires_admin_elevation: false,
        logs,
    }
}

/// 只读巡检指定用户主目录下的日志、诊断报告与缓存条目统计摘要。
pub fn inspect_user_diagnostic_logs(home: &Path) -> DiagnosticLogSummary {
    let mut summary = DiagnosticLogSummary::default();
    let now = now_epoch_secs();
    let log_roots = [
        home.join("Library/Logs"),
        home.join("Library/Logs/DiagnosticReports"),
    ];

    for root in log_roots {
        collect_log_dir_stats(&root, now, &mut summary);
    }

    let caches_dir = home.join("Library/Caches");
    match fs::read_dir(&caches_dir) {
        Ok(entries) => {
            summary.cache_entries = entries.flatten().count() as u32;
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            summary.restricted_dirs = summary.restricted_dirs.saturating_add(1);
        }
        Err(_) => {}
    }

    summary
}

/// 统计单个日志目录下的常规文件数量、体积与陈旧日志计数。
fn collect_log_dir_stats(dir: &Path, now: i64, summary: &mut DiagnosticLogSummary) {
    let entries = match fs::read_dir(dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            summary.restricted_dirs = summary.restricted_dirs.saturating_add(1);
            return;
        }
        Err(_) => return,
    };

    for entry in entries.flatten() {
        if (summary.total_files as usize) >= MAX_LOG_INSPECT_FILES {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        summary.total_files = summary.total_files.saturating_add(1);
        summary.total_bytes = summary.total_bytes.saturating_add(file_disk_bytes(&meta));
        if let Some(mtime) = mtime_epoch_secs(&path)
            && days_since(mtime, now) >= STALE_LOG_DAYS_THRESHOLD
        {
            summary.stale_files = summary.stale_files.saturating_add(1);
        }
    }
}

/// 描述可选用户域 macOS 维护工具的调用规格。
struct UserToolSpec<'a> {
    task_id: MaintenanceTaskId,
    bin: &'a Path,
    args: &'a [&'a str],
    preview: &'a str,
    missing_note: Option<&'a str>,
    timeout: Duration,
}

/// 表示可选用户域维护工具子进程的执行结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UserToolState {
    Succeeded,
    NotAvailable,
    Failed,
    Cancelled,
    TimedOut,
}

/// 在存在目标二进制的 macOS 环境下以无 Shell 方式执行单个用户域维护工具。
async fn run_optional_user_tool<F>(
    spec: &UserToolSpec<'_>,
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    logs: &mut Vec<String>,
    on_log: &F,
) -> UserToolState
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    if !cfg!(target_os = "macos") || !spec.bin.is_file() {
        if let Some(note) = spec.missing_note {
            emit_log(operation_id, spec.task_id, "status", note, logs, on_log);
        }
        return UserToolState::NotAvailable;
    }

    emit_log(
        operation_id,
        spec.task_id,
        "status",
        spec.preview,
        logs,
        on_log,
    );
    let outcome = run_streaming_command(
        &CommandSpec {
            program: spec.bin,
            args: spec.args,
            timeout: spec.timeout,
            operation_id,
            task_id: spec.task_id,
        },
        cancel,
        logs,
        on_log,
    )
    .await;

    if outcome.cancelled {
        UserToolState::Cancelled
    } else if outcome.timed_out {
        UserToolState::TimedOut
    } else if outcome.succeeded {
        UserToolState::Succeeded
    } else {
        UserToolState::Failed
    }
}
