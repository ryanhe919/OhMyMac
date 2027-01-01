//! 实现 Apple Mail 进程防 TOCTOU 阻断、阻塞池异步执行、SQLite VACUUM 中断与原子回滚编排。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use omm_domain::{
    MaintenanceLogEvent, MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus,
};
use rusqlite::{Connection, InterruptHandle, OpenFlags};
use tokio::sync::mpsc;

use crate::mail_backup::{
    MailBackupSession, MailIndexLookup, find_mail_envelope_index, is_apple_mail_running,
    total_index_group_bytes,
};
use crate::memory_disk::format_bytes_compact;
use crate::runner::{MaintenanceCancelToken, emit_log};

/// 封装单次 Apple Mail 索引加速任务执行上下文与取消中断句柄槽位。
struct MailRunContext<'a, F> {
    operation_id: &'a str,
    started: Instant,
    logs: Vec<String>,
    cancel: &'a MaintenanceCancelToken,
    interrupt_slot: Arc<Mutex<Option<InterruptHandle>>>,
    on_log: &'a F,
}

impl<'a, F> MailRunContext<'a, F>
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    /// 向当前任务上下文记录并推送一条日志事件。
    fn log(&mut self, stream: &str, line: impl Into<String>) {
        emit_log(
            self.operation_id,
            MaintenanceTaskId::SpeedUpMail,
            stream,
            line,
            &mut self.logs,
            self.on_log,
        );
    }

    /// 登记当前 SQLite 连接中断句柄并在已取消时立即触发中断。
    fn register_interrupt(&self, handle: InterruptHandle) {
        if let Ok(mut guard) = self.interrupt_slot.lock() {
            *guard = Some(handle);
            if self.cancel.is_cancelled()
                && let Some(ref ih) = *guard
            {
                ih.interrupt();
            }
        }
    }

    /// 清除当前已结束的 SQLite 连接中断句柄。
    fn clear_interrupt(&self) {
        if let Ok(mut guard) = self.interrupt_slot.lock() {
            *guard = None;
        }
    }

    /// 基于当前上下文日志与耗时构造最终任务结果。
    fn finish(
        self,
        status: MaintenanceTaskStatus,
        summary: impl Into<String>,
        detail: String,
        metrics: (Option<String>, Option<String>),
        reclaimed_bytes: u64,
    ) -> MaintenanceTaskResult {
        MaintenanceTaskResult {
            task_id: MaintenanceTaskId::SpeedUpMail,
            status,
            summary: summary.into(),
            detail,
            before_metric: metrics.0,
            after_metric: metrics.1,
            reclaimed_bytes,
            duration_ms: self.started.elapsed().as_millis() as u64,
            requires_admin_elevation: false,
            logs: self.logs,
        }
    }
}

/// 在专用阻塞线程池中异步执行 Apple Mail 索引加速，支持流式日志回传与 SQLite 中断取消。
pub async fn execute_speed_up_mail_async<F>(
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let home = std::env::var_os("HOME").map(PathBuf::from);
    execute_speed_up_mail_in_home_async(home, is_apple_mail_running, operation_id, cancel, on_log)
        .await
}

/// 使用指定主目录与进程探测器在阻塞线程池中异步执行 Apple Mail 索引加速并支持取消中断。
pub(crate) async fn execute_speed_up_mail_in_home_async<F>(
    home: Option<PathBuf>,
    check_mail_running: fn() -> Result<bool, String>,
    operation_id: &str,
    cancel: &MaintenanceCancelToken,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let Some(home) = home else {
        return MaintenanceTaskResult {
            task_id: MaintenanceTaskId::SpeedUpMail,
            status: MaintenanceTaskStatus::Blocked,
            summary: "无法解析用户主目录 HOME".to_string(),
            detail: "未检测到 HOME 环境变量，跳过 Apple Mail 索引优化。".to_string(),
            before_metric: None,
            after_metric: None,
            reclaimed_bytes: 0,
            duration_ms: 0,
            requires_admin_elevation: false,
            logs: Vec::new(),
        };
    };

    let (tx, mut rx) = mpsc::unbounded_channel::<MaintenanceLogEvent>();
    let interrupt_slot: Arc<Mutex<Option<InterruptHandle>>> = Arc::new(Mutex::new(None));
    let watcher_slot = Arc::clone(&interrupt_slot);
    let watcher_cancel = cancel.clone();
    let interrupt_watcher = tokio::spawn(async move {
        watcher_cancel.cancelled().await;
        if let Ok(guard) = watcher_slot.lock()
            && let Some(ref handle) = *guard
        {
            handle.interrupt();
        }
    });

    let op_owned = operation_id.to_string();
    let blocking_cancel = cancel.clone();
    let blocking_slot = Arc::clone(&interrupt_slot);
    let mut handle = tokio::task::spawn_blocking(move || {
        execute_speed_up_mail_with_probe(
            &home,
            &check_mail_running,
            &blocking_cancel,
            blocking_slot,
            &op_owned,
            &|evt| {
                let _ = tx.send(evt);
            },
        )
    });

    let mut result: Option<MaintenanceTaskResult> = None;
    while result.is_none() {
        tokio::select! {
            maybe_evt = rx.recv() => {
                if let Some(evt) = maybe_evt {
                    on_log(evt);
                }
            }
            join_res = &mut handle => {
                result = Some(join_res.unwrap_or_else(|err| MaintenanceTaskResult {
                    task_id: MaintenanceTaskId::SpeedUpMail,
                    status: MaintenanceTaskStatus::Failed,
                    summary: "Apple Mail 优化任务执行异常".to_string(),
                    detail: format!("阻塞任务异常退出：{err}"),
                    before_metric: None,
                    after_metric: None,
                    reclaimed_bytes: 0,
                    duration_ms: 0,
                    requires_admin_elevation: false,
                    logs: Vec::new(),
                }));
            }
        }
    }

    while let Ok(evt) = rx.try_recv() {
        on_log(evt);
    }
    interrupt_watcher.abort();
    result.unwrap_or_else(|| MaintenanceTaskResult {
        task_id: MaintenanceTaskId::SpeedUpMail,
        status: MaintenanceTaskStatus::Failed,
        summary: "Apple Mail 优化未产生回执".to_string(),
        detail: "内部调度未返回结果".to_string(),
        before_metric: None,
        after_metric: None,
        reclaimed_bytes: 0,
        duration_ms: 0,
        requires_admin_elevation: false,
        logs: Vec::new(),
    })
}

/// 在指定主目录与固定运行态前提下执行 Apple Mail 备份、SQLite VACUUM、完整性校验与回滚。
pub fn execute_speed_up_mail_in<F>(
    home: &Path,
    is_mail_running: bool,
    operation_id: &str,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let cancel = MaintenanceCancelToken::new();
    let slot = Arc::new(Mutex::new(None));
    execute_speed_up_mail_with_probe(
        home,
        &|| Ok(is_mail_running),
        &cancel,
        slot,
        operation_id,
        on_log,
    )
}

/// 使用可注入进程探测器与取消令牌执行防 TOCTOU 的 Apple Mail 索引加速与回滚流程。
pub fn execute_speed_up_mail_with_probe<F, P>(
    home: &Path,
    check_mail_running: &P,
    cancel: &MaintenanceCancelToken,
    interrupt_slot: Arc<Mutex<Option<InterruptHandle>>>,
    operation_id: &str,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
    P: Fn() -> Result<bool, String>,
{
    let mut ctx = MailRunContext {
        operation_id,
        started: Instant::now(),
        logs: Vec::new(),
        cancel,
        interrupt_slot,
        on_log,
    };

    if ctx.cancel.is_cancelled() {
        return ctx.finish(
            MaintenanceTaskStatus::Cancelled,
            "维护任务已被用户取消",
            "在开始优化 Apple Mail 索引前收到取消信号。".to_string(),
            (None, None),
            0,
        );
    }

    match check_mail_running() {
        Ok(true) => {
            let msg = "请先退出 Apple Mail 再优化索引".to_string();
            ctx.log("status", &msg);
            return ctx.finish(
                MaintenanceTaskStatus::Blocked,
                "Apple Mail 正在运行，已安全阻止索引优化",
                msg,
                (None, None),
                0,
            );
        }
        Err(err) => {
            ctx.log("stderr", &err);
            return ctx.finish(
                MaintenanceTaskStatus::Blocked,
                "无法确认 Apple Mail 运行状态，已安全中止",
                err,
                (None, None),
                0,
            );
        }
        Ok(false) => {}
    }

    let index_path = match find_mail_envelope_index(home) {
        MailIndexLookup::Found(path) => path,
        MailIndexLookup::NotFound => {
            let msg = "未找到 Apple Mail Envelope Index，可能尚未启用本地邮箱。".to_string();
            ctx.log("status", &msg);
            return ctx.finish(
                MaintenanceTaskStatus::Blocked,
                "未检测到 Apple Mail 索引文件",
                msg,
                (None, None),
                0,
            );
        }
        MailIndexLookup::PermissionDenied(reason) => {
            let detail = format!(
                "{reason}。请在「系统设置 › 隐私与安全性 › 完全磁盘访问权限」中授予 OhMyMac 权限后重试。"
            );
            ctx.log("stderr", &detail);
            return ctx.finish(
                MaintenanceTaskStatus::Blocked,
                "缺少完全磁盘访问权限 (FDA)",
                detail,
                (None, None),
                0,
            );
        }
        MailIndexLookup::Unsafe(reason) => {
            ctx.log("stderr", &reason);
            return ctx.finish(
                MaintenanceTaskStatus::Blocked,
                "安全护栏拦截异常索引路径",
                reason,
                (None, None),
                0,
            );
        }
    };

    run_vacuum_with_backup(&index_path, check_mail_running, ctx)
}

/// 在 0700 同卷备份与二次运行态复检保护下执行 SQLite VACUUM、WAL 截断、显式关闭与回滚。
fn run_vacuum_with_backup<F, P>(
    index_path: &Path,
    check_mail_running: &P,
    mut ctx: MailRunContext<'_, F>,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
    P: Fn() -> Result<bool, String>,
{
    let before_bytes = total_index_group_bytes(index_path);
    let before_metric = Some(format!("索引大小 {}", format_bytes_compact(before_bytes)));
    ctx.log(
        "status",
        format!(
            "已定位 Envelope Index（{}），正在创建 0700 同卷备份…",
            format_bytes_compact(before_bytes)
        ),
    );

    let backup = match MailBackupSession::create(index_path) {
        Ok(session) => session,
        Err(err) => {
            ctx.log("stderr", &err);
            return ctx.finish(
                MaintenanceTaskStatus::Failed,
                "创建索引备份失败，未修改原文件",
                err,
                (before_metric, None),
                0,
            );
        }
    };

    if ctx.cancel.is_cancelled() {
        let _ = backup.cleanup();
        return ctx.finish(
            MaintenanceTaskStatus::Cancelled,
            "维护任务已被用户取消",
            "在执行 SQLite VACUUM 前收到取消信号，原索引未发生变更。".to_string(),
            (before_metric, None),
            0,
        );
    }

    if !matches!(check_mail_running(), Ok(false)) {
        let _ = backup.cleanup();
        let msg = "检测到 Apple Mail 已在优化前启动，已安全中止（未修改索引）".to_string();
        ctx.log("stderr", &msg);
        return ctx.finish(
            MaintenanceTaskStatus::Blocked,
            "Apple Mail 已启动，安全中止索引优化",
            msg,
            (before_metric, None),
            0,
        );
    }

    ctx.log("status", "正在执行 SQLite VACUUM、完整性校验与 WAL 刷盘…");
    if let Err(vacuum_err) = vacuum_and_verify_sqlite(index_path, &ctx) {
        return handle_vacuum_failure(
            backup,
            index_path,
            vacuum_err,
            before_metric,
            check_mail_running,
            ctx,
        );
    }

    let after_bytes = total_index_group_bytes(index_path);
    let reclaimed = before_bytes.saturating_sub(after_bytes);
    let before_text = format_bytes_compact(before_bytes);
    let after_text = format_bytes_compact(after_bytes);
    let reclaimed_text = format_bytes_compact(reclaimed);
    if let Err(clean_err) = backup.cleanup() {
        ctx.log("stderr", &clean_err);
    }
    ctx.log(
        "status",
        format!("Apple Mail 索引优化完成：{before_text} -> {after_text}（释放 {reclaimed_text}）"),
    );

    ctx.finish(
        MaintenanceTaskStatus::Succeeded,
        format!("已完成 Mail 索引压缩，释放 {reclaimed_text}"),
        format!(
            "通过 SQLite VACUUM、PRAGMA integrity_check、WAL 刷盘并显式关闭连接（{before_text} -> {after_text}）。"
        ),
        (before_metric, Some(format!("索引大小 {after_text}"))),
        reclaimed,
    )
}

/// 在 VACUUM 或校验失败时先复核 Apple Mail 未运行再执行原子回滚，回滚受阻时保留并上报备份路径。
fn handle_vacuum_failure<F, P>(
    backup: MailBackupSession,
    index_path: &Path,
    vacuum_err: String,
    before_metric: Option<String>,
    check_mail_running: &P,
    mut ctx: MailRunContext<'_, F>,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
    P: Fn() -> Result<bool, String>,
{
    let was_cancelled = ctx.cancel.is_cancelled();
    ctx.log("stderr", &vacuum_err);

    if !matches!(check_mail_running(), Ok(false)) {
        let detail = format!(
            "{vacuum_err}；回滚前检测到 Apple Mail 已启动（或状态不可确认），为防覆盖活跃邮箱已中止自动回滚，原始 0700 备份已完整保留于 {}",
            backup.backup_dir.display()
        );
        ctx.log("stderr", &detail);
        return ctx.finish(
            MaintenanceTaskStatus::Failed,
            "检测到 Apple Mail 运行，已保留原始备份供手动恢复",
            detail,
            (before_metric, None),
            0,
        );
    }

    match backup.restore(index_path) {
        Ok(()) => {
            if let Err(clean_err) = backup.cleanup() {
                ctx.log("stderr", &clean_err);
            }
            let status = if was_cancelled {
                MaintenanceTaskStatus::Cancelled
            } else {
                MaintenanceTaskStatus::Failed
            };
            let summary = if was_cancelled {
                "索引优化已取消并完整回滚原始索引"
            } else {
                "索引优化失败，已自动回滚原始索引"
            };
            let detail =
                format!("{vacuum_err}；已从同卷 0700 备份完整原子回滚原始 Envelope Index。");
            ctx.log("status", &detail);
            ctx.finish(status, summary, detail, (before_metric, None), 0)
        }
        Err(restore_err) => {
            let detail = format!(
                "{vacuum_err}；原子回滚亦失败（{restore_err}）；备份已完整保留于 {}",
                backup.backup_dir.display()
            );
            ctx.log("stderr", &detail);
            ctx.finish(
                MaintenanceTaskStatus::Failed,
                "索引优化与自动回滚失败，原始备份已保留",
                detail,
                (before_metric, None),
                0,
            )
        }
    }
}

/// 打开现有 SQLite 数据库执行 VACUUM、完整性校验、WAL 截断并显式关闭连接。
fn vacuum_and_verify_sqlite<F>(index_path: &Path, ctx: &MailRunContext<'_, F>) -> Result<(), String>
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let conn = Connection::open_with_flags(index_path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|err| format!("打开 Envelope Index SQLite 失败：{err}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|err| format!("配置 SQLite 超时失败：{err}"))?;
    ctx.register_interrupt(conn.get_interrupt_handle());

    let run_res = (|| -> Result<(), String> {
        conn.execute_batch("VACUUM;")
            .map_err(|err| format!("执行 SQLite VACUUM 失败：{err}"))?;
        let verdict: String = conn
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
            .map_err(|err| format!("执行 PRAGMA integrity_check 失败：{err}"))?;
        if !verdict.trim().eq_ignore_ascii_case("ok") {
            return Err(format!("SQLite 完整性校验未通过：{verdict}"));
        }
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|err| format!("执行 SQLite WAL 刷盘截断失败：{err}"))?;
        Ok(())
    })();

    ctx.clear_interrupt();
    if let Err(err) = run_res {
        let _ = conn.close();
        return Err(err);
    }
    conn.close()
        .map_err(|(_, err)| format!("显式关闭 Envelope Index SQLite 连接失败：{err}"))?;
    Ok(())
}
