//! 实现 Apple Mail 进程安全阻断、索引定位、SQLite VACUUM 压缩与完整性校验编排。

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use omm_domain::{
    MaintenanceLogEvent, MaintenanceTaskId, MaintenanceTaskResult, MaintenanceTaskStatus,
};
use omm_scanner::run_command_output_sync;
use rusqlite::{Connection, OpenFlags};

use crate::mail_backup::{ENVELOPE_INDEX_NAME, MailBackupSession, total_index_group_bytes};
use crate::memory_disk::format_bytes_compact;
use crate::runner::emit_log;

const PS_BIN: &str = "/bin/ps"; // 查询当前运行进程的绝对路径
const PS_TIMEOUT: Duration = Duration::from_secs(5); // 进程探测超时时间
const MAIL_ROOT_REL: &str = "Library/Mail"; // Apple Mail 本地数据根目录相对路径

/// 表示定位 Apple Mail Envelope Index 时的检测结果分类。
#[derive(Debug, PartialEq, Eq)]
pub enum MailIndexLookup {
    /// 成功定位到受控且非符号链接的 Envelope Index 规范路径。
    Found(PathBuf),
    /// 未检测到本地 Apple Mail 索引文件。
    NotFound,
    /// 访问 ~/Library/Mail 遇到系统隐私或完全磁盘访问权限受限。
    PermissionDenied(String),
    /// 索引文件或父目录存在符号链接逃逸等安全异常。
    Unsafe(String),
}

/// 封装单次 Apple Mail 索引加速任务执行上下文。
struct MailRunContext<'a, F> {
    operation_id: &'a str,
    started: Instant,
    logs: Vec<String>,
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

/// 检测当前系统是否存在正在运行的 Apple Mail 进程。
pub fn is_apple_mail_running() -> Result<bool, String> {
    let output = run_command_output_sync(Path::new(PS_BIN), &["-axo", "comm="], PS_TIMEOUT)?;
    if !output.status.success() {
        return Err(format!(
            "检测 Apple Mail 运行状态失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_ps_for_apple_mail(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// 解析 ps -axo comm= 输出以准确识别 Apple Mail 进程（避免误判其他含 mail 字样进程）。
pub fn parse_ps_for_apple_mail(stdout: &str) -> bool {
    stdout.lines().any(|raw_line| {
        let trimmed = raw_line.trim();
        trimmed == "Mail" || trimmed.ends_with("/Mail.app/Contents/MacOS/Mail")
    })
}

/// 在指定用户主目录下定位最新版本的非符号链接 Envelope Index 数据库文件。
pub fn find_mail_envelope_index(home: &Path) -> MailIndexLookup {
    let mail_root = home.join(MAIL_ROOT_REL);
    let root_meta = match fs::symlink_metadata(&mail_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return MailIndexLookup::NotFound,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return MailIndexLookup::PermissionDenied(format!(
                "访问 {} 权限不足（需要完全磁盘访问权限 FDA）",
                mail_root.display()
            ));
        }
        Err(err) => return MailIndexLookup::Unsafe(format!("无法访问 Mail 目录：{err}")),
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return MailIndexLookup::Unsafe(
            "安全护栏拦截：~/Library/Mail 为符号链接或非目录".to_string(),
        );
    }
    let canon_root = match fs::canonicalize(&mail_root) {
        Ok(path) => path,
        Err(err) => return MailIndexLookup::Unsafe(format!("无法规范化 Mail 目录：{err}")),
    };

    let entries = match fs::read_dir(&canon_root) {
        Ok(iter) => iter,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return MailIndexLookup::PermissionDenied(format!(
                "读取 {} 权限不足（需要完全磁盘访问权限 FDA）",
                canon_root.display()
            ));
        }
        Err(err) => return MailIndexLookup::Unsafe(format!("无法列举 Mail 版本目录：{err}")),
    };

    let mut version_dirs: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(version) = parse_mail_version_number(&path) {
            version_dirs.push((version, path));
        }
    }
    version_dirs.sort_by_key(|entry| std::cmp::Reverse(entry.0));

    for (_, version_dir) in version_dirs {
        match inspect_version_envelope_index(&canon_root, &version_dir) {
            MailIndexLookup::NotFound => continue,
            other => return other,
        }
    }
    MailIndexLookup::NotFound
}

/// 对当前用户主目录执行完整 Apple Mail 索引加速例程（先强校验 Mail 未运行）。
pub fn execute_speed_up_mail<F>(operation_id: &str, on_log: &F) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let mut ctx = MailRunContext {
        operation_id,
        started: Instant::now(),
        logs: Vec::new(),
        on_log,
    };
    let running = match is_apple_mail_running() {
        Ok(val) => val,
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
    };
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return ctx.finish(
            MaintenanceTaskStatus::Blocked,
            "无法解析用户主目录 HOME",
            "未检测到 HOME 环境变量，跳过 Apple Mail 索引优化。".to_string(),
            (None, None),
            0,
        );
    };
    execute_speed_up_mail_in(&home, running, operation_id, on_log)
}

/// 在指定主目录与运行态前提下执行 Apple Mail 备份、SQLite VACUUM、完整性校验与失败原子回滚。
pub fn execute_speed_up_mail_in<F>(
    home: &Path,
    is_mail_running: bool,
    operation_id: &str,
    on_log: &F,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    let mut ctx = MailRunContext {
        operation_id,
        started: Instant::now(),
        logs: Vec::new(),
        on_log,
    };

    if is_mail_running {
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

    run_vacuum_with_backup(&index_path, ctx)
}

/// 在 0700 同卷备份保护下执行 SQLite VACUUM 与完整性校验并在任何错误时回滚。
fn run_vacuum_with_backup<F>(
    index_path: &Path,
    mut ctx: MailRunContext<'_, F>,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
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

    ctx.log(
        "status",
        "正在执行 SQLite VACUUM 与 PRAGMA integrity_check…",
    );
    if let Err(vacuum_err) = vacuum_and_verify_sqlite(index_path) {
        return handle_vacuum_failure(backup, index_path, vacuum_err, before_metric, ctx);
    }

    let after_bytes = total_index_group_bytes(index_path);
    let reclaimed = before_bytes.saturating_sub(after_bytes);
    let after_metric = Some(format!("索引大小 {}", format_bytes_compact(after_bytes)));

    if let Err(clean_err) = backup.cleanup() {
        ctx.log("stderr", &clean_err);
    }
    ctx.log(
        "status",
        format!(
            "Apple Mail 索引优化完成：{} -> {}（释放 {}）",
            format_bytes_compact(before_bytes),
            format_bytes_compact(after_bytes),
            format_bytes_compact(reclaimed)
        ),
    );

    ctx.finish(
        MaintenanceTaskStatus::Succeeded,
        format!(
            "已完成 Mail 索引压缩，释放 {}",
            format_bytes_compact(reclaimed)
        ),
        format!(
            "通过 SQLite VACUUM 重建并通过 PRAGMA integrity_check 完整性校验（{} -> {}）。",
            format_bytes_compact(before_bytes),
            format_bytes_compact(after_bytes)
        ),
        (before_metric, after_metric),
        reclaimed,
    )
}

/// 在 VACUUM 或完整性校验失败时触发原子回滚，并在回滚失败时保留并上报备份路径。
fn handle_vacuum_failure<F>(
    backup: MailBackupSession,
    index_path: &Path,
    vacuum_err: String,
    before_metric: Option<String>,
    mut ctx: MailRunContext<'_, F>,
) -> MaintenanceTaskResult
where
    F: Fn(MaintenanceLogEvent) + Send + Sync,
{
    ctx.log("stderr", &vacuum_err);
    match backup.restore(index_path) {
        Ok(()) => {
            if let Err(clean_err) = backup.cleanup() {
                ctx.log("stderr", &clean_err);
            }
            let detail =
                format!("{vacuum_err}；已从同卷 0700 备份完整原子回滚原始 Envelope Index。");
            ctx.log("status", &detail);
            ctx.finish(
                MaintenanceTaskStatus::Failed,
                "索引优化失败，已自动回滚原始索引",
                detail,
                (before_metric, None),
                0,
            )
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

/// 打开现有 SQLite 数据库执行 VACUUM 压缩并运行 PRAGMA integrity_check 完整性验证。
fn vacuum_and_verify_sqlite(index_path: &Path) -> Result<(), String> {
    let conn = Connection::open_with_flags(index_path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|err| format!("打开 Envelope Index SQLite 失败：{err}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|err| format!("配置 SQLite 超时失败：{err}"))?;
    conn.execute_batch("VACUUM;")
        .map_err(|err| format!("执行 SQLite VACUUM 失败：{err}"))?;
    let verdict: String = conn
        .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
        .map_err(|err| format!("执行 PRAGMA integrity_check 失败：{err}"))?;
    if !verdict.trim().eq_ignore_ascii_case("ok") {
        return Err(format!("SQLite 完整性校验未通过：{verdict}"));
    }
    Ok(())
}

/// 校验单个 V* 版本目录下的 MailData/Envelope Index 合法性与规范路径归属。
fn inspect_version_envelope_index(canon_root: &Path, version_dir: &Path) -> MailIndexLookup {
    let Ok(vmeta) = fs::symlink_metadata(version_dir) else {
        return MailIndexLookup::NotFound;
    };
    if vmeta.file_type().is_symlink() || !vmeta.is_dir() {
        return MailIndexLookup::NotFound;
    }
    let index_path = version_dir.join("MailData").join(ENVELOPE_INDEX_NAME);
    match fs::symlink_metadata(&index_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            MailIndexLookup::Unsafe(format!("安全护栏拦截：{} 为符号链接", index_path.display()))
        }
        Ok(meta) if meta.is_file() => match fs::canonicalize(&index_path) {
            Ok(canon) if canon.starts_with(canon_root) => MailIndexLookup::Found(canon),
            Ok(canon) => MailIndexLookup::Unsafe(format!(
                "安全护栏拦截：索引规范路径逃逸出 Mail 目录（{}）",
                canon.display()
            )),
            Err(err) => MailIndexLookup::Unsafe(format!("无法规范化索引路径：{err}")),
        },
        Ok(_) => MailIndexLookup::NotFound,
        Err(err) if err.kind() == ErrorKind::NotFound => MailIndexLookup::NotFound,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            MailIndexLookup::PermissionDenied(format!(
                "读取 {} 权限不足（需要完全磁盘访问权限 FDA）",
                index_path.display()
            ))
        }
        Err(err) => MailIndexLookup::Unsafe(format!("读取索引元数据失败：{err}")),
    }
}

/// 解析形如 V10、V11 的 Apple Mail 版本目录号。
fn parse_mail_version_number(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix('V')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}
