//! 实时进程快照采集、显式子进程回收、ps 文本解析、CPU 耗时换算与应用包元数据关联模块。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use omm_domain::{DomainError, ProcessSample, ProcessSnapshot};
use omm_scanner::now_epoch_secs;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::process_guard::{ProcessIdentity, SelfProcessContext, evaluate_process_protection};

const PS_BINARY: &str = "/bin/ps"; // 系统进程快照采样命令绝对路径
const PS_TIMEOUT_SECS: u64 = 5; // 进程采样命令最长等待超时秒数
const BYTES_PER_KIB: u64 = 1024; // ps 输出常驻内存单位换算为字节的乘数
const HEAVY_CPU_TENTHS_THRESHOLD: u32 = 250; // 认定为高 CPU 负载进程的十分之一百分点阈值（25.0%）
const HEAVY_MEMORY_BYTES_THRESHOLD: u64 = 512 * 1024 * 1024; // 认定为高内存占用进程的字节阈值（512 MiB）
const MAX_ANCESTOR_HOPS: usize = 32; // 追溯自身进程祖先链时的最大父进程跳转层数
const DRAIN_ABORT_WAIT_MS: u64 = 200; // 子进程退出后等待输出排空协程结束的最大毫秒数

/// 解析单条 ps 原始文本行提取的基础进程字段。
struct RawPsRow {
    pid: u32,
    ppid: u32,
    uid: u32,
    user_name: String,
    cpu_percent_tenths: u32,
    memory_bytes: u64,
    cpu_time_secs: u64,
    command: String,
}

/// 异步快速采集用于菜单栏 Top-5 汇总的活跃进程列表（跳过高开销保护路径 canonicalize 判定）。
pub(crate) async fn sample_running_processes_for_metrics_async()
-> Result<ProcessSnapshot, DomainError> {
    let stdout = run_ps_command(&ps_all_args()).await?;
    let ctx = SelfProcessContext::current();
    Ok(parse_ps_output_with_options(&stdout, &ctx, false))
}

/// 异步采集当前全机活跃进程快照并完成高负载统计、完整祖先链与保护状态标注。
pub async fn sample_running_processes_async() -> Result<ProcessSnapshot, DomainError> {
    let stdout = run_ps_command(&ps_all_args()).await?;
    let ctx = SelfProcessContext::current();
    Ok(parse_ps_output_with_options(&stdout, &ctx, true))
}

/// 异步执行完整实时进程表采样，返回带实时祖先链上下文的指定 PID 采样记录。
pub async fn lookup_live_process_with_context_async(
    pid: u32,
) -> Result<(Option<ProcessSample>, SelfProcessContext), DomainError> {
    let stdout = run_ps_command(&ps_all_args()).await?;
    let base_ctx = SelfProcessContext::current();
    let raw_rows: Vec<RawPsRow> = stdout.lines().filter_map(parse_ps_line).collect();
    let parent_by_pid: HashMap<u32, u32> = raw_rows.iter().map(|r| (r.pid, r.ppid)).collect();
    let ancestors = collect_self_ancestor_pids(base_ctx.current_pid, &parent_by_pid);
    let enriched_ctx = base_ctx.with_ancestors(ancestors);
    let mut bundle_cache: HashMap<PathBuf, (Option<String>, Option<String>)> = HashMap::new();
    let found = raw_rows
        .into_iter()
        .find(|row| row.pid == pid)
        .map(|row| build_process_sample(row, &enriched_ctx, &mut bundle_cache, true));
    Ok((found, enriched_ctx))
}

/// 异步查询单个指定 PID 的实时进程采样信息以便终止前二次核验身份。
pub async fn lookup_live_process_async(pid: u32) -> Result<Option<ProcessSample>, DomainError> {
    let (sample, _) = lookup_live_process_with_context_async(pid).await?;
    Ok(sample)
}

/// 解析 ps 命令标准输出文本并构建包含高负载统计与保护标记的进程快照。
pub fn parse_ps_output(text: &str, ctx: &SelfProcessContext) -> ProcessSnapshot {
    parse_ps_output_with_options(text, ctx, true)
}

/// 按是否需要完整安全保护评估的选项解析 ps 输出文本，供指标快速路径复用。
fn parse_ps_output_with_options(
    text: &str,
    ctx: &SelfProcessContext,
    evaluate_protection: bool,
) -> ProcessSnapshot {
    let raw_rows: Vec<RawPsRow> = text.lines().filter_map(parse_ps_line).collect();
    let parent_by_pid: HashMap<u32, u32> = raw_rows.iter().map(|r| (r.pid, r.ppid)).collect();
    let self_ancestors = collect_self_ancestor_pids(ctx.current_pid, &parent_by_pid);
    let enriched_ctx = ctx.clone().with_ancestors(self_ancestors);
    let mut bundle_cache: HashMap<PathBuf, (Option<String>, Option<String>)> = HashMap::new();

    let mut processes = Vec::with_capacity(raw_rows.len());
    let mut heavy_cpu_count: u32 = 0;
    let mut heavy_memory_count: u32 = 0;

    for row in raw_rows {
        let sample =
            build_process_sample(row, &enriched_ctx, &mut bundle_cache, evaluate_protection);
        if sample.cpu_percent_tenths >= HEAVY_CPU_TENTHS_THRESHOLD {
            heavy_cpu_count = heavy_cpu_count.saturating_add(1);
        }
        if sample.memory_bytes >= HEAVY_MEMORY_BYTES_THRESHOLD {
            heavy_memory_count = heavy_memory_count.saturating_add(1);
        }
        processes.push(sample);
    }

    processes.sort_by(|lhs, rhs| {
        rhs.cpu_percent_tenths
            .cmp(&lhs.cpu_percent_tenths)
            .then_with(|| rhs.memory_bytes.cmp(&lhs.memory_bytes))
            .then_with(|| lhs.pid.cmp(&rhs.pid))
    });

    let total_process_count = processes.len() as u32;
    ProcessSnapshot {
        processes,
        heavy_cpu_count,
        heavy_memory_count,
        total_process_count,
        sampled_at_epoch_secs: now_epoch_secs(),
    }
}

/// 将 ps 命令输出的累计 CPU 耗时文本解析为整数秒数。
pub fn parse_ps_cpu_time_secs(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let (days, rest) = match trimmed.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().unwrap_or(0), r),
        None => (0, trimmed),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let hms_secs = match parts.as_slice() {
        [mm, ss] => {
            let mins = mm.parse::<u64>().unwrap_or(0);
            let secs = ss
                .split('.')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            mins.saturating_mul(60).saturating_add(secs)
        }
        [hh, mm, ss] => {
            let hours = hh.parse::<u64>().unwrap_or(0);
            let mins = mm.parse::<u64>().unwrap_or(0);
            let secs = ss
                .split('.')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            hours
                .saturating_mul(3600)
                .saturating_add(mins.saturating_mul(60))
                .saturating_add(secs)
        }
        _ => 0,
    };
    days.saturating_mul(86_400).saturating_add(hms_secs)
}

/// 从任意位于 .app/Contents/ 子树下的路径中提取所属的 .app 应用包根目录。
pub(crate) fn extract_enclosing_app_bundle(exec_path: &str) -> Option<PathBuf> {
    let lower = exec_path.to_ascii_lowercase();
    let marker = ".app/contents/";
    let idx = lower.find(marker)?;
    let bundle_slice = &exec_path[..idx + 4];
    if bundle_slice.is_empty() {
        return None;
    }
    Some(PathBuf::from(bundle_slice))
}

/// 返回全量进程采样使用的 macOS 平台 ps 参数数组（含数值型 uid 列）。
#[cfg(target_os = "macos")]
fn ps_all_args() -> [&'static str; 2] {
    ["-axo", "pid=,ppid=,uid=,user=,pcpu=,rss=,time=,comm="]
}

/// 返回非 macOS 平台上全量进程采样使用的 ps 参数数组（含数值型 uid 列）。
#[cfg(not(target_os = "macos"))]
fn ps_all_args() -> [&'static str; 2] {
    ["-eo", "pid=,ppid=,uid=,user=,pcpu=,rss=,time=,comm="]
}

/// 通过并发管道排空与超时显式 kill/wait 回收子进程的方式异步执行 ps 命令。
async fn run_ps_command(args: &[&str]) -> Result<String, DomainError> {
    run_ps_command_with_bin(
        Path::new(PS_BINARY),
        args,
        Duration::from_secs(PS_TIMEOUT_SECS),
    )
    .await
}

/// 使用指定 ps 可执行路径与超时上限异步采集进程列表并回收子进程。
pub(crate) async fn run_ps_command_with_bin(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, DomainError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| DomainError::ProviderFailure {
        provider: "process_monitor".to_string(),
        message: format!("无法启动 ps 采样进程：{err}"),
    })?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| DomainError::ProviderFailure {
            provider: "process_monitor".to_string(),
            message: "无法获取 ps 标准输出管道".to_string(),
        })?;

    let reader_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    let status = match wait_res {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            reader_task.abort();
            return Err(DomainError::ProviderFailure {
                provider: "process_monitor".to_string(),
                message: format!("等待 ps 子进程退出失败：{err}"),
            });
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            reader_task.abort();
            return Err(DomainError::ProviderFailure {
                provider: "process_monitor".to_string(),
                message: "采集进程快照超时".to_string(),
            });
        }
    };

    let bytes =
        match tokio::time::timeout(Duration::from_millis(DRAIN_ABORT_WAIT_MS), reader_task).await {
            Ok(Ok(buf)) => buf,
            _ => Vec::new(),
        };

    if !status.success() {
        return Err(DomainError::ProviderFailure {
            provider: "process_monitor".to_string(),
            message: format!("ps 命令执行失败（退出码：{:?}）", status.code()),
        });
    }

    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// 解析单行 ps 文本输出并保留包含空格的完整命令路径列。
fn parse_ps_line(line: &str) -> Option<RawPsRow> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let (pid_str, rest) = split_next_token(trimmed)?;
    let (ppid_str, rest) = split_next_token(rest)?;
    let (uid_str, rest) = split_next_token(rest)?;
    let (user_str, rest) = split_next_token(rest)?;
    let (pcpu_str, rest) = split_next_token(rest)?;
    let (rss_str, rest) = split_next_token(rest)?;
    let (time_str, rest) = split_next_token(rest)?;
    let command = rest.trim().to_string();
    if command.is_empty() {
        return None;
    }

    let pid = pid_str.parse::<u32>().ok()?;
    let ppid = ppid_str.parse::<u32>().ok()?;
    let uid = uid_str.parse::<u32>().ok()?;
    let cpu_float = pcpu_str.replace(',', ".").parse::<f64>().unwrap_or(0.0);
    let cpu_percent_tenths = if cpu_float.is_finite() && cpu_float > 0.0 {
        (cpu_float * 10.0).round() as u32
    } else {
        0
    };
    let rss_kib = rss_str.parse::<u64>().unwrap_or(0);
    let memory_bytes = rss_kib.saturating_mul(BYTES_PER_KIB);
    let cpu_time_secs = parse_ps_cpu_time_secs(time_str);

    Some(RawPsRow {
        pid,
        ppid,
        uid,
        user_name: user_str.to_string(),
        cpu_percent_tenths,
        memory_bytes,
        cpu_time_secs,
        command,
    })
}

/// 从字符串头部切分出下一个非空白词元及剩余文本。
fn split_next_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx..])),
        None => Some((trimmed, "")),
    }
}

/// 将原始 ps 行组装为包含应用包元数据与可选保护判定的领域进程采样记录。
fn build_process_sample(
    row: RawPsRow,
    ctx: &SelfProcessContext,
    bundle_cache: &mut HashMap<PathBuf, (Option<String>, Option<String>)>,
    evaluate_protection: bool,
) -> ProcessSample {
    let executable_path = if row.command.starts_with('/') {
        Some(row.command.clone())
    } else {
        None
    };
    let basename = Path::new(&row.command)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&row.command)
        .to_string();

    let is_gui_app = executable_path
        .as_deref()
        .is_some_and(|p| p.to_ascii_lowercase().contains(".app/contents/macos/"));
    let app_bundle = executable_path
        .as_deref()
        .and_then(extract_enclosing_app_bundle);
    let (bundle_display_name, bundle_id) = match app_bundle {
        Some(ref bundle_path) => cached_bundle_identity(bundle_path, bundle_cache),
        None => (None, None),
    };
    let name = bundle_display_name.unwrap_or(basename);

    let (is_system_protected, is_self_process, protection_reason) = if evaluate_protection {
        let verdict = evaluate_process_protection(
            ProcessIdentity {
                pid: row.pid,
                uid: Some(row.uid),
                name: &name,
                executable_path: executable_path.as_deref(),
                bundle_id: bundle_id.as_deref(),
                user_name: &row.user_name,
            },
            ctx,
        );
        (
            verdict.is_system_protected,
            verdict.is_self_process,
            verdict.reason,
        )
    } else {
        (false, false, None)
    };

    ProcessSample {
        pid: row.pid,
        ppid: row.ppid,
        uid: Some(row.uid),
        name,
        executable_path,
        bundle_id,
        user_name: row.user_name,
        cpu_percent_tenths: row.cpu_percent_tenths,
        memory_bytes: row.memory_bytes,
        cpu_time_secs: row.cpu_time_secs,
        is_system_protected,
        is_self_process,
        is_gui_app,
        protection_reason,
    }
}

/// 按进程级 `(bundle_path, Info.plist mtime)` 持久化缓存展示名与 Bundle ID，避免每 1.5 秒重读 plist 与描述文件。
fn cached_bundle_identity(
    bundle_path: &Path,
    cache: &mut HashMap<PathBuf, (Option<String>, Option<String>)>,
) -> (Option<String>, Option<String>) {
    if let Some(existing) = cache.get(bundle_path) {
        return existing.clone();
    }
    type GlobalEntry = (Option<i64>, (Option<String>, Option<String>));
    static GLOBAL_BUNDLE_CACHE: std::sync::OnceLock<
        std::sync::Mutex<HashMap<PathBuf, GlobalEntry>>,
    > = std::sync::OnceLock::new();

    let plist_path = bundle_path.join("Contents/Info.plist");
    let plist_mtime = omm_scanner::mtime_epoch_secs(&plist_path);
    let global = GLOBAL_BUNDLE_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    if let Ok(guard) = global.lock()
        && let Some((cached_mtime, val)) = guard.get(bundle_path)
        && *cached_mtime == plist_mtime
    {
        cache.insert(bundle_path.to_path_buf(), val.clone());
        return val.clone();
    }
    let info = omm_scanner::read_app_bundle_plist_info(bundle_path);
    let fallback_name = bundle_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(ToOwned::to_owned);
    let identity = (
        info.as_ref()
            .and_then(|i| i.display_name.clone())
            .or(fallback_name),
        info.and_then(|i| i.bundle_id),
    );
    if let Ok(mut guard) = global.lock() {
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(bundle_path.to_path_buf(), (plist_mtime, identity.clone()));
    }
    cache.insert(bundle_path.to_path_buf(), identity.clone());
    identity
}

/// 沿父进程编号映射表追溯当前进程的有界祖先 PID 集合。
pub(crate) fn collect_self_ancestor_pids(
    current_pid: u32,
    parent_by_pid: &HashMap<u32, u32>,
) -> HashSet<u32> {
    let mut ancestors = HashSet::new();
    let mut cursor = current_pid;
    for _ in 0..MAX_ANCESTOR_HOPS {
        let Some(&ppid) = parent_by_pid.get(&cursor) else {
            break;
        };
        if ppid <= 1 || !ancestors.insert(ppid) {
            break;
        }
        cursor = ppid;
    }
    ancestors
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 ps 输出解析能处理带空格路径、数值 UID 判定、祖先链自保护与高负载排序。
    #[test]
    fn parse_ps_output_handles_spaces_numeric_uid_ancestors_and_sorting() {
        let sample_out = "\
    1     0     0 root               0.1   12000   12:34.56 /sbin/launchd
  168     1    88 _windowserver     14.5  210000 1-02:03:04 /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer
 4000     1   501 demo               0.4   32000   00:15.00 /usr/local/bin/grandparent-runner
 4001  4000   501 demo               0.5   32000   00:10.00 /usr/local/bin/parent-runner
55555  4001   501 demo               0.6   32000   00:05.00 /usr/local/bin/self-proc
 9102     1   501 demo             148.6 1048576   05:10.22 /Applications/Visual Studio Code.app/Contents/MacOS/Electron
 9204     1   502 bob                2.3   65536   00:12.00 /usr/local/bin/other-user-worker
";
        let ctx = SelfProcessContext {
            current_pid: 55555,
            parent_pid: 4001,
            ancestor_pids: HashSet::new(),
            effective_uid: 501,
            current_user: Some("demo".to_string()),
            self_bundle_lower: Some("/applications/ohmymac.app".to_string()),
        };

        let snapshot = parse_ps_output(sample_out, &ctx);
        assert_eq!(snapshot.total_process_count, 7);
        assert_eq!(snapshot.heavy_cpu_count, 1);
        assert_eq!(snapshot.heavy_memory_count, 1);
        assert_eq!(snapshot.processes[0].pid, 9102);
        assert_eq!(snapshot.processes[0].uid, Some(501));
        assert!(!snapshot.processes[0].is_system_protected);

        let grandparent = snapshot.processes.iter().find(|p| p.pid == 4000);
        assert!(grandparent.is_some_and(|p| p.is_self_process && p.is_system_protected));

        let other_uid = snapshot.processes.iter().find(|p| p.pid == 9204);
        assert!(other_uid.is_some_and(|p| p.is_system_protected));
    }

    /// 验证 extract_enclosing_app_bundle 覆盖 MacOS、Library 与 Helpers 等全部 .app/Contents 子路径。
    #[test]
    fn extract_enclosing_app_bundle_matches_any_contents_subpath() {
        assert_eq!(
            extract_enclosing_app_bundle("/Applications/Foo.app/Contents/MacOS/Foo"),
            Some(PathBuf::from("/Applications/Foo.app"))
        );
        assert_eq!(
            extract_enclosing_app_bundle(
                "/Applications/Foo.app/Contents/Library/LaunchAgents/com.foo.plist"
            ),
            Some(PathBuf::from("/Applications/Foo.app"))
        );
        assert_eq!(
            extract_enclosing_app_bundle("/Applications/Foo.app/Contents/Helpers/HelperBin"),
            Some(PathBuf::from("/Applications/Foo.app"))
        );
    }

    /// 验证多种格式累计 CPU 耗时字符串可被精确换算为秒数。
    #[test]
    fn parse_ps_cpu_time_secs_supports_mm_ss_hh_mm_ss_and_days() {
        assert_eq!(parse_ps_cpu_time_secs("0:05.42"), 5);
        assert_eq!(parse_ps_cpu_time_secs("56:39.03"), 56 * 60 + 39);
        assert_eq!(parse_ps_cpu_time_secs("01:02:03"), 3600 + 120 + 3);
        assert_eq!(parse_ps_cpu_time_secs("2-01:00:10"), 2 * 86_400 + 3610);
        assert_eq!(parse_ps_cpu_time_secs(""), 0);
    }
}
