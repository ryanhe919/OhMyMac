//! 实时进程快照采集、ps 文本解析、CPU 耗时换算与应用包元数据关联模块。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use omm_domain::{DomainError, ProcessSample, ProcessSnapshot};
use omm_scanner::now_epoch_secs;
use tokio::process::Command;

use crate::process_guard::{
    SelfProcessContext, evaluate_process_protection, is_ohmymac_self_target, protected_verdict,
};

const PS_BINARY: &str = "/bin/ps"; // 系统进程快照采样命令绝对路径
const PS_TIMEOUT_SECS: u64 = 5; // 进程采样命令最长等待超时秒数
const BYTES_PER_KIB: u64 = 1024; // ps 输出常驻内存单位换算为字节的乘数
const HEAVY_CPU_TENTHS_THRESHOLD: u32 = 250; // 认定为高 CPU 负载进程的十分之一百分点阈值（25.0%）
const HEAVY_MEMORY_BYTES_THRESHOLD: u64 = 512 * 1024 * 1024; // 认定为高内存占用进程的字节阈值（512 MiB）
const MAX_ANCESTOR_HOPS: usize = 32; // 追溯自身进程祖先链时的最大父进程跳转层数

/// 解析单条 ps 原始文本行提取的基础进程字段。
struct RawPsRow {
    pid: u32,
    ppid: u32,
    user_name: String,
    cpu_percent_tenths: u32,
    memory_bytes: u64,
    cpu_time_secs: u64,
    command: String,
}

/// 异步采集当前全机活跃进程快照并完成高负载统计与保护状态标注。
pub async fn sample_running_processes_async() -> Result<ProcessSnapshot, DomainError> {
    let stdout = run_ps_command(&ps_all_args()).await?;
    let ctx = SelfProcessContext::current();
    Ok(parse_ps_output(&stdout, &ctx))
}

/// 异步查询单个指定 PID 的实时进程采样信息以便终止前二次核验身份。
pub async fn lookup_live_process_async(pid: u32) -> Result<Option<ProcessSample>, DomainError> {
    let pid_arg = pid.to_string();
    let args = ps_single_pid_args(&pid_arg);
    let stdout = run_ps_command(&args).await?;
    let ctx = SelfProcessContext::current();
    let snapshot = parse_ps_output(&stdout, &ctx);
    Ok(snapshot.processes.into_iter().find(|proc| proc.pid == pid))
}

/// 解析 ps 命令标准输出文本并构建包含高负载统计与保护标记的进程快照。
pub fn parse_ps_output(text: &str, ctx: &SelfProcessContext) -> ProcessSnapshot {
    let raw_rows: Vec<RawPsRow> = text.lines().filter_map(parse_ps_line).collect();
    let parent_by_pid: HashMap<u32, u32> = raw_rows.iter().map(|r| (r.pid, r.ppid)).collect();
    let self_ancestors = collect_self_ancestor_pids(ctx.current_pid, &parent_by_pid);
    let mut bundle_cache: HashMap<PathBuf, (Option<String>, Option<String>)> = HashMap::new();

    let mut processes = Vec::with_capacity(raw_rows.len());
    let mut heavy_cpu_count: u32 = 0;
    let mut heavy_memory_count: u32 = 0;

    for row in raw_rows {
        let sample = build_process_sample(row, ctx, &self_ancestors, &mut bundle_cache);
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

/// 从可执行路径中提取所属的 .app 应用包根目录。
pub(crate) fn extract_enclosing_app_bundle(exec_path: &str) -> Option<PathBuf> {
    let lower = exec_path.to_ascii_lowercase();
    let marker = ".app/contents/macos/";
    let idx = lower.find(marker)?;
    let bundle_slice = &exec_path[..idx + 4];
    if bundle_slice.is_empty() {
        return None;
    }
    Some(PathBuf::from(bundle_slice))
}

/// 返回全量进程采样使用的 macOS 平台 ps 参数数组。
#[cfg(target_os = "macos")]
fn ps_all_args() -> [&'static str; 2] {
    ["-axo", "pid=,ppid=,user=,pcpu=,rss=,time=,comm="]
}

/// 返回非 macOS 平台上全量进程采样使用的 ps 参数数组。
#[cfg(not(target_os = "macos"))]
fn ps_all_args() -> [&'static str; 2] {
    ["-eo", "pid=,ppid=,user=,pcpu=,rss=,time=,comm="]
}

/// 返回按单 PID 精确查询使用的 ps 参数数组。
fn ps_single_pid_args(pid_arg: &str) -> [&str; 4] {
    [
        "-p",
        pid_arg,
        "-o",
        "pid=,ppid=,user=,pcpu=,rss=,time=,comm=",
    ]
}

/// 以有界超时和零句柄泄漏方式异步运行 ps 子进程并捕获标准输出文本。
async fn run_ps_command(args: &[&str]) -> Result<String, DomainError> {
    let mut cmd = Command::new(PS_BINARY);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(PS_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| DomainError::ProviderFailure {
            provider: "process_monitor".to_string(),
            message: "采集进程快照超时".to_string(),
        })?
        .map_err(|err| DomainError::ProviderFailure {
            provider: "process_monitor".to_string(),
            message: format!("无法运行 ps 采样进程：{err}"),
        })?;

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// 解析单行 ps 文本输出并保留包含空格的完整命令路径列。
fn parse_ps_line(line: &str) -> Option<RawPsRow> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let (pid_str, rest) = split_next_token(trimmed)?;
    let (ppid_str, rest) = split_next_token(rest)?;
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

/// 将原始 ps 行组装为包含应用包元数据与保护判定的领域进程采样记录。
fn build_process_sample(
    row: RawPsRow,
    ctx: &SelfProcessContext,
    self_ancestors: &HashSet<u32>,
    bundle_cache: &mut HashMap<PathBuf, (Option<String>, Option<String>)>,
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

    let app_bundle = executable_path
        .as_deref()
        .and_then(extract_enclosing_app_bundle);
    let is_gui_app = app_bundle.is_some();
    let (bundle_display_name, bundle_id) = match app_bundle {
        Some(ref bundle_path) => cached_bundle_identity(bundle_path, bundle_cache),
        None => (None, None),
    };
    let name = bundle_display_name.unwrap_or(basename);

    let mut verdict = evaluate_process_protection(
        row.pid,
        &name,
        executable_path.as_deref(),
        bundle_id.as_deref(),
        &row.user_name,
        ctx,
    );
    if !verdict.is_self_process
        && self_ancestors.contains(&row.pid)
        && is_ohmymac_self_target(&name, executable_path.as_deref(), bundle_id.as_deref(), ctx)
    {
        verdict = protected_verdict(true, "OhMyMac 父级应用进程不可终止");
    }

    ProcessSample {
        pid: row.pid,
        ppid: row.ppid,
        name,
        executable_path,
        bundle_id,
        user_name: row.user_name,
        cpu_percent_tenths: row.cpu_percent_tenths,
        memory_bytes: row.memory_bytes,
        cpu_time_secs: row.cpu_time_secs,
        is_system_protected: verdict.is_system_protected,
        is_self_process: verdict.is_self_process,
        is_gui_app,
        protection_reason: verdict.reason,
    }
}

/// 读取并缓存单个 .app 应用包的展示名称与 Bundle ID 避免重复解析 Info.plist。
fn cached_bundle_identity(
    bundle_path: &Path,
    cache: &mut HashMap<PathBuf, (Option<String>, Option<String>)>,
) -> (Option<String>, Option<String>) {
    if let Some(existing) = cache.get(bundle_path) {
        return existing.clone();
    }
    let meta = omm_scanner::parse_app_bundle_metadata(bundle_path);
    let fallback_name = bundle_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(ToOwned::to_owned);
    let identity = (meta.display_name.or(fallback_name), meta.bundle_id);
    cache.insert(bundle_path.to_path_buf(), identity.clone());
    identity
}

/// 沿父进程编号映射表追溯当前进程的有界祖先 PID 集合。
fn collect_self_ancestor_pids(current_pid: u32, parent_by_pid: &HashMap<u32, u32>) -> HashSet<u32> {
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

    /// 验证 ps 输出解析能处理带空格路径、准确计算 CPU 与内存并排序标注保护状态。
    #[test]
    fn parse_ps_output_handles_spaces_sorts_heavy_first_and_marks_protected() {
        let sample_out = "\
    1     0 root               0.1   12000   12:34.56 /sbin/launchd
  168     1 _windowserver     14.5  210000 1-02:03:04 /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer
 9102     1 demo             148.6 1048576   05:10.22 /Applications/Visual Studio Code.app/Contents/MacOS/Electron
 9204     1 demo               2.3   65536   00:12.00 /usr/local/bin/custom-worker
";
        let ctx = SelfProcessContext {
            current_pid: 55555,
            effective_uid: 501,
            current_user: Some("demo".to_string()),
            self_bundle_lower: Some("/applications/ohmymac.app".to_string()),
        };

        let snapshot = parse_ps_output(sample_out, &ctx);
        assert_eq!(snapshot.total_process_count, 4);
        assert_eq!(snapshot.heavy_cpu_count, 1);
        assert_eq!(snapshot.heavy_memory_count, 1);
        assert_eq!(snapshot.processes[0].pid, 9102);
        assert_eq!(snapshot.processes[0].cpu_percent_tenths, 1486);
        assert_eq!(snapshot.processes[0].memory_bytes, 1_048_576 * 1024);
        assert_eq!(snapshot.processes[0].cpu_time_secs, 310);
        assert!(snapshot.processes[0].is_gui_app);
        assert!(!snapshot.processes[0].is_system_protected);

        let window_server = snapshot.processes.iter().find(|p| p.pid == 168);
        assert!(window_server.is_some_and(|p| p.is_system_protected && p.cpu_time_secs == 93_784));

        let launchd = snapshot.processes.iter().find(|p| p.pid == 1);
        assert!(launchd.is_some_and(|p| p.is_system_protected));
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
