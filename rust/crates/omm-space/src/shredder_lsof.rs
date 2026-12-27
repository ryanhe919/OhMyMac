//! 提供 macOS 受限 `lsof` 占用进程检测：支持取消轮询、256 KiB 输出截断与 RAII 子进程回收。

#[cfg(any(target_os = "macos", test))]
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;

#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "macos")]
use std::sync::atomic::Ordering;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", test))]
const MAX_OCCUPYING_PROCESSES: usize = 16; // 单个粉碎目标最多展示的占用进程条数上限
#[cfg(target_os = "macos")]
const LSOF_TIMEOUT_MS: u64 = 2_000; // 占用进程检测子进程最大超时等待毫秒数
#[cfg(target_os = "macos")]
const LSOF_POLL_INTERVAL_MS: u64 = 25; // 占用进程检测响应取消与超时的轮询间隔毫秒数
#[cfg(target_os = "macos")]
const MAX_LSOF_STDOUT_BYTES: u64 = 262_144; // 占用进程检测标准输出最大读取字节上限 (256 KiB)
#[cfg(target_os = "macos")]
const LSOF_BINARY_PATH: &str = "/usr/sbin/lsof"; // macOS 内置占用进程检测工具固定绝对路径

/// 持有待回收 `lsof` 子进程并在作用域提前退出时确保终止并回收僵尸进程的 RAII 守卫。
#[cfg(target_os = "macos")]
struct ChildKillReapGuard(Child);

#[cfg(target_os = "macos")]
impl Drop for ChildKillReapGuard {
    /// 若子进程尚未退出则发送终止信号并执行同步 `wait` 彻底回收。
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// 检测当前打开指定文件或目录内文件的进程列表，支持取消令牌、2 秒超时与 256 KiB 输出上限。
pub(crate) fn detect_occupying_processes(
    path: &Path,
    is_directory: bool,
    cancel_flag: &AtomicBool,
) -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        if cancel_flag.load(Ordering::Relaxed) {
            return Vec::new();
        }
        run_bounded_lsof(path, is_directory, cancel_flag)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, is_directory, cancel_flag);
        Vec::new()
    }
}

/// 以参数化方式调用 `lsof`、带 256 KiB 输出截断与 25ms 取消轮询并在退出时自动回收子进程。
#[cfg(target_os = "macos")]
fn run_bounded_lsof(path: &Path, is_directory: bool, cancel_flag: &AtomicBool) -> Vec<String> {
    let Some(lsof_bin) = resolve_lsof_binary() else {
        return Vec::new();
    };
    let mut cmd = Command::new(lsof_bin);
    cmd.args(["-n", "-P", "-F", "pcn"]);
    if is_directory {
        cmd.arg("+D").arg(path);
    } else {
        cmd.arg("--").arg(path);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let Ok(child) = cmd.spawn() else {
        return Vec::new();
    };
    let mut guard = ChildKillReapGuard(child);
    let stdout_pipe = guard.0.stdout.take();
    let reader = std::thread::spawn(move || read_capped_stdout(stdout_pipe));

    let deadline = Instant::now() + Duration::from_millis(LSOF_TIMEOUT_MS);
    loop {
        if cancel_flag.load(Ordering::Relaxed) || Instant::now() >= deadline {
            let _ = guard.0.kill();
            let _ = guard.0.wait();
            let _ = reader.join();
            return Vec::new();
        }
        match guard.0.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(LSOF_POLL_INTERVAL_MS)),
            Err(_) => {
                let _ = guard.0.kill();
                let _ = guard.0.wait();
                let _ = reader.join();
                return Vec::new();
            }
        }
    }

    let bytes = reader.join().unwrap_or_default();
    parse_lsof_pcn_output(&String::from_utf8_lossy(&bytes), std::process::id())
}

/// 以固定上限读取子进程标准输出字节流并排空后续冗余输出以防管道阻塞。
#[cfg(target_os = "macos")]
fn read_capped_stdout(pipe: Option<std::process::ChildStdout>) -> Vec<u8> {
    let Some(mut stdout) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let _ = (&mut stdout)
        .take(MAX_LSOF_STDOUT_BYTES)
        .read_to_end(&mut buf);
    let _ = std::io::copy(&mut stdout, &mut std::io::sink());
    buf
}

/// 仅定位固定系统绝对路径 `/usr/sbin/lsof`，绝不回退至可变 `$PATH` 搜索。
#[cfg(target_os = "macos")]
fn resolve_lsof_binary() -> Option<&'static str> {
    Path::new(LSOF_BINARY_PATH)
        .is_file()
        .then_some(LSOF_BINARY_PATH)
}

/// 解析 `lsof -F pcn` 机器可读输出并生成去重且排除自身进程的占用进程摘要列表。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_lsof_pcn_output(stdout: &str, self_pid: u32) -> Vec<String> {
    let mut entries = BTreeSet::new();
    let mut current_pid: Option<u32> = None;
    let mut current_cmd: Option<String> = None;

    for raw_line in stdout.lines() {
        let mut chars = raw_line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let value = chars.as_str().trim();
        if tag == 'p' {
            flush_lsof_entry(current_pid, current_cmd.take(), self_pid, &mut entries);
            current_pid = value.parse::<u32>().ok();
        } else if tag == 'c' && !value.is_empty() {
            current_cmd = Some(value.to_string());
        }
    }
    flush_lsof_entry(current_pid, current_cmd, self_pid, &mut entries);
    entries.into_iter().take(MAX_OCCUPYING_PROCESSES).collect()
}

/// 将单条解析完成的 `lsof` 进程编号与名称格式化后写入去重集合。
#[cfg(any(target_os = "macos", test))]
fn flush_lsof_entry(
    pid: Option<u32>,
    cmd: Option<String>,
    self_pid: u32,
    entries: &mut BTreeSet<String>,
) {
    if let (Some(pid_val), Some(cmd_name)) = (pid, cmd)
        && pid_val != self_pid
    {
        entries.insert(format!("{cmd_name} (pid {pid_val})"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 `lsof -F pcn` 解析器能够准确提取并去重外部占用进程且自动排除自身进程。
    #[test]
    fn parse_lsof_pcn_output_deduplicates_and_excludes_self() {
        let sample = "p100\ncPreview\nn/tmp/a.pdf\np200\ncQuickLook\nn/tmp/a.pdf\np100\ncPreview\nn/tmp/a.pdf\np999\ncSelfProc\nn/tmp/a.pdf\n";
        let parsed = parse_lsof_pcn_output(sample, 999);
        assert_eq!(
            parsed,
            vec![
                "Preview (pid 100)".to_string(),
                "QuickLook (pid 200)".to_string()
            ]
        );
    }
}
