//! Homebrew 下载进度监控与日志阶段解析。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use omm_domain::OperationLogEvent;
use tokio::task::JoinHandle;

use crate::process_exec::LogCallback;

const MIN_PROGRESS: f64 = 0.05; // 进度条最小有效基准值
const MAX_RUNNING_PROGRESS: f64 = 0.98; // 运行阶段进度上限值
const SLOW_SPEED_THRESHOLD_BPS: f64 = 30.0 * 1024.0; // 判定下载速率偏慢的阈值
const SLOW_STREAK_SECS: u64 = 10; // 触发慢速网络提示的持续秒数
const ACTIVE_SPEED_MIN_BPS: f64 = 512.0; // 展示实时速率的最小字节每秒
const IDLE_HEARTBEAT_SECS: u64 = 4; // 无日志输出时发送心跳提示的间隔秒数
const DOWNLOAD_CUTOFF_SLACK_SECS: u64 = 2; // 识别本次下载文件的修改时间宽限秒数
const BYTES_PER_KB: f64 = 1024.0; // 千字节换算基数
const BYTES_PER_MB: f64 = 1024.0 * 1024.0; // 兆字节换算基数
const BYTES_PER_GB: f64 = 1024.0 * 1024.0 * 1024.0; // 吉字节换算基数

/// 跟踪单次包管理操作阶段与单调递增进度状态。
pub(crate) struct BrewProgressTracker {
    current: f64,
    expected_tokens: usize,
    manifests_done: usize,
    artifacts_done: usize,
    in_install_phase: bool,
    last_output_at: Instant,
}

/// 描述后台下载缓存监控任务所需的全部配置与回调。
pub(crate) struct DownloadMonitorConfig {
    pub(crate) operation_id: String,
    pub(crate) cache_dir: Option<PathBuf>,
    pub(crate) monitor_interval: Duration,
    pub(crate) tokens: Vec<String>,
    pub(crate) tracker: Arc<Mutex<BrewProgressTracker>>,
    pub(crate) on_log: LogCallback,
}

/// 维护后台下载监控循环中的跨周期采样状态。
pub(crate) struct MonitorLoopState {
    pub(crate) started_at: Instant,
    pub(crate) started_sys: SystemTime,
    pub(crate) downloads_dir: Option<PathBuf>,
    pub(crate) baseline_sizes: HashMap<PathBuf, u64>,
    pub(crate) prev_total_bytes: u64,
    pub(crate) prev_sample_at: Instant,
    pub(crate) saw_downloads_dir: bool,
    pub(crate) warned_missing_dir: bool,
    pub(crate) slow_streak_secs: u64,
}

impl BrewProgressTracker {
    /// 创建初始进度跟踪器实例。
    pub(crate) fn new(expected_tokens: usize) -> Self {
        Self {
            current: MIN_PROGRESS,
            expected_tokens: expected_tokens.max(1),
            manifests_done: 0,
            artifacts_done: 0,
            in_install_phase: false,
            last_output_at: Instant::now(),
        }
    }

    /// 以单调非递减方式推进当前进度百分比。
    fn advance(&mut self, candidate: f64) -> f64 {
        let clamped = candidate.clamp(MIN_PROGRESS, MAX_RUNNING_PROGRESS);
        if clamped > self.current {
            self.current = clamped;
        }
        self.current
    }

    /// 根据命令行日志输出更新阶段状态并返回最新进度。
    pub(crate) fn on_line(&mut self, line: &str) -> Option<f64> {
        self.last_output_at = Instant::now();
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        if (trimmed.starts_with('✔') || trimmed.starts_with('✓'))
            && let Some(progress) = self.on_check_line(&lower)
        {
            return Some(progress);
        }

        self.on_stage_line(trimmed, &lower)
    }

    /// 解析完成标记日志行并推进对应下载完成进度。
    fn on_check_line(&mut self, lower: &str) -> Option<f64> {
        if lower.contains("json api") {
            return Some(self.advance(0.12));
        }
        if lower.contains("manifest") {
            self.manifests_done += 1;
            let frac = (self.manifests_done as f64) / (self.expected_tokens as f64 + 1.0);
            return Some(self.advance(0.16 + 0.12 * frac.min(1.0)));
        }
        if lower.contains("bottle")
            || lower.contains("cask")
            || lower.contains("formula")
            || lower.contains("download")
        {
            self.artifacts_done += 1;
            let ratio = (self.artifacts_done as f64) / (self.expected_tokens as f64);
            let target = if ratio <= 1.0 {
                0.24 + 0.36 * ratio
            } else {
                0.60 + 0.05 * (1.0 - (-(ratio - 1.0)).exp())
            };
            return Some(self.advance(target));
        }
        None
    }

    /// 解析常规阶段日志行并更新当前安装阶段标记与进度。
    fn on_stage_line(&mut self, trimmed: &str, lower: &str) -> Option<f64> {
        if lower.contains("downloading homebrew api") {
            Some(self.advance(0.10))
        } else if lower.contains("downloading bottle manifests") {
            Some(self.advance(0.14))
        } else if lower.contains("fetching downloads for")
            || lower.contains("fetching dependency downloads")
            || lower.starts_with("==> fetching")
        {
            Some(self.advance(0.18))
        } else if lower.contains("downloading") {
            Some(self.advance(0.24))
        } else if lower.contains("already downloaded") {
            self.artifacts_done += 1;
            Some(self.advance(0.55))
        } else if lower.contains("verifying")
            || lower.contains("checksum")
            || lower.contains("attestation")
        {
            Some(self.advance(0.68))
        } else if lower.starts_with("==> upgrading")
            || lower.starts_with("==> installing")
            || lower.contains("installing dependencies")
        {
            self.in_install_phase = true;
            Some(self.advance(0.72))
        } else if lower.contains("pouring")
            || lower.contains("installing cask")
            || lower.contains("moving app")
            || lower.contains("installing ")
            || lower.contains("backing ")
        {
            self.in_install_phase = true;
            Some(self.advance(0.82))
        } else if lower.contains("linking")
            || lower.contains("purging")
            || lower.contains("running ")
            || lower.contains("finishing up")
        {
            self.in_install_phase = true;
            Some(self.advance(0.90))
        } else if trimmed.starts_with('🍺')
            || lower.contains("was successfully upgraded")
            || lower.contains("was successfully installed")
            || lower.contains("already installed")
            || lower.contains("caveats")
            || lower.starts_with("==> summary")
        {
            self.in_install_phase = true;
            Some(self.advance(0.95))
        } else {
            None
        }
    }

    /// 根据当前活跃下载文件快照生成实时进度与提示文案。
    pub(crate) fn on_download_snapshot(
        &mut self,
        active_files: &[(String, u64)],
        speed_bps: f64,
        elapsed_secs: u64,
        is_slow: bool,
    ) -> Option<(String, f64)> {
        if !active_files.is_empty() && !self.in_install_phase {
            let total_bytes: u64 = active_files.iter().map(|(_, b)| *b).sum();
            let total_mb = (total_bytes as f64) / BYTES_PER_MB;
            let byte_progress = 0.20 + 0.40 * (1.0 - (-total_mb / 120.0).exp());
            let progress = self.advance(byte_progress);
            let line = format_active_download_line(active_files, total_bytes, speed_bps, is_slow);
            return Some((line, progress));
        }

        if elapsed_secs >= IDLE_HEARTBEAT_SECS
            && self.last_output_at.elapsed() >= Duration::from_secs(IDLE_HEARTBEAT_SECS)
        {
            let line = if self.in_install_phase {
                format!("正在解压并写入应用文件（已耗时 {elapsed_secs}s）…")
            } else {
                format!("正在等待 Homebrew 下载/解析元数据（已耗时 {elapsed_secs}s）…")
            };
            return Some((line, self.current));
        }

        None
    }
}

/// 启动后台下载进度轮询任务并持续推送字节级状态。
pub(crate) fn spawn_download_monitor(config: DownloadMonitorConfig) -> JoinHandle<()> {
    tokio::spawn(async move {
        let downloads_dir = config.cache_dir.map(|d| d.join("downloads"));
        let baseline_sizes = downloads_dir
            .as_deref()
            .map(snapshot_incomplete_sizes)
            .unwrap_or_default();
        let saw_downloads_dir = downloads_dir.as_ref().is_some_and(|d| d.exists());

        let mut state = MonitorLoopState {
            started_at: Instant::now(),
            started_sys: SystemTime::now(),
            downloads_dir,
            baseline_sizes,
            prev_total_bytes: 0,
            prev_sample_at: Instant::now(),
            saw_downloads_dir,
            warned_missing_dir: false,
            slow_streak_secs: 0,
        };

        let mut interval = tokio::time::interval(config.monitor_interval);
        interval.tick().await;

        loop {
            interval.tick().await;
            tick_download_monitor(
                &mut state,
                &config.operation_id,
                &config.tokens,
                &config.tracker,
                &config.on_log,
            );
        }
    })
}

/// 执行单次下载缓存采样并按需推送进度或异常警告。
pub(crate) fn tick_download_monitor(
    state: &mut MonitorLoopState,
    operation_id: &str,
    tokens: &[String],
    tracker: &Arc<Mutex<BrewProgressTracker>>,
    on_log: &LogCallback,
) {
    let now = Instant::now();
    let dt = now
        .duration_since(state.prev_sample_at)
        .as_secs_f64()
        .max(0.1);
    let elapsed_secs = state.started_at.elapsed().as_secs();

    let active_files = sample_active_downloads(state, operation_id, tokens, on_log);
    let total_bytes: u64 = active_files.iter().map(|(_, b)| *b).sum();
    let delta_bytes = total_bytes.saturating_sub(state.prev_total_bytes);
    let speed_bps = delta_bytes as f64 / dt;

    if !active_files.is_empty() && speed_bps < SLOW_SPEED_THRESHOLD_BPS {
        state.slow_streak_secs = state
            .slow_streak_secs
            .saturating_add(dt.round().max(1.0) as u64);
    } else {
        state.slow_streak_secs = 0;
    }

    state.prev_total_bytes = total_bytes;
    state.prev_sample_at = now;

    let maybe_event = tracker.lock().ok().and_then(|mut t| {
        t.on_download_snapshot(
            &active_files,
            speed_bps,
            elapsed_secs,
            state.slow_streak_secs >= SLOW_STREAK_SECS,
        )
    });

    if let Some((line, progress)) = maybe_event {
        on_log(OperationLogEvent {
            operation_id: operation_id.to_string(),
            stream: "progress".to_string(),
            line,
            progress: Some(progress),
            is_finished: false,
            succeeded: None,
        });
    }
}

/// 读取当前活跃未完成下载文件并在缓存目录异常消失时发出警告。
fn sample_active_downloads(
    state: &mut MonitorLoopState,
    operation_id: &str,
    tokens: &[String],
    on_log: &LogCallback,
) -> Vec<(String, u64)> {
    let Some(ref dir) = state.downloads_dir else {
        return Vec::new();
    };
    if dir.exists() {
        state.saw_downloads_dir = true;
        return scan_active_incomplete_downloads(
            dir,
            &state.baseline_sizes,
            state.started_sys,
            tokens,
        );
    }
    if state.saw_downloads_dir && !state.warned_missing_dir && state.prev_total_bytes > 0 {
        state.warned_missing_dir = true;
        on_log(OperationLogEvent {
            operation_id: operation_id.to_string(),
            stream: "stderr".to_string(),
            line: "警告：检测到 Homebrew 下载缓存目录在升级期间被移走，本次下载完成后可能失败，建议取消并重试。".to_string(),
            progress: None,
            is_finished: false,
            succeeded: None,
        });
    }
    Vec::new()
}

/// 格式化当前活跃下载任务的提示文本。
fn format_active_download_line(
    active_files: &[(String, u64)],
    total_bytes: u64,
    speed_bps: f64,
    is_slow: bool,
) -> String {
    let label = if active_files.len() == 1 {
        active_files[0].0.clone()
    } else {
        format!("{} 等 {} 个包", active_files[0].0, active_files.len())
    };
    let slow_hint = if is_slow {
        " · 当前网络较慢，可检查代理或取消重试"
    } else {
        ""
    };
    if speed_bps >= ACTIVE_SPEED_MIN_BPS {
        format!(
            "正在下载 {label}（已下载 {} · {}{slow_hint}）",
            format_bytes_human(total_bytes),
            format_speed_human(speed_bps)
        )
    } else {
        format!(
            "正在下载 {label}（已下载 {} · 等待传输{slow_hint}）",
            format_bytes_human(total_bytes)
        )
    }
}

/// 记录任务启动前下载目录内已存在的未完成文件大小快照。
pub(crate) fn snapshot_incomplete_sizes(downloads_dir: &Path) -> HashMap<PathBuf, u64> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir(downloads_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".incomplete"))
            && let Ok(meta) = entry.metadata()
        {
            map.insert(path, meta.len());
        }
    }
    map
}

/// 扫描当前任务正在写入的未完成下载文件及字节大小。
fn scan_active_incomplete_downloads(
    downloads_dir: &Path,
    baseline: &HashMap<PathBuf, u64>,
    started_sys: SystemTime,
    target_tokens: &[String],
) -> Vec<(String, u64)> {
    let Ok(entries) = fs::read_dir(downloads_dir) else {
        return Vec::new();
    };
    let cutoff = started_sys
        .checked_sub(Duration::from_secs(DOWNLOAD_CUTOFF_SLACK_SECS))
        .unwrap_or(started_sys);

    let mut active: Vec<(String, u64)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".incomplete") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let len = meta.len();
        let grew = baseline.get(&path).map(|&old| len != old).unwrap_or(true);
        let recent = meta.modified().map(|m| m >= cutoff).unwrap_or(false);
        let pkg_name = parse_incomplete_package_name(name);
        let matches_target = target_tokens
            .iter()
            .any(|t| pkg_name.eq_ignore_ascii_case(t));

        if grew || recent || (matches_target && len > 0) {
            active.push((pkg_name, len));
        }
    }
    active.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    active
}

/// 从未完成下载文件名中提取可读的软件包名称。
pub(crate) fn parse_incomplete_package_name(filename: &str) -> String {
    let trimmed = filename.trim_end_matches(".incomplete");
    let mut parts = trimmed.split("--");
    let first = parts.next().unwrap_or(trimmed);
    if let Some(second) = parts.next()
        && !second.is_empty()
    {
        return second.to_string();
    }
    first.to_string()
}

/// 将字节数量格式化为人类可读的容量字符串。
pub(crate) fn format_bytes_human(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= BYTES_PER_GB {
        format!("{:.2} GB", b / BYTES_PER_GB)
    } else if b >= BYTES_PER_MB {
        format!("{:.1} MB", b / BYTES_PER_MB)
    } else if b >= BYTES_PER_KB {
        format!("{:.0} KB", b / BYTES_PER_KB)
    } else {
        format!("{bytes} B")
    }
}

/// 将每秒字节数格式化为人类可读的传输速率字符串。
pub(crate) fn format_speed_human(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= BYTES_PER_MB {
        format!("{:.1} MB/s", bytes_per_sec / BYTES_PER_MB)
    } else if bytes_per_sec >= BYTES_PER_KB {
        format!("{:.0} KB/s", bytes_per_sec / BYTES_PER_KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec.max(0.0))
    }
}
