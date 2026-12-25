//! 硬件与系统实时指标采集的纯 CPU/网络差分、测速 JSON、SMART 与 Linux proc 解析模块。

use omm_domain::{
    DomainError, MemoryPressureLevel, NetworkSpeedTestResult, ProcessSample, SmartHealthStatus,
    TopConsumerEntry,
};
use serde_json::Value;

const BITS_PER_MEGABIT: f64 = 1_000_000.0; // 比特每秒换算为兆比特每秒的除数
const MIN_RATE_ELAPSED_SECS: f64 = 0.001; // 计算网络吞吐速率时避免除零的最小时间间隔秒数
const MACOS_PRESSURE_NORMAL: i32 = 1; // macOS kern.memorystatus_vm_pressure_level 正常级别数值
const MACOS_PRESSURE_WARNING: i32 = 2; // macOS kern.memorystatus_vm_pressure_level 警告级别数值
const MACOS_PRESSURE_CRITICAL: i32 = 4; // macOS kern.memorystatus_vm_pressure_level 严重级别数值

/// 单个逻辑处理器核心的累计时间片计数快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuCoreTicks {
    /// 用户态累计时间片。
    pub user: u64,
    /// 内核态累计时间片。
    pub system: u64,
    /// 空闲态累计时间片。
    pub idle: u64,
    /// 低优先级用户态累计时间片。
    pub nice: u64,
}

impl CpuCoreTicks {
    /// 返回该核心的全部累计时间片总和。
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.nice)
    }

    /// 返回该核心处于非空闲计算状态的累计时间片总和。
    pub fn busy(&self) -> u64 {
        self.user
            .saturating_add(self.system)
            .saturating_add(self.nice)
    }
}

/// 计算单核心在前后两次时间片采样之间的 CPU 占用百分比并自动防御回绕与零分母。
pub fn compute_cpu_delta_percent(prev: &CpuCoreTicks, curr: &CpuCoreTicks) -> f32 {
    let delta_user = curr.user.saturating_sub(prev.user);
    let delta_system = curr.system.saturating_sub(prev.system);
    let delta_idle = curr.idle.saturating_sub(prev.idle);
    let delta_nice = curr.nice.saturating_sub(prev.nice);
    let delta_busy = delta_user
        .saturating_add(delta_system)
        .saturating_add(delta_nice);
    let delta_total = delta_busy.saturating_add(delta_idle);
    if delta_total == 0 {
        return 0.0;
    }
    let ratio = (delta_busy as f64 / delta_total as f64) * 100.0;
    round_one_decimal(ratio.clamp(0.0, 100.0) as f32)
}

/// 计算全部逻辑核心的总体及逐核 CPU 占用百分比并在核心数变化或首次采样时安全回退。
pub fn compute_per_core_cpu_usage(prev: &[CpuCoreTicks], curr: &[CpuCoreTicks]) -> (f32, Vec<f32>) {
    if curr.is_empty() {
        return (0.0, Vec::new());
    }
    if prev.len() != curr.len() {
        return (0.0, vec![0.0; curr.len()]);
    }
    let mut per_core = Vec::with_capacity(curr.len());
    let mut total_busy: u64 = 0;
    let mut total_all: u64 = 0;
    for (old, new) in prev.iter().zip(curr.iter()) {
        per_core.push(compute_cpu_delta_percent(old, new));
        let busy = new
            .user
            .saturating_sub(old.user)
            .saturating_add(new.system.saturating_sub(old.system))
            .saturating_add(new.nice.saturating_sub(old.nice));
        let idle = new.idle.saturating_sub(old.idle);
        total_busy = total_busy.saturating_add(busy);
        total_all = total_all.saturating_add(busy).saturating_add(idle);
    }
    let total_percent = if total_all == 0 {
        0.0
    } else {
        round_one_decimal(((total_busy as f64 / total_all as f64) * 100.0).clamp(0.0, 100.0) as f32)
    };
    (total_percent, per_core)
}

/// 根据前后字节计数器与采样间隔计算网络实时吞吐字节速率并防护计数器回绕。
pub fn compute_network_rate_bytes_per_sec(
    prev_bytes: u64,
    curr_bytes: u64,
    elapsed_secs: f64,
) -> u64 {
    if !elapsed_secs.is_finite() || elapsed_secs < MIN_RATE_ELAPSED_SECS || curr_bytes < prev_bytes
    {
        return 0;
    }
    let delta = curr_bytes.saturating_sub(prev_bytes);
    let rate = (delta as f64 / elapsed_secs).round();
    if rate.is_finite() && rate >= 0.0 {
        rate as u64
    } else {
        0
    }
}

/// 将 macOS kern.memorystatus_vm_pressure_level 原始整型值映射为领域内存压力等级。
pub fn classify_macos_pressure_level(raw: i32) -> MemoryPressureLevel {
    match raw {
        MACOS_PRESSURE_NORMAL => MemoryPressureLevel::Normal,
        MACOS_PRESSURE_WARNING => MemoryPressureLevel::Warning,
        MACOS_PRESSURE_CRITICAL => MemoryPressureLevel::Critical,
        _ => MemoryPressureLevel::Unknown,
    }
}

/// 解析 macOS diskutil info 输出文本中的 SMART 健康状态字段。
pub fn parse_diskutil_smart_status(output: &str) -> SmartHealthStatus {
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("SMART Status") {
            continue;
        }
        let lowered = value.trim().to_ascii_lowercase();
        if lowered.contains("verified") {
            return SmartHealthStatus::Verified;
        }
        if lowered.contains("failing") || lowered.contains("failed") {
            return SmartHealthStatus::Failing;
        }
        if lowered.contains("not supported") || lowered.contains("unsupported") {
            return SmartHealthStatus::Unsupported;
        }
    }
    SmartHealthStatus::Unknown
}

/// 从 diskutil info 输出中解析底层物理整盘标识（优先 APFS Physical Store，其次 Part of Whole）。
pub fn extract_physical_whole_disk_id(output: &str) -> Option<String> {
    let mut part_of_whole: Option<String> = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let label = key.trim();
        if label.eq_ignore_ascii_case("APFS Physical Store")
            && let Some(whole) = normalize_whole_disk_identifier(value)
        {
            return Some(whole);
        }
        if label.eq_ignore_ascii_case("Part of Whole") && part_of_whole.is_none() {
            part_of_whole = normalize_whole_disk_identifier(value);
        }
    }
    part_of_whole
}

/// 将形如 disk0s2、/dev/disk3s3s1 或 disk0 的 BSD 磁盘名规整为严格校验后的整盘标识 diskN。
pub fn normalize_whole_disk_identifier(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?;
    let trimmed = token.strip_prefix("/dev/").unwrap_or(token);
    let after_prefix = trimmed.strip_prefix("disk")?;
    let digits_end = after_prefix.bytes().take_while(u8::is_ascii_digit).count();
    if digits_end == 0 {
        return None;
    }
    let remainder = &after_prefix[digits_end..];
    if !remainder.is_empty() && !is_valid_slice_suffix(remainder) {
        return None;
    }
    Some(format!("disk{}", &after_prefix[..digits_end]))
}

/// 解析 macOS networkQuality -c 输出的 JSON 负载并在错误字段存在时透传明确诊断信息。
pub fn parse_network_quality_json(
    json_text: &str,
    duration_ms: u64,
    measured_at_epoch_secs: i64,
) -> Result<NetworkSpeedTestResult, DomainError> {
    let value: Value =
        serde_json::from_str(json_text.trim()).map_err(|err| DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: format!("无法解析 networkQuality JSON 输出：{err}"),
        })?;
    if let Some(error_msg) = extract_network_quality_error(&value) {
        return Err(DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: error_msg,
        });
    }
    let dl_bps = extract_json_nonneg_f64(&value, "dl_throughput").ok_or_else(|| {
        DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: "networkQuality 输出缺少有效的 dl_throughput 字段".to_string(),
        }
    })?;
    let ul_bps = extract_json_nonneg_f64(&value, "ul_throughput").ok_or_else(|| {
        DomainError::ProviderFailure {
            provider: "metrics".to_string(),
            message: "networkQuality 输出缺少有效的 ul_throughput 字段".to_string(),
        }
    })?;
    let responsiveness_rpm = extract_network_responsiveness_rpm(&value);
    let interface_name = value
        .get("interface_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Ok(NetworkSpeedTestResult {
        download_mbps: round_two_decimals(dl_bps / BITS_PER_MEGABIT),
        upload_mbps: round_two_decimals(ul_bps / BITS_PER_MEGABIT),
        responsiveness_rpm,
        interface_name,
        duration_ms,
        measured_at_epoch_secs,
    })
}

/// 解析 Linux /proc/stat 文本中每个逻辑处理器核心的累计时间片列表。
pub fn parse_proc_stat_ticks(content: &str) -> Vec<CpuCoreTicks> {
    let mut cores = Vec::new();
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("cpu") else {
            continue;
        };
        let Some(first_char) = rest.chars().next() else {
            continue;
        };
        if !first_char.is_ascii_digit() {
            continue;
        }
        let mut parts = rest.split_whitespace();
        let _core_id = parts.next();
        let user = parse_next_u64(&mut parts);
        let nice = parse_next_u64(&mut parts);
        let system = parse_next_u64(&mut parts);
        let idle = parse_next_u64(&mut parts);
        cores.push(CpuCoreTicks {
            user,
            system,
            idle,
            nice,
        });
    }
    cores
}

/// 解析 Linux /proc/net/dev 文本返回各网络接口的接收与发送累计字节数。
pub fn parse_proc_net_dev(content: &str) -> Vec<(String, u64, u64)> {
    let mut rows = Vec::new();
    for line in content.lines() {
        let Some((iface, stats)) = line.split_once(':') else {
            continue;
        };
        let name = iface.trim();
        if name.is_empty() {
            continue;
        }
        let fields: Vec<u64> = stats
            .split_whitespace()
            .filter_map(|tok| tok.parse::<u64>().ok())
            .collect();
        if fields.len() >= 9 {
            rows.push((name.to_string(), fields[0], fields[8]));
        }
    }
    rows
}

/// 从完整进程快照列表中分别提取 Top-N CPU 占用进程与 Top-N 内存占用进程。
pub fn select_top_consumers(
    processes: &[ProcessSample],
    limit: usize,
) -> (Vec<TopConsumerEntry>, Vec<TopConsumerEntry>) {
    let mut entries: Vec<TopConsumerEntry> = processes
        .iter()
        .map(|proc_item| TopConsumerEntry {
            pid: proc_item.pid,
            name: proc_item.name.clone(),
            cpu_percent: (proc_item.cpu_percent_tenths as f32) / 10.0,
            memory_bytes: proc_item.memory_bytes,
        })
        .collect();

    entries.sort_by(|lhs, rhs| {
        rhs.cpu_percent
            .total_cmp(&lhs.cpu_percent)
            .then_with(|| rhs.memory_bytes.cmp(&lhs.memory_bytes))
            .then_with(|| lhs.pid.cmp(&rhs.pid))
    });
    let top_cpu: Vec<TopConsumerEntry> = entries.iter().take(limit).cloned().collect();

    entries.sort_by(|lhs, rhs| {
        rhs.memory_bytes
            .cmp(&lhs.memory_bytes)
            .then_with(|| rhs.cpu_percent.total_cmp(&lhs.cpu_percent))
            .then_with(|| lhs.pid.cmp(&rhs.pid))
    });
    let top_memory: Vec<TopConsumerEntry> = entries.into_iter().take(limit).collect();

    (top_cpu, top_memory)
}

/// 校验磁盘分区与快照后缀严格由连续的 `s<数字>` 片段组成（如 s2 或 s3s1）。
fn is_valid_slice_suffix(suffix: &str) -> bool {
    let mut rest = suffix;
    while !rest.is_empty() {
        let Some(after_s) = rest.strip_prefix('s') else {
            return false;
        };
        let digit_len = after_s.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return false;
        }
        rest = &after_s[digit_len..];
    }
    true
}

/// 检测 networkQuality -c 在退出码为 0 时返回的 error_domain 与 error_code 错误负载。
fn extract_network_quality_error(value: &Value) -> Option<String> {
    let domain = value
        .get("error_domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let code = value.get("error_code").and_then(Value::as_i64);
    match (domain, code) {
        (Some(dom), Some(c)) => Some(format!("networkQuality 返回错误（{dom}, code={c}）")),
        (Some(dom), None) => Some(format!("networkQuality 返回错误（{dom}）")),
        (None, Some(c)) if c != 0 => Some(format!("networkQuality 返回错误码 {c}")),
        _ => None,
    }
}

/// 从迭代器读取下一个非负整数词元并在缺失或非法时返回零。
fn parse_next_u64<'a>(iter: &mut impl Iterator<Item = &'a str>) -> u64 {
    iter.next()
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0)
}

/// 提取 JSON 对象指定键对应的有限非负浮点数。
fn extract_json_nonneg_f64(value: &Value, key: &str) -> Option<f64> {
    let num = value.get(key)?.as_f64()?;
    (num.is_finite() && num >= 0.0).then_some(num)
}

/// 从 networkQuality JSON 对象中提取综合或上下行平均 RPM 响应度评分。
fn extract_network_responsiveness_rpm(value: &Value) -> Option<u32> {
    if let Some(rpm) = extract_json_nonneg_f64(value, "responsiveness") {
        return Some(rpm.round() as u32);
    }
    let dl = extract_json_nonneg_f64(value, "dl_responsiveness");
    let ul = extract_json_nonneg_f64(value, "ul_responsiveness");
    match (dl, ul) {
        (Some(a), Some(b)) => Some(((a + b) / 2.0).round() as u32),
        (Some(a), None) | (None, Some(a)) => Some(a.round() as u32),
        (None, None) => None,
    }
}

/// 将单精度浮点数四舍五入至一位小数。
pub(crate) fn round_one_decimal(value: f32) -> f32 {
    (value * 10.0).round() / 10.0
}

/// 将双精度浮点数四舍五入至两位小数。
fn round_two_decimals(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}
