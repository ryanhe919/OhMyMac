//! 硬件与系统实时指标采集的跨平台纯解析器、差分速率计算与电池/温度归一化逻辑。

use omm_domain::{
    BatteryMetricsSnapshot, DomainError, MemoryPressureLevel, NetworkSpeedTestResult,
    ProcessSample, SmartHealthStatus, TopConsumerEntry,
};
use serde_json::Value;

const BITS_PER_MEGABIT: f64 = 1_000_000.0; // 比特每秒换算为兆比特每秒的除数
const MIN_RATE_ELAPSED_SECS: f64 = 0.001; // 计算网络吞吐速率时避免除零的最小时间间隔秒数
const BATTERY_TIME_SENTINEL: i64 = 65_535; // macOS IOKit 电池未知剩余时间哨兵常量
const BATTERY_TEMP_CENTI_KELVIN_THRESHOLD: i64 = 20_000; // 区分厘开尔文与厘摄氏度的电池温度阈值
const BATTERY_LOW_HEALTH_THRESHOLD: f32 = 80.0; // 电池建议维修的最大容量健康度阈值百分比
const MIN_VALID_TEMP_C: f32 = -20.0; // 硬件传感器有效摄氏温度下限
const MAX_VALID_TEMP_C: f32 = 125.0; // 硬件传感器有效摄氏温度上限
const MIN_THERMAL_SENSOR_C: f32 = 5.0; // 芯片与固态硬盘温度传感器合理读数下限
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

/// 从底层 IOKit 字典提取的原始电池属性集合（便于跨平台纯逻辑归一化与单测）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawBatteryDictionary {
    /// 是否检测到内置电池硬件安装。
    pub battery_installed: Option<bool>,
    /// 当前剩余容量读数或电量百分比。
    pub current_capacity: Option<i64>,
    /// 满电标称刻度或当前满电容量。
    pub max_capacity: Option<i64>,
    /// 原始毫安时当前剩余容量。
    pub apple_raw_current_capacity: Option<i64>,
    /// 原始毫安时当前最大容量。
    pub apple_raw_max_capacity: Option<i64>,
    /// 系统校准的标称满电容量（mAh）。
    pub nominal_charge_capacity: Option<i64>,
    /// 出厂设计容量（mAh）。
    pub design_capacity: Option<i64>,
    /// 电池累计充放电循环次数。
    pub cycle_count: Option<i64>,
    /// 是否正在充电中。
    pub is_charging: Option<bool>,
    /// 是否已接入外部电源适配器。
    pub external_connected: Option<bool>,
    /// 当前电池端电压（毫伏）。
    pub voltage_mv: Option<i64>,
    /// 瞬时电流读数（毫安，正为充电、负为放电）。
    pub instant_amperage_ma: Option<i64>,
    /// 平均电流读数（毫安，作为瞬时电流缺失时的回退）。
    pub amperage_ma: Option<i64>,
    /// IOKit 原始温度字段（厘摄氏度或厘开尔文）。
    pub temperature_raw: Option<i64>,
    /// 预估放空剩余分钟数。
    pub avg_time_to_empty_mins: Option<i64>,
    /// 预估充满所需分钟数。
    pub avg_time_to_full_mins: Option<i64>,
    /// 通用剩余续航分钟数。
    pub time_remaining_mins: Option<i64>,
    /// 永久硬件故障标志位。
    pub permanent_failure_status: Option<i64>,
    /// 来自 Apple Silicon HID 传感器的电池温度回退值（摄氏度）。
    pub hid_battery_temp_celsius: Option<f32>,
}

/// 聚合单次 HID 温度扫描提取出的处理器、固态硬盘与电池摄氏温度读数。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ThermalSensorReadings {
    /// 处理器芯片或核心平均温度（摄氏度）。
    pub cpu_celsius: Option<f32>,
    /// 固态硬盘或 NAND 闪存平均温度（摄氏度）。
    pub disk_celsius: Option<f32>,
    /// 电池电量计温度传感器平均温度（摄氏度）。
    pub battery_celsius: Option<f32>,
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

/// 解析 macOS networkQuality -c 输出的 JSON 负载为结构化测速结果。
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

/// 将原始 IOKit 电池字典归一化为标准电池指标快照并在台式机上自动返回不可用状态。
pub fn normalize_battery_snapshot(raw: Option<RawBatteryDictionary>) -> BatteryMetricsSnapshot {
    let Some(dict) = raw else {
        return BatteryMetricsSnapshot::default();
    };
    if dict.battery_installed == Some(false) {
        return BatteryMetricsSnapshot::default();
    }
    if dict.battery_installed.is_none()
        && dict.current_capacity.is_none()
        && dict.apple_raw_current_capacity.is_none()
        && dict.cycle_count.is_none()
    {
        return BatteryMetricsSnapshot::default();
    }

    let is_charging = dict.is_charging.unwrap_or(false);
    let is_plugged_in = dict.external_connected.unwrap_or(false);
    let charge_percent = resolve_battery_charge_percent(&dict);
    let max_capacity_percent = resolve_battery_max_capacity_percent(&dict);
    let cycle_count = dict.cycle_count.and_then(|c| u32::try_from(c).ok());
    let power_watts = resolve_battery_power_watts(&dict);
    let temperature_celsius = resolve_battery_temp_celsius(&dict);
    let time_remaining_mins = resolve_battery_time_remaining(&dict, is_charging);
    let condition = Some(resolve_battery_condition(&dict, max_capacity_percent));

    BatteryMetricsSnapshot {
        is_available: true,
        charge_percent,
        is_charging,
        is_plugged_in,
        max_capacity_percent,
        cycle_count,
        power_watts,
        temperature_celsius,
        time_remaining_mins,
        condition,
    }
}

/// 按传感器名称分类汇总 Apple Silicon HID 温度读数为 CPU、磁盘与电池平均摄氏度。
pub fn classify_thermal_sensors(samples: &[(String, f32)]) -> ThermalSensorReadings {
    let mut cpu_sum = 0.0f64;
    let mut cpu_count = 0usize;
    let mut disk_sum = 0.0f64;
    let mut disk_count = 0usize;
    let mut battery_sum = 0.0f64;
    let mut battery_count = 0usize;

    for (name, value) in samples {
        if !value.is_finite() || *value < MIN_THERMAL_SENSOR_C || *value > MAX_VALID_TEMP_C {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if is_cpu_thermal_sensor_name(&lower) {
            cpu_sum += f64::from(*value);
            cpu_count += 1;
        } else if is_disk_thermal_sensor_name(&lower) {
            disk_sum += f64::from(*value);
            disk_count += 1;
        } else if is_battery_thermal_sensor_name(&lower) {
            battery_sum += f64::from(*value);
            battery_count += 1;
        }
    }

    ThermalSensorReadings {
        cpu_celsius: average_celsius(cpu_sum, cpu_count),
        disk_celsius: average_celsius(disk_sum, disk_count),
        battery_celsius: average_celsius(battery_sum, battery_count),
    }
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

/// 解析电池当前电量百分比（兼容 Apple Silicon 百分比刻度与 Intel 毫安时比例）。
fn resolve_battery_charge_percent(dict: &RawBatteryDictionary) -> Option<u8> {
    if let (Some(curr), Some(max)) = (dict.current_capacity, dict.max_capacity)
        && curr >= 0
        && max > 0
    {
        let pct = if max == 100 {
            curr as f64
        } else {
            (curr as f64 / max as f64) * 100.0
        };
        return Some(pct.round().clamp(0.0, 100.0) as u8);
    }
    if let (Some(curr), Some(max)) = (dict.apple_raw_current_capacity, dict.apple_raw_max_capacity)
        && curr >= 0
        && max > 0
    {
        let pct = ((curr as f64 / max as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0);
        return Some(pct as u8);
    }
    None
}

/// 解析电池最大容量健康度百分比（优先采用标称满电容量与设计容量之比）。
fn resolve_battery_max_capacity_percent(dict: &RawBatteryDictionary) -> Option<f32> {
    let design = dict.design_capacity.filter(|&v| v > 0)?;
    let effective_max = dict
        .nominal_charge_capacity
        .filter(|&v| v > 0)
        .or_else(|| dict.apple_raw_max_capacity.filter(|&v| v > 0))
        .or_else(|| dict.max_capacity.filter(|&v| v > 100))?;
    let pct = ((effective_max as f64 / design as f64) * 100.0).clamp(0.0, 100.0);
    Some(round_one_decimal(pct as f32))
}

/// 由电池电压（mV）与电流（mA）计算实时充放电功率（瓦特）。
fn resolve_battery_power_watts(dict: &RawBatteryDictionary) -> Option<f32> {
    let voltage_mv = dict.voltage_mv.filter(|&v| v > 0)?;
    let amperage_ma = dict.instant_amperage_ma.or(dict.amperage_ma)?;
    let watts = (voltage_mv as f64 * amperage_ma as f64) / 1_000_000.0;
    watts
        .is_finite()
        .then_some(round_two_decimals_f32(watts as f32))
}

/// 将原始电池温度字段或 HID 电池温度回退值换算为有效摄氏温度。
fn resolve_battery_temp_celsius(dict: &RawBatteryDictionary) -> Option<f32> {
    if let Some(raw) = dict.temperature_raw
        && raw > 0
    {
        let celsius = if raw > BATTERY_TEMP_CENTI_KELVIN_THRESHOLD {
            (raw as f64 / 100.0) - 273.15
        } else {
            raw as f64 / 100.0
        };
        let value = celsius as f32;
        if value.is_finite() && (MIN_VALID_TEMP_C..=MAX_VALID_TEMP_C).contains(&value) {
            return Some(round_one_decimal(value));
        }
    }
    dict.hid_battery_temp_celsius
        .filter(|v| v.is_finite() && (MIN_VALID_TEMP_C..=MAX_VALID_TEMP_C).contains(v))
        .map(round_one_decimal)
}

/// 从多个候选时间字段提取有效剩余续航或充满分钟数并过滤 65535 未知哨兵值。
fn resolve_battery_time_remaining(dict: &RawBatteryDictionary, is_charging: bool) -> Option<u32> {
    let candidates = if is_charging {
        [dict.avg_time_to_full_mins, dict.time_remaining_mins]
    } else {
        [dict.avg_time_to_empty_mins, dict.time_remaining_mins]
    };
    candidates
        .into_iter()
        .flatten()
        .find(|&mins| mins > 0 && mins < BATTERY_TIME_SENTINEL)
        .and_then(|mins| u32::try_from(mins).ok())
}

/// 依据硬件永久故障标志与最大容量健康度推导电池健康状态描述文本。
fn resolve_battery_condition(
    dict: &RawBatteryDictionary,
    max_capacity_percent: Option<f32>,
) -> String {
    if dict.permanent_failure_status.is_some_and(|v| v > 0) {
        return "Service Recommended".to_string();
    }
    if max_capacity_percent.is_some_and(|pct| pct < BATTERY_LOW_HEALTH_THRESHOLD) {
        return "Service Recommended".to_string();
    }
    "Normal".to_string()
}

/// 判断 HID 温度传感器名称是否归属于 Apple Silicon 处理器芯片或核心集群。
fn is_cpu_thermal_sensor_name(lower: &str) -> bool {
    lower.contains("pmu tdie")
        || lower.contains("soc mtr")
        || lower.contains("eacc mtr")
        || lower.contains("pacc mtr")
        || lower.contains("cpu")
}

/// 判断 HID 温度传感器名称是否归属于固态硬盘或 NAND 闪存通道。
fn is_disk_thermal_sensor_name(lower: &str) -> bool {
    lower.contains("nand") || lower.contains("nvme") || lower.contains("ssd")
}

/// 判断 HID 温度传感器名称是否归属于电池电量计或电芯热敏电阻。
fn is_battery_thermal_sensor_name(lower: &str) -> bool {
    lower.contains("gas gauge") || lower.contains("battery")
}

/// 计算非空样本集合的摄氏度算术均值并保留一位小数。
fn average_celsius(sum: f64, count: usize) -> Option<f32> {
    if count == 0 {
        return None;
    }
    Some(round_one_decimal((sum / count as f64) as f32))
}

/// 将单精度浮点数四舍五入至一位小数。
fn round_one_decimal(value: f32) -> f32 {
    (value * 10.0).round() / 10.0
}

/// 将单精度浮点数四舍五入至两位小数。
fn round_two_decimals_f32(value: f32) -> f32 {
    (value * 100.0).round() / 100.0
}

/// 将双精度浮点数四舍五入至两位小数。
fn round_two_decimals(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}
