//! 电池字典归一化（含 deci-Kelvin 温度换算与台式机降级）及 Apple Silicon HID 温度分类模块。

use omm_domain::BatteryMetricsSnapshot;

use crate::metrics_parsers::round_one_decimal;

const BATTERY_TIME_SENTINEL: i64 = 65_535; // macOS IOKit 电池未知剩余时间哨兵常量
const BATTERY_TEMP_CENTI_KELVIN_THRESHOLD: i64 = 20_000; // 区分厘开尔文与分开尔文的电池温度阈值
const KELVIN_TO_CELSIUS_OFFSET: f64 = 273.15; // 开尔文换算摄氏度的零点偏移量
const BATTERY_LOW_HEALTH_THRESHOLD: f32 = 80.0; // 电池建议维修的最大容量健康度阈值百分比
const MIN_VALID_BATTERY_TEMP_C: f32 = -20.0; // 电池有效摄氏温度下限
const MAX_VALID_BATTERY_TEMP_C: f32 = 100.0; // 电池有效摄氏温度上限
const MIN_THERMAL_SENSOR_C: f32 = 5.0; // 芯片与固态硬盘温度传感器合理读数下限
const MAX_THERMAL_SENSOR_C: f32 = 125.0; // 芯片与固态硬盘温度传感器合理读数上限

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
    /// IOKit 原始温度字段（分开尔文 0.1K 或厘开尔文 0.01K）。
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
        if !value.is_finite() || *value < MIN_THERMAL_SENSOR_C || *value > MAX_THERMAL_SENSOR_C {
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

/// 将 macOS AppleSmartBattery 的分开尔文（0.1K）或厘开尔文温度转换为摄氏度并按需回退至 HID 读数。
fn resolve_battery_temp_celsius(dict: &RawBatteryDictionary) -> Option<f32> {
    if let Some(raw) = dict.temperature_raw
        && raw > 0
    {
        let celsius = if raw > BATTERY_TEMP_CENTI_KELVIN_THRESHOLD {
            (raw as f64 / 100.0) - KELVIN_TO_CELSIUS_OFFSET
        } else {
            (raw as f64 / 10.0) - KELVIN_TO_CELSIUS_OFFSET
        };
        let value = celsius as f32;
        if value.is_finite()
            && (MIN_VALID_BATTERY_TEMP_C..=MAX_VALID_BATTERY_TEMP_C).contains(&value)
        {
            return Some(round_two_decimals_f32(value));
        }
    }
    dict.hid_battery_temp_celsius
        .filter(|v| {
            v.is_finite() && (MIN_VALID_BATTERY_TEMP_C..=MAX_VALID_BATTERY_TEMP_C).contains(v)
        })
        .map(round_two_decimals_f32)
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

/// 将单精度浮点数四舍五入至两位小数。
fn round_two_decimals_f32(value: f32) -> f32 {
    (value * 100.0).round() / 100.0
}
