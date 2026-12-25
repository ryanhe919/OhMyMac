//! 硬件与系统实时指标采集模块的 UniFFI 跨语言枚举与记录模型定义。

/// 跨语言传输的实时指标功耗自适应采样模式枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMetricsSamplingMode {
    Background,
    ActivePopover,
}

/// 跨语言传输的物理内存压力等级枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMemoryPressureLevel {
    Normal,
    Warning,
    Critical,
    Unknown,
}

/// 跨语言传输的启动盘 SMART 健康状态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSmartHealthStatus {
    Verified,
    Failing,
    Unsupported,
    Unknown,
}

/// 跨语言传输的高负载 Top CPU 或内存占用进程条目记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiTopConsumerEntry {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
}

/// 跨语言传输的启动卷磁盘容量、APFS 可清除空间、SMART 状态与温度快照记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiDiskMetricsSnapshot {
    pub volume_path: String,
    pub volume_name: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub purgeable_bytes: u64,
    pub smart_status: FfiSmartHealthStatus,
    pub temperature_celsius: Option<f32>,
}

/// 跨语言传输的物理内存分布、交换空间占用、压力等级与 Top 内存进程快照记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiMemoryMetricsSnapshot {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub active_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub swap_used_bytes: u64,
    pub pressure: FfiMemoryPressureLevel,
    pub top_processes: Vec<FfiTopConsumerEntry>,
}

/// 跨语言传输的处理器总负载、各核负载、运行时长、温度与 Top CPU 进程快照记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiCpuMetricsSnapshot {
    pub total_usage_percent: f32,
    pub per_core_usage_percent: Vec<f32>,
    pub core_count: u32,
    pub uptime_secs: u64,
    pub temperature_celsius: Option<f32>,
    pub top_processes: Vec<FfiTopConsumerEntry>,
}

/// 跨语言传输的网络实时吞吐速率、IP 地址与 Wi-Fi 信号状态快照记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNetworkMetricsSnapshot {
    pub interface_name: Option<String>,
    pub upload_bytes_per_sec: u64,
    pub download_bytes_per_sec: u64,
    pub local_ip: Option<String>,
    pub public_ip: Option<String>,
    pub wifi_ssid: Option<String>,
    pub wifi_ssid_hidden_no_location_permission: bool,
    pub wifi_rssi_dbm: Option<i32>,
    pub link_up: bool,
}

/// 跨语言传输的按需网络测速吞吐与响应度结果记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiNetworkSpeedTestResult {
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub responsiveness_rpm: Option<u32>,
    pub interface_name: Option<String>,
    pub duration_ms: u64,
    pub measured_at_epoch_secs: i64,
}

/// 跨语言传输的笔记本内置电池健康度、功率、温度与续航快照记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiBatteryMetricsSnapshot {
    pub is_available: bool,
    pub charge_percent: Option<u8>,
    pub is_charging: bool,
    pub is_plugged_in: bool,
    pub max_capacity_percent: Option<f32>,
    pub cycle_count: Option<u32>,
    pub power_watts: Option<f32>,
    pub temperature_celsius: Option<f32>,
    pub time_remaining_mins: Option<u32>,
    pub condition: Option<String>,
}

/// 跨语言传输的外置存储卷或蓝牙外设电量指标记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExternalDeviceMetric {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub battery_percent: Option<u8>,
    pub mount_path: Option<String>,
    pub is_ejectable: bool,
}

/// 跨语言传输的全机实时硬件与系统监控指标总快照记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiSystemMetricsSnapshot {
    pub mode: FfiMetricsSamplingMode,
    pub sampled_at_epoch_secs: i64,
    pub disk: FfiDiskMetricsSnapshot,
    pub memory: FfiMemoryMetricsSnapshot,
    pub cpu: FfiCpuMetricsSnapshot,
    pub network: FfiNetworkMetricsSnapshot,
    pub battery: FfiBatteryMetricsSnapshot,
    pub trash_total_bytes: u64,
    pub external_devices: Vec<FfiExternalDeviceMetric>,
}
