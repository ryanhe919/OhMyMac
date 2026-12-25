//! 定义硬件与系统实时指标采集引擎的领域快照模型、采样模式与测速结果类型。

use serde::{Deserialize, Serialize};

/// 实时指标采集的功耗自适应采样模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MetricsSamplingMode {
    /// 菜单栏面板收起时的低频省电后台采样模式。
    #[default]
    Background,
    /// 菜单栏面板展开时的高频实时传感器与 Top-5 进程采样模式。
    ActivePopover,
}

/// 宿主机当前物理内存压力等级分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPressureLevel {
    /// 内存充裕且无明显换页压力。
    Normal,
    /// 内存开始紧张，系统正在加速压缩与回收缓存页。
    Warning,
    /// 内存压力严重，已频繁换出至交换空间或接近耗尽。
    Critical,
    /// 当前平台或权限下无法判定内存压力等级。
    #[default]
    Unknown,
}

/// 启动盘固态硬盘 SMART 硬件健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmartHealthStatus {
    /// 磁盘 SMART 自检通过且健康状态正常。
    Verified,
    /// 磁盘 SMART 报告即将故障或存在严重硬件异常。
    Failing,
    /// 目标磁盘或总线协议不支持 SMART 状态查询。
    Unsupported,
    /// 暂未探测到有效 SMART 健康状态。
    #[default]
    Unknown,
}

/// 单个高负载 CPU 或内存占用 Top 进程条目。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TopConsumerEntry {
    /// 进程编号。
    pub pid: u32,
    /// 进程展示名称。
    pub name: String,
    /// 进程瞬时 CPU 占用百分比。
    pub cpu_percent: f32,
    /// 进程常驻内存占用字节数。
    pub memory_bytes: u64,
}

/// 启动卷容量、APFS 可清除空间、SMART 状态与温度指标快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DiskMetricsSnapshot {
    /// 卷挂载路径。
    pub volume_path: String,
    /// 卷展示名称。
    pub volume_name: String,
    /// 卷总容量字节数。
    pub total_bytes: u64,
    /// 卷已用空间字节数。
    pub used_bytes: u64,
    /// 卷当前可用空间字节数。
    pub available_bytes: u64,
    /// macOS APFS 可清除空间估算字节数。
    pub purgeable_bytes: u64,
    /// 磁盘 SMART 健康自检状态。
    pub smart_status: SmartHealthStatus,
    /// 磁盘或 NAND 传感器温度（摄氏度）。
    pub temperature_celsius: Option<f32>,
}

/// 物理内存分布、交换空间占用、压力等级与 Top 内存进程快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct MemoryMetricsSnapshot {
    /// 物理内存总字节数。
    pub total_bytes: u64,
    /// 当前已用内存估算字节数。
    pub used_bytes: u64,
    /// 活跃内存页占用字节数。
    pub active_bytes: u64,
    /// 联动锁定内核内存字节数。
    pub wired_bytes: u64,
    /// 内存压缩器占用的物理字节数。
    pub compressed_bytes: u64,
    /// 已使用磁盘交换空间字节数。
    pub swap_used_bytes: u64,
    /// 宿主机当前内存压力等级。
    pub pressure: MemoryPressureLevel,
    /// 按内存占用降序排列的 Top 进程列表。
    pub top_processes: Vec<TopConsumerEntry>,
}

/// 处理器总负载、各逻辑核负载、运行时长、芯片温度与 Top CPU 进程快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CpuMetricsSnapshot {
    /// 全部逻辑核聚合后的总体 CPU 使用率百分比（0.0–100.0）。
    pub total_usage_percent: f32,
    /// 各逻辑核心对应的瞬时使用率百分比序列（0.0–100.0）。
    pub per_core_usage_percent: Vec<f32>,
    /// 宿主机逻辑处理器核心总数。
    pub core_count: u32,
    /// 系统自最近一次启动以来的运行时长秒数。
    pub uptime_secs: u64,
    /// Apple Silicon 或主板温度传感器读数（摄氏度）。
    pub temperature_celsius: Option<f32>,
    /// 按 CPU 占用降序排列的 Top 进程列表。
    pub top_processes: Vec<TopConsumerEntry>,
}

/// 实时网络吞吐速率、内外网地址与 Wi-Fi 信号状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkMetricsSnapshot {
    /// 当前活跃主网络接口名称（如 en0）。
    pub interface_name: Option<String>,
    /// 实时上行发送吞吐速率（字节/秒）。
    pub upload_bytes_per_sec: u64,
    /// 实时下行接收吞吐速率（字节/秒）。
    pub download_bytes_per_sec: u64,
    /// 当前活跃接口的局域网 IPv4 地址。
    pub local_ip: Option<String>,
    /// 可选缓存的外网公网 IP 地址。
    pub public_ip: Option<String>,
    /// 当前关联的 Wi-Fi SSID 名称。
    pub wifi_ssid: Option<String>,
    /// 标记是否因未授予 macOS 定位权限而被系统隐藏 Wi-Fi SSID。
    pub wifi_ssid_hidden_no_location_permission: bool,
    /// 当前 Wi-Fi 信号强度 RSSI（dBm）。
    pub wifi_rssi_dbm: Option<i32>,
    /// 当前主网络接口链路是否已连通。
    pub link_up: bool,
}

/// 按需调用 macOS networkQuality 测速返回的网络带宽与响应度结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct NetworkSpeedTestResult {
    /// 下行吞吐速率（Mbps）。
    pub download_mbps: f64,
    /// 上行吞吐速率（Mbps）。
    pub upload_mbps: f64,
    /// 网络往返响应度评分（RPM）。
    pub responsiveness_rpm: Option<u32>,
    /// 本次测速绑定的网络接口名称。
    pub interface_name: Option<String>,
    /// 测速总耗时毫秒数。
    pub duration_ms: u64,
    /// 测速完成时的 Unix 时间戳秒数。
    pub measured_at_epoch_secs: i64,
}

/// 笔记本内置电池健康度、循环次数、充放电功率、温度与续航快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BatteryMetricsSnapshot {
    /// 当前设备是否配备内置电池（台式机自动返回 false）。
    pub is_available: bool,
    /// 当前电量百分比（0–100）。
    pub charge_percent: Option<u8>,
    /// 电池是否正在充电。
    pub is_charging: bool,
    /// 是否已接入外部电源适配器。
    pub is_plugged_in: bool,
    /// 电池最大容量健康度百分比（0.0–100.0）。
    pub max_capacity_percent: Option<f32>,
    /// 电池累计充电循环次数。
    pub cycle_count: Option<u32>,
    /// 电池瞬时充放电功率（瓦特，充电为正、放电为负）。
    pub power_watts: Option<f32>,
    /// 电池温度（摄氏度）。
    pub temperature_celsius: Option<f32>,
    /// 预估剩余续航或充满所需分钟数。
    pub time_remaining_mins: Option<u32>,
    /// 电池健康状态说明文本（如 Normal / Service Recommended）。
    pub condition: Option<String>,
}

/// 已挂载外置存储卷或已连接蓝牙外设电量的统一设备指标条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExternalDeviceMetric {
    /// 设备稳定唯一标识。
    pub id: String,
    /// 设备展示名称。
    pub name: String,
    /// 设备类别（external_disk 或 bluetooth）。
    pub kind: String,
    /// 外置磁盘总容量字节数。
    pub total_bytes: Option<u64>,
    /// 外置磁盘当前可用容量字节数。
    pub available_bytes: Option<u64>,
    /// 蓝牙外设当前电量百分比（0–100）。
    pub battery_percent: Option<u8>,
    /// 外置磁盘挂载点绝对路径。
    pub mount_path: Option<String>,
    /// 外置磁盘是否支持安全推出。
    pub is_ejectable: bool,
}

/// 聚合磁盘、内存、CPU、网络、电池、废纸篓与外置设备的全机实时指标总快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SystemMetricsSnapshot {
    /// 本次采集使用的功耗自适应采样模式。
    pub mode: MetricsSamplingMode,
    /// 采样完成时的 Unix 时间戳秒数。
    pub sampled_at_epoch_secs: i64,
    /// 启动卷磁盘容量、SMART 与温度快照。
    pub disk: DiskMetricsSnapshot,
    /// 物理内存、压缩/交换与压力快照。
    pub memory: MemoryMetricsSnapshot,
    /// 处理器总负载、各核负载、温度与运行时长快照。
    pub cpu: CpuMetricsSnapshot,
    /// 网络吞吐速率、地址与 Wi-Fi 状态快照。
    pub network: NetworkMetricsSnapshot,
    /// 内置电池健康与充放电状态快照。
    pub battery: BatteryMetricsSnapshot,
    /// 当前用户废纸篓占用总字节数。
    pub trash_total_bytes: u64,
    /// 当前挂载的外置磁盘与已连接蓝牙外设指标列表。
    pub external_devices: Vec<ExternalDeviceMetric>,
}
