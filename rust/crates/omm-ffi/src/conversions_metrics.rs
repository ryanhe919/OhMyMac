//! 硬件与系统实时指标领域模型与 UniFFI 跨语言记录的双向转换实现。

use omm_domain::{
    BatteryMetricsSnapshot, CpuMetricsSnapshot, DiskMetricsSnapshot, ExternalDeviceMetric,
    MemoryMetricsSnapshot, MemoryPressureLevel, MetricsSamplingMode, NetworkMetricsSnapshot,
    NetworkSpeedTestResult, SmartHealthStatus, SystemMetricsSnapshot, TopConsumerEntry,
};

use crate::models_metrics::{
    FfiBatteryMetricsSnapshot, FfiCpuMetricsSnapshot, FfiDiskMetricsSnapshot,
    FfiExternalDeviceMetric, FfiMemoryMetricsSnapshot, FfiMemoryPressureLevel,
    FfiMetricsSamplingMode, FfiNetworkMetricsSnapshot, FfiNetworkSpeedTestResult,
    FfiSmartHealthStatus, FfiSystemMetricsSnapshot, FfiTopConsumerEntry,
};

impl From<FfiMetricsSamplingMode> for MetricsSamplingMode {
    /// 将 FFI 采样模式转换为内部领域采样模式。
    fn from(value: FfiMetricsSamplingMode) -> Self {
        match value {
            FfiMetricsSamplingMode::Background => Self::Background,
            FfiMetricsSamplingMode::ActivePopover => Self::ActivePopover,
        }
    }
}

impl From<MetricsSamplingMode> for FfiMetricsSamplingMode {
    /// 将内部领域采样模式转换为 FFI 采样模式。
    fn from(value: MetricsSamplingMode) -> Self {
        match value {
            MetricsSamplingMode::Background => Self::Background,
            MetricsSamplingMode::ActivePopover => Self::ActivePopover,
        }
    }
}

impl From<MemoryPressureLevel> for FfiMemoryPressureLevel {
    /// 将内部内存压力等级转换为 FFI 枚举。
    fn from(value: MemoryPressureLevel) -> Self {
        match value {
            MemoryPressureLevel::Normal => Self::Normal,
            MemoryPressureLevel::Warning => Self::Warning,
            MemoryPressureLevel::Critical => Self::Critical,
            MemoryPressureLevel::Unknown => Self::Unknown,
        }
    }
}

impl From<SmartHealthStatus> for FfiSmartHealthStatus {
    /// 将内部磁盘 SMART 状态转换为 FFI 枚举。
    fn from(value: SmartHealthStatus) -> Self {
        match value {
            SmartHealthStatus::Verified => Self::Verified,
            SmartHealthStatus::Failing => Self::Failing,
            SmartHealthStatus::Unsupported => Self::Unsupported,
            SmartHealthStatus::Unknown => Self::Unknown,
        }
    }
}

impl From<TopConsumerEntry> for FfiTopConsumerEntry {
    /// 将领域 Top 负载进程条目转换为 FFI 记录。
    fn from(value: TopConsumerEntry) -> Self {
        Self {
            pid: value.pid,
            name: value.name,
            cpu_percent: value.cpu_percent,
            memory_bytes: value.memory_bytes,
        }
    }
}

impl From<DiskMetricsSnapshot> for FfiDiskMetricsSnapshot {
    /// 将领域磁盘指标快照转换为 FFI 记录。
    fn from(value: DiskMetricsSnapshot) -> Self {
        Self {
            volume_path: value.volume_path,
            volume_name: value.volume_name,
            total_bytes: value.total_bytes,
            used_bytes: value.used_bytes,
            available_bytes: value.available_bytes,
            purgeable_bytes: value.purgeable_bytes,
            smart_status: value.smart_status.into(),
            temperature_celsius: value.temperature_celsius,
        }
    }
}

impl From<MemoryMetricsSnapshot> for FfiMemoryMetricsSnapshot {
    /// 将领域内存指标快照转换为 FFI 记录。
    fn from(value: MemoryMetricsSnapshot) -> Self {
        Self {
            total_bytes: value.total_bytes,
            used_bytes: value.used_bytes,
            active_bytes: value.active_bytes,
            wired_bytes: value.wired_bytes,
            compressed_bytes: value.compressed_bytes,
            swap_used_bytes: value.swap_used_bytes,
            pressure: value.pressure.into(),
            top_processes: value.top_processes.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<CpuMetricsSnapshot> for FfiCpuMetricsSnapshot {
    /// 将领域处理器指标快照转换为 FFI 记录。
    fn from(value: CpuMetricsSnapshot) -> Self {
        Self {
            total_usage_percent: value.total_usage_percent,
            per_core_usage_percent: value.per_core_usage_percent,
            core_count: value.core_count,
            uptime_secs: value.uptime_secs,
            temperature_celsius: value.temperature_celsius,
            top_processes: value.top_processes.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<NetworkMetricsSnapshot> for FfiNetworkMetricsSnapshot {
    /// 将领域网络指标快照转换为 FFI 记录。
    fn from(value: NetworkMetricsSnapshot) -> Self {
        Self {
            interface_name: value.interface_name,
            upload_bytes_per_sec: value.upload_bytes_per_sec,
            download_bytes_per_sec: value.download_bytes_per_sec,
            local_ip: value.local_ip,
            public_ip: value.public_ip,
            wifi_ssid: value.wifi_ssid,
            wifi_ssid_hidden_no_location_permission: value.wifi_ssid_hidden_no_location_permission,
            wifi_rssi_dbm: value.wifi_rssi_dbm,
            link_up: value.link_up,
        }
    }
}

impl From<NetworkSpeedTestResult> for FfiNetworkSpeedTestResult {
    /// 将领域网络测速结果转换为 FFI 记录。
    fn from(value: NetworkSpeedTestResult) -> Self {
        Self {
            download_mbps: value.download_mbps,
            upload_mbps: value.upload_mbps,
            responsiveness_rpm: value.responsiveness_rpm,
            interface_name: value.interface_name,
            duration_ms: value.duration_ms,
            measured_at_epoch_secs: value.measured_at_epoch_secs,
        }
    }
}

impl From<BatteryMetricsSnapshot> for FfiBatteryMetricsSnapshot {
    /// 将领域电池指标快照转换为 FFI 记录。
    fn from(value: BatteryMetricsSnapshot) -> Self {
        Self {
            is_available: value.is_available,
            charge_percent: value.charge_percent,
            is_charging: value.is_charging,
            is_plugged_in: value.is_plugged_in,
            max_capacity_percent: value.max_capacity_percent,
            cycle_count: value.cycle_count,
            power_watts: value.power_watts,
            temperature_celsius: value.temperature_celsius,
            time_remaining_mins: value.time_remaining_mins,
            condition: value.condition,
        }
    }
}

impl From<ExternalDeviceMetric> for FfiExternalDeviceMetric {
    /// 将领域外置设备或蓝牙外设条目转换为 FFI 记录。
    fn from(value: ExternalDeviceMetric) -> Self {
        Self {
            id: value.id,
            name: value.name,
            kind: value.kind,
            total_bytes: value.total_bytes,
            available_bytes: value.available_bytes,
            battery_percent: value.battery_percent,
            mount_path: value.mount_path,
            is_ejectable: value.is_ejectable,
        }
    }
}

impl From<SystemMetricsSnapshot> for FfiSystemMetricsSnapshot {
    /// 将领域全机实时硬件指标总快照转换为 FFI 记录。
    fn from(value: SystemMetricsSnapshot) -> Self {
        Self {
            mode: value.mode.into(),
            sampled_at_epoch_secs: value.sampled_at_epoch_secs,
            disk: value.disk.into(),
            memory: value.memory.into(),
            cpu: value.cpu.into(),
            network: value.network.into(),
            battery: value.battery.into(),
            trash_total_bytes: value.trash_total_bytes,
            external_devices: value.external_devices.into_iter().map(Into::into).collect(),
        }
    }
}
