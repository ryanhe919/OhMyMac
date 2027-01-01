//! 有状态硬件与系统实时指标采样引擎，支持后台省电与面板实时双模式、零泄漏计数差分及按需测速。

#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use omm_domain::{
    CpuMetricsSnapshot, DiskMetricsSnapshot, DomainError, ExternalDeviceMetric,
    MetricsSamplingMode, NetworkMetricsSnapshot, NetworkSpeedTestResult, SmartHealthStatus,
    SystemMetricsSnapshot,
};
use omm_scanner::{file_disk_bytes, now_epoch_secs};
use tokio::sync::Notify;

use crate::memory_disk::{probe_apfs_purgeable_bytes, read_unix_statvfs};
use crate::metrics_hardware_parsers::{ThermalSensorReadings, normalize_battery_snapshot};
use crate::metrics_iokit::{HidThermalClient, read_battery_dictionary};
use crate::metrics_network::{read_network_counters, run_network_speed_test_async};
use crate::metrics_parsers::{
    CpuCoreTicks, compute_network_rate_bytes_per_sec, compute_per_core_cpu_usage,
    select_top_consumers,
};
use crate::metrics_sensors::{
    probe_startup_disk_smart_status, read_cpu_core_ticks, read_detailed_memory_metrics,
    read_system_uptime_secs,
};
use crate::process_monitor::sample_running_processes_for_metrics_async;
use crate::spotlight_volume::{is_blocked_system_volume_path, resolve_startup_disk_name};

const VOLUMES_ROOT: &str = "/Volumes"; // macOS 外置挂载卷默认根目录
const SMART_CACHE_TTL: Duration = Duration::from_secs(300); // 启动盘 SMART 健康状态缓存有效时长
const PURGEABLE_CACHE_TTL_BG: Duration = Duration::from_secs(30); // 后台模式 APFS 可清除空间 XPC 查询缓存有效时长
const PURGEABLE_CACHE_TTL_ACTIVE: Duration = Duration::from_secs(5); // 面板活跃模式 APFS 可清除空间缓存有效时长
const TRASH_CACHE_TTL: Duration = Duration::from_secs(15); // 面板活跃模式废纸篓空间聚合结果的缓存有效时长
const TRASH_BG_CACHE_TTL: Duration = Duration::from_secs(60); // 后台模式废纸篓空间聚合结果的缓存有效时长
const MAX_TRASH_WALK_ENTRIES: usize = 100_000; // 单次废纸篓统计遍历允许访问的最大条目数上限
const MAX_EXTERNAL_DEVICES: usize = 24; // 单次外置挂载卷枚举返回的最大设备数量
const TOP_PROCESS_LIMIT: usize = 5; // 实时面板模式下展示的 Top CPU 与内存进程数量上限
#[cfg(target_os = "macos")]
const VIRTUAL_FS_TYPES: &[&str] = &[
    // 外置磁盘发现阶段忽略的虚拟或系统只读文件系统类型集合
    "devfs", "autofs", "nullfs", "vmhgfs", "osxfuse", "lifs",
];

/// 记录上一次网络字节计数器基线以便无阻塞计算实时吞吐速率。
#[derive(Debug, Clone)]
struct NetCounterBaseline {
    interface_name: Option<String>,
    rx_bytes: u64,
    tx_bytes: u64,
    sampled_at: Instant,
}

/// 维护前序 CPU 时间片、网络流量基线与低频缓存的有状态硬件指标采样器。
#[derive(Debug)]
pub struct SystemMetricsSampler {
    prev_cpu_ticks: Option<Vec<CpuCoreTicks>>,
    prev_net: Option<NetCounterBaseline>,
    cached_smart: Option<(SmartHealthStatus, Instant)>,
    cached_purgeable: Option<(u64, Instant)>,
    cached_trash_bytes: Option<(u64, Instant)>,
    thermal_client: HidThermalClient,
    startup_volume_name: String,
}

impl Default for SystemMetricsSampler {
    /// 创建具备空差分基线的新硬件指标采样器实例。
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMetricsSampler {
    /// 初始化有状态硬件指标采样器并缓存启动卷展示名称。
    pub fn new() -> Self {
        Self {
            prev_cpu_ticks: None,
            prev_net: None,
            cached_smart: None,
            cached_purgeable: None,
            cached_trash_bytes: None,
            thermal_client: HidThermalClient::new(),
            startup_volume_name: resolve_startup_disk_name(Path::new(VOLUMES_ROOT)),
        }
    }

    /// 主动清空废纸篓空间短期缓存，确保废纸篓清倒或文件移入后下次采样立即读取最新大小。
    pub fn invalidate_trash_cache(&mut self) {
        self.cached_trash_bytes = None;
    }

    /// 主动清空 APFS 可清除空间短期缓存，确保快照瘦身或空间维护后下次采样立即读取最新值。
    pub fn invalidate_purgeable_cache(&mut self) {
        self.cached_purgeable = None;
    }

    /// 按指定采样模式执行一次低开销硬件指标采集并更新差分计数器基线。
    pub fn sample(&mut self, mode: MetricsSamplingMode) -> SystemMetricsSnapshot {
        let now = Instant::now();
        let active = mode == MetricsSamplingMode::ActivePopover;
        let thermals = if active {
            self.thermal_client.read_thermals()
        } else {
            ThermalSensorReadings::default()
        };

        let cpu = self.sample_cpu(thermals.cpu_celsius);
        let memory = read_detailed_memory_metrics();
        let network = self.sample_network(now);
        let disk = self.sample_disk(now, active, thermals.disk_celsius);
        let mut raw_battery = read_battery_dictionary();
        if let Some(ref mut dict) = raw_battery {
            dict.hid_battery_temp_celsius = thermals.battery_celsius;
        }
        let battery = normalize_battery_snapshot(raw_battery);
        let external_devices = if active {
            discover_external_disk_metrics()
        } else {
            Vec::new()
        };
        let trash_total_bytes = self.sample_trash_bytes(now, active, &external_devices);

        SystemMetricsSnapshot {
            mode,
            sampled_at_epoch_secs: now_epoch_secs(),
            disk,
            memory,
            cpu,
            network,
            battery,
            trash_total_bytes,
            external_devices,
        }
    }

    /// 采集各逻辑核时间片并与前序快照做差分计算总体与逐核 CPU 使用率。
    fn sample_cpu(&mut self, temperature_celsius: Option<f32>) -> CpuMetricsSnapshot {
        let curr_ticks = read_cpu_core_ticks();
        let (total_usage_percent, per_core_usage_percent) = match self.prev_cpu_ticks.as_deref() {
            Some(prev) => compute_per_core_cpu_usage(prev, &curr_ticks),
            None => (0.0, vec![0.0; curr_ticks.len()]),
        };
        let core_count = curr_ticks.len() as u32;
        self.prev_cpu_ticks = Some(curr_ticks);

        CpuMetricsSnapshot {
            total_usage_percent,
            per_core_usage_percent,
            core_count,
            uptime_secs: read_system_uptime_secs(),
            temperature_celsius,
            top_processes: Vec::new(),
        }
    }

    /// 采集活跃主网络接口累计字节数并与前序时间戳做差分计算实时上下行速率。
    fn sample_network(&mut self, now: Instant) -> NetworkMetricsSnapshot {
        let raw = read_network_counters();
        let (upload_bytes_per_sec, download_bytes_per_sec) = match self.prev_net.as_ref() {
            Some(prev) if prev.interface_name == raw.interface_name => {
                let elapsed = now.saturating_duration_since(prev.sampled_at).as_secs_f64();
                let up = compute_network_rate_bytes_per_sec(prev.tx_bytes, raw.tx_bytes, elapsed);
                let down = compute_network_rate_bytes_per_sec(prev.rx_bytes, raw.rx_bytes, elapsed);
                (up, down)
            }
            _ => (0, 0),
        };
        self.prev_net = Some(NetCounterBaseline {
            interface_name: raw.interface_name.clone(),
            rx_bytes: raw.rx_bytes,
            tx_bytes: raw.tx_bytes,
            sampled_at: now,
        });

        NetworkMetricsSnapshot {
            interface_name: raw.interface_name,
            upload_bytes_per_sec,
            download_bytes_per_sec,
            local_ip: raw.local_ip,
            public_ip: None,
            wifi_ssid: None,
            wifi_ssid_hidden_no_location_permission: false,
            wifi_rssi_dbm: None,
            link_up: raw.link_up,
        }
    }

    /// 采集启动卷磁盘总容量、已用与可用字节、APFS 可清除空间及带 TTL 缓存的 SMART 状态。
    fn sample_disk(
        &mut self,
        now: Instant,
        active: bool,
        temperature_celsius: Option<f32>,
    ) -> DiskMetricsSnapshot {
        let root_path = Path::new("/");
        let (available_bytes, total_bytes) = read_unix_statvfs(root_path).unwrap_or((0, 0));
        let purgeable_bytes = self.resolve_purgeable_bytes(root_path, available_bytes, now, active);
        let used_bytes = total_bytes.saturating_sub(available_bytes);
        let smart_status = self.resolve_smart_status(now, active);

        DiskMetricsSnapshot {
            volume_path: "/".to_string(),
            volume_name: self.startup_volume_name.clone(),
            total_bytes,
            used_bytes,
            available_bytes,
            purgeable_bytes,
            smart_status,
            temperature_celsius,
        }
    }

    /// 按模式 TTL 缓存 APFS 可清除空间 XPC 查询结果，避免高频轮询重复唤醒系统守护进程。
    fn resolve_purgeable_bytes(
        &mut self,
        root_path: &Path,
        available_bytes: u64,
        now: Instant,
        active: bool,
    ) -> u64 {
        let ttl = if active {
            PURGEABLE_CACHE_TTL_ACTIVE
        } else {
            PURGEABLE_CACHE_TTL_BG
        };
        if let Some((cached, cached_at)) = self.cached_purgeable
            && now.saturating_duration_since(cached_at) < ttl
        {
            return cached;
        }
        let fresh = probe_apfs_purgeable_bytes(root_path, available_bytes).unwrap_or(0);
        self.cached_purgeable = Some((fresh, now));
        fresh
    }

    /// 在面板活跃模式且缓存过期时按需刷新 SMART 状态，后台模式仅复用已有缓存避免子进程开销。
    fn resolve_smart_status(&mut self, now: Instant, active: bool) -> SmartHealthStatus {
        if let Some((status, cached_at)) = self.cached_smart
            && (!active || now.saturating_duration_since(cached_at) < SMART_CACHE_TTL)
        {
            return status;
        }
        if !active {
            return SmartHealthStatus::Unknown;
        }
        let fresh = probe_startup_disk_smart_status();
        self.cached_smart = Some((fresh, now));
        fresh
    }

    /// 按模式 TTL 聚合 ~/.Trash 与外置卷 .Trashes/<uid> 总占用，冷启动及缓存失效后立即采样。
    fn sample_trash_bytes(
        &mut self,
        now: Instant,
        active: bool,
        external_devices: &[ExternalDeviceMetric],
    ) -> u64 {
        let ttl = if active {
            TRASH_CACHE_TTL
        } else {
            TRASH_BG_CACHE_TTL
        };
        if let Some((bytes, cached_at)) = self.cached_trash_bytes
            && now.saturating_duration_since(cached_at) < ttl
        {
            return bytes;
        }
        let home_trash = resolve_user_trash_dir();
        let uid = current_effective_uid();
        let external_trashes: Vec<PathBuf> = if active {
            external_devices
                .iter()
                .filter_map(|dev| dev.mount_path.as_deref())
                .map(|mount| Path::new(mount).join(".Trashes").join(uid.to_string()))
                .collect()
        } else {
            collect_external_trash_dirs_in(Path::new(VOLUMES_ROOT), uid)
        };
        let fresh = calculate_multi_volume_trash_bytes(home_trash.as_deref(), &external_trashes);
        self.cached_trash_bytes = Some((fresh, now));
        fresh
    }
}

/// 在阻塞线程池中安全借用采样器锁并按需在面板活跃模式下异步补齐 Top-5 CPU 与内存进程。
pub async fn sample_system_metrics_async(
    sampler: Arc<Mutex<SystemMetricsSampler>>,
    mode: MetricsSamplingMode,
) -> SystemMetricsSnapshot {
    let base = tokio::task::spawn_blocking(move || {
        let mut guard = sampler
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.sample(mode)
    })
    .await
    .unwrap_or_default();

    if mode != MetricsSamplingMode::ActivePopover {
        return base;
    }

    let mut snapshot = base;
    if let Ok(proc_snap) = sample_running_processes_for_metrics_async().await {
        let (top_cpu, top_mem) = select_top_consumers(&proc_snap.processes, TOP_PROCESS_LIMIT);
        snapshot.cpu.top_processes = top_cpu;
        snapshot.memory.top_processes = top_mem;
    }
    snapshot
}

/// 异步触发按需网络测速（macOS networkQuality -c），支持取消标志与即时信号唤醒。
pub async fn run_network_speed_test(
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) -> Result<NetworkSpeedTestResult, DomainError> {
    run_network_speed_test_async(cancel_flag, cancel_notify).await
}

/// 有界统计指定废纸篓目录内的文件占用总字节数，遇到权限不足或无 FDA 时优雅返回零。
pub fn calculate_trash_size_in(trash_dir: &Path) -> u64 {
    let mut visited: usize = 0;
    accumulate_trash_dir_bytes(trash_dir, &mut visited)
}

/// 在共享有界条目预算下聚合主卷 ~/.Trash 与各已挂载外置卷 .Trashes/<uid> 的总字节数。
pub fn calculate_multi_volume_trash_bytes(
    home_trash: Option<&Path>,
    external_trash_dirs: &[PathBuf],
) -> u64 {
    let mut visited: usize = 0;
    let mut total: u64 = 0;
    if let Some(dir) = home_trash {
        total = total.saturating_add(accumulate_trash_dir_bytes(dir, &mut visited));
    }
    for dir in external_trash_dirs {
        if visited >= MAX_TRASH_WALK_ENTRIES {
            break;
        }
        total = total.saturating_add(accumulate_trash_dir_bytes(dir, &mut visited));
    }
    total
}

/// 枚举指定卷根目录下合法非符号链接外置卷对应的 .Trashes/<uid> 候选目录路径。
pub fn collect_external_trash_dirs_in(volumes_root: &Path, uid: u32) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(volumes_root) else {
        return Vec::new();
    };
    let uid_str = uid.to_string();
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    let mut trash_dirs = Vec::new();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let candidate = path.join(".Trashes").join(&uid_str);
        if candidate.is_dir() {
            trash_dirs.push(candidate);
        }
    }
    trash_dirs
}

/// 遍历单个废纸篓目录并按 APFS 物理块占用累加常规文件字节数，跳过顶层 `.DS_Store` 与符号链接。
fn accumulate_trash_dir_bytes(trash_dir: &Path, visited: &mut usize) -> u64 {
    let mut stack = vec![trash_dir.to_path_buf()];
    let mut total_bytes: u64 = 0;

    while let Some(dir) = stack.pop() {
        let is_root = dir == trash_dir;
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if *visited >= MAX_TRASH_WALK_ENTRIES {
                return total_bytes;
            }
            *visited += 1;
            let child = entry.path();
            if is_root
                && child
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == ".DS_Store")
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(file_disk_bytes(&meta));
            }
        }
    }
    total_bytes
}

/// 发现当前宿主机 /Volumes 下已挂载的可写外置存储卷容量信息并排除只读镜像与系统卷。
pub fn discover_external_disk_metrics() -> Vec<ExternalDeviceMetric> {
    discover_external_disk_metrics_in(Path::new(VOLUMES_ROOT), true)
}

/// 在指定卷挂载根目录下枚举符合外置磁盘条件的挂载卷列表（支持沙盒单测）。
pub fn discover_external_disk_metrics_in(
    volumes_root: &Path,
    require_distinct_mount: bool,
) -> Vec<ExternalDeviceMetric> {
    let Ok(entries) = fs::read_dir(volumes_root) else {
        return Vec::new();
    };
    #[cfg(unix)]
    let root_dev = fs::metadata(volumes_root).ok().map(|m| m.dev());
    #[cfg(not(unix))]
    let root_dev: Option<u64> = None;
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    let mut devices = Vec::new();
    for path in paths {
        if devices.len() >= MAX_EXTERNAL_DEVICES {
            break;
        }
        if let Some(metric) = inspect_external_volume(&path, root_dev, require_distinct_mount) {
            devices.push(metric);
        }
    }
    devices
}

/// 评估单个候选挂载目录是否为有效外置存储卷并采集其容量与可用空间。
fn inspect_external_volume(
    path: &Path,
    #[cfg(unix)] volumes_root_dev: Option<u64>,
    #[cfg(not(unix))] _volumes_root_dev: Option<u64>,
    require_distinct_mount: bool,
) -> Option<ExternalDeviceMetric> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with('.') {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let check_path = if require_distinct_mount {
        path.to_path_buf()
    } else {
        Path::new(VOLUMES_ROOT).join(name)
    };
    if is_blocked_system_volume_path(&check_path) {
        return None;
    }
    #[cfg(unix)]
    if require_distinct_mount && volumes_root_dev.is_some_and(|dev| meta.dev() == dev) {
        return None;
    }
    if require_distinct_mount && !is_writable_non_virtual_mount(path) {
        return None;
    }
    let (available_bytes, total_bytes) = read_unix_statvfs(path)?;
    let mount_path = path.to_string_lossy().to_string();
    Some(ExternalDeviceMetric {
        id: format!("disk:{mount_path}"),
        name: name.to_string(),
        kind: "external_disk".to_string(),
        total_bytes: Some(total_bytes),
        available_bytes: Some(available_bytes),
        battery_percent: None,
        mount_path: Some(mount_path),
        is_ejectable: true,
    })
}

/// 在 macOS 上通过 statfs 排除只读 .dmg 镜像与 devfs/autofs 等虚拟系统挂载点。
#[cfg(target_os = "macos")]
pub(crate) fn is_writable_non_virtual_mount(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return false;
    }
    if (stat.f_flags as i32 & libc::MNT_RDONLY) != 0 {
        return false;
    }
    let fstype = unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    !VIRTUAL_FS_TYPES.contains(&fstype.as_str())
}

/// 在非 macOS 平台上放行通过基础挂载点校验的外部卷路径。
#[cfg(not(target_os = "macos"))]
pub(crate) fn is_writable_non_virtual_mount(_path: &Path) -> bool {
    true
}

/// 定位当前登录用户的废纸篓绝对目录路径（~/.Trash）。
fn resolve_user_trash_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".Trash"))
}

/// 获取当前进程的有效用户标识（UID）以定位外置卷 .Trashes/<uid> 子目录。
#[cfg(unix)]
fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 非 Unix 平台返回零 UID 占位值以保证跨平台编译兼容。
#[cfg(not(unix))]
fn current_effective_uid() -> u32 {
    0
}

#[cfg(test)]
#[path = "metrics_tests.rs"]
mod tests;
