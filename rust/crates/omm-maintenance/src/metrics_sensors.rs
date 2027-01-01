//! 操作系统底层 CPU 时间片、系统运行时长、物理内存统计与启动盘物理整盘 SMART 状态探测模块。

#[cfg(target_os = "macos")]
use std::collections::HashSet;
#[cfg(target_os = "macos")]
use std::ffi::CString;
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use omm_domain::{MemoryMetricsSnapshot, MemoryPressureLevel, SmartHealthStatus};
#[cfg(target_os = "macos")]
use omm_scanner::run_command_output_sync;

use crate::metrics_parsers::CpuCoreTicks;
#[cfg(not(target_os = "macos"))]
use crate::metrics_parsers::parse_proc_stat_ticks;
#[cfg(target_os = "macos")]
use crate::metrics_parsers::{
    classify_macos_pressure_level, extract_physical_whole_disk_id, parse_diskutil_smart_status,
};

#[cfg(target_os = "macos")]
const DEFAULT_PAGE_SIZE: u64 = 16_384; // macOS Apple Silicon 默认内存页大小字节数
#[cfg(target_os = "macos")]
const DISKUTIL_BIN: &str = "/usr/sbin/diskutil"; // macOS 磁盘信息与 SMART 探测命令行绝对路径
#[cfg(target_os = "macos")]
const DISKUTIL_SMART_TIMEOUT: Duration = Duration::from_secs(2); // SMART 状态查询有界超时时间
#[cfg(target_os = "macos")]
const MAX_SMART_DISK_HOPS: usize = 2; // 沿 APFS 快照/容器追溯物理整盘的最大跳转次数

#[cfg(target_os = "macos")]
unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t; // 当前进程 Mach 任务端口全局静态句柄
    /// 获取当前宿主机 Mach 端口发送权句柄。
    fn mach_host_self() -> libc::mach_port_t;
    /// 释放已获取的 Mach 端口发送权引用计数防止宿主机端口泄漏。
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

/// 在作用域退出时自动释放 Mach 宿主机端口发送权的 RAII 守卫。
#[cfg(target_os = "macos")]
struct MachHostPortGuard(libc::mach_port_t);

#[cfg(target_os = "macos")]
impl MachHostPortGuard {
    /// 获取当前宿主机 Mach 端口并交由守卫管理生命周期。
    fn current() -> Self {
        Self(unsafe { mach_host_self() })
    }

    /// 返回底层 Mach 宿主机端口句柄。
    fn raw(&self) -> libc::mach_port_t {
        self.0
    }
}

#[cfg(target_os = "macos")]
impl Drop for MachHostPortGuard {
    /// 释放持有的宿主机端口发送权引用计数。
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = mach_port_deallocate(mach_task_self_, self.0);
            }
        }
    }
}

/// 在作用域退出时自动调用 vm_deallocate 回收内核映射数组的 RAII 守卫。
#[cfg(target_os = "macos")]
struct MachVmGuard {
    ptr: libc::vm_address_t,
    size: libc::vm_size_t,
}

#[cfg(target_os = "macos")]
impl Drop for MachVmGuard {
    /// 归还 host_processor_info 分配的 Mach 虚拟内存区域。
    fn drop(&mut self) {
        if self.ptr != 0 && self.size > 0 {
            unsafe {
                let _ = libc::vm_deallocate(mach_task_self_, self.ptr, self.size);
            }
        }
    }
}

/// 读取当前宿主机各逻辑处理器核心的累计时间片数组。
#[cfg(target_os = "macos")]
pub(crate) fn read_cpu_core_ticks() -> Vec<CpuCoreTicks> {
    let host = MachHostPortGuard::current();
    let mut cpu_count: libc::natural_t = 0;
    let mut info_ptr: libc::processor_info_array_t = std::ptr::null_mut();
    let mut info_count: libc::mach_msg_type_number_t = 0;

    let kr = unsafe {
        libc::host_processor_info(
            host.raw(),
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut cpu_count,
            &mut info_ptr,
            &mut info_count,
        )
    };
    if kr != libc::KERN_SUCCESS || info_ptr.is_null() {
        return Vec::new();
    }

    let vm_size = (info_count as usize).saturating_mul(std::mem::size_of::<libc::integer_t>());
    let _vm_guard = MachVmGuard {
        ptr: info_ptr as libc::vm_address_t,
        size: vm_size as libc::vm_size_t,
    };

    if cpu_count == 0 {
        return Vec::new();
    }
    let expected_len = (cpu_count as usize).saturating_mul(libc::CPU_STATE_MAX as usize);
    if (info_count as usize) < expected_len {
        return Vec::new();
    }
    let slice = unsafe { std::slice::from_raw_parts(info_ptr, info_count as usize) };
    let stride = libc::CPU_STATE_MAX as usize;
    let mut cores = Vec::with_capacity(cpu_count as usize);
    for idx in 0..(cpu_count as usize) {
        let base = idx * stride;
        cores.push(CpuCoreTicks {
            user: u64::from(slice[base + libc::CPU_STATE_USER as usize] as u32),
            system: u64::from(slice[base + libc::CPU_STATE_SYSTEM as usize] as u32),
            idle: u64::from(slice[base + libc::CPU_STATE_IDLE as usize] as u32),
            nice: u64::from(slice[base + libc::CPU_STATE_NICE as usize] as u32),
        });
    }
    cores
}

/// 在非 macOS 平台上解析 /proc/stat 获取各逻辑处理器核心时间片。
#[cfg(not(target_os = "macos"))]
pub(crate) fn read_cpu_core_ticks() -> Vec<CpuCoreTicks> {
    let Ok(content) = std::fs::read_to_string("/proc/stat") else {
        return Vec::new();
    };
    parse_proc_stat_ticks(&content)
}

/// 读取 macOS 内核 kern.boottime 并换算系统运行时长秒数。
#[cfg(target_os = "macos")]
pub(crate) fn read_system_uptime_secs() -> u64 {
    let Some(boottime) = read_sysctl_pod::<libc::timeval>("kern.boottime") else {
        return 0;
    };
    if boottime.tv_sec <= 0 {
        return 0;
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now_secs.saturating_sub(boottime.tv_sec as u64)
}

/// 在非 macOS 平台上读取 /proc/uptime 解析系统运行时长秒数。
#[cfg(not(target_os = "macos"))]
pub(crate) fn read_system_uptime_secs() -> u64 {
    let Ok(content) = std::fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    content
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<f64>().ok())
        .filter(|val| val.is_finite() && *val >= 0.0)
        .map(|val| val.floor() as u64)
        .unwrap_or(0)
}

/// 通过 macOS Mach host_statistics64 与 sysctl 零子进程采集详细物理内存与压力指标。
#[cfg(target_os = "macos")]
pub(crate) fn read_detailed_memory_metrics() -> MemoryMetricsSnapshot {
    let total_bytes = read_sysctl_pod::<u64>("hw.memsize").unwrap_or(0);
    let page_size = read_macos_page_size();
    let host = MachHostPortGuard::current();
    let mut vm_stat: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    let kr = unsafe {
        libc::host_statistics64(
            host.raw(),
            libc::HOST_VM_INFO64,
            (&mut vm_stat as *mut libc::vm_statistics64).cast::<libc::integer_t>(),
            &mut count,
        )
    };

    let (active_bytes, wired_bytes, compressed_bytes, used_bytes) = if kr == libc::KERN_SUCCESS {
        let active = u64::from(vm_stat.active_count).saturating_mul(page_size);
        let wired = u64::from(vm_stat.wire_count).saturating_mul(page_size);
        let compressed = u64::from(vm_stat.compressor_page_count).saturating_mul(page_size);
        let app_pages = vm_stat
            .internal_page_count
            .saturating_sub(vm_stat.purgeable_count);
        let app_bytes = if vm_stat.internal_page_count > 0 {
            u64::from(app_pages).saturating_mul(page_size)
        } else {
            active
        };
        let used = app_bytes
            .saturating_add(wired)
            .saturating_add(compressed)
            .min(total_bytes);
        (app_bytes, wired, compressed, used)
    } else {
        (0, 0, 0, 0)
    };

    let swap_used_bytes = read_sysctl_pod::<libc::xsw_usage>("vm.swapusage")
        .map(|usage| usage.xsu_used)
        .unwrap_or(0);
    let pressure = read_sysctl_pod::<i32>("kern.memorystatus_vm_pressure_level")
        .map(classify_macos_pressure_level)
        .unwrap_or(MemoryPressureLevel::Unknown);

    MemoryMetricsSnapshot {
        total_bytes,
        used_bytes,
        active_bytes,
        wired_bytes,
        compressed_bytes,
        swap_used_bytes,
        pressure,
        top_processes: Vec::new(),
    }
}

/// 在非 macOS 平台上读取 /proc/meminfo 构造内存与交换空间分布快照。
#[cfg(not(target_os = "macos"))]
pub(crate) fn read_detailed_memory_metrics() -> MemoryMetricsSnapshot {
    let Ok(content) = std::fs::read_to_string("/proc/meminfo") else {
        return MemoryMetricsSnapshot::default();
    };
    let mut total_kb: u64 = 0;
    let mut available_kb: u64 = 0;
    let mut active_kb: u64 = 0;
    let mut slab_kb: u64 = 0;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kb = val,
            "MemAvailable" => available_kb = val,
            "Active" => active_kb = val,
            "Slab" => slab_kb = val,
            "SwapTotal" => swap_total_kb = val,
            "SwapFree" => swap_free_kb = val,
            _ => {}
        }
    }

    let total_bytes = total_kb.saturating_mul(1024);
    let available_bytes = available_kb.saturating_mul(1024).min(total_bytes);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let swap_used_bytes = swap_total_kb
        .saturating_sub(swap_free_kb)
        .saturating_mul(1024);
    let pressure = if total_bytes == 0 {
        MemoryPressureLevel::Unknown
    } else if available_bytes.saturating_mul(10) < total_bytes {
        MemoryPressureLevel::Critical
    } else if available_bytes.saturating_mul(4) < total_bytes {
        MemoryPressureLevel::Warning
    } else {
        MemoryPressureLevel::Normal
    };

    MemoryMetricsSnapshot {
        total_bytes,
        used_bytes,
        active_bytes: active_kb.saturating_mul(1024),
        wired_bytes: slab_kb.saturating_mul(1024),
        compressed_bytes: 0,
        swap_used_bytes,
        pressure,
        top_processes: Vec::new(),
    }
}

/// 在 macOS 上探测启动卷 SMART 状态，若 APFS 密封快照缺失该字段则追溯至底层物理整盘重试。
#[cfg(target_os = "macos")]
pub(crate) fn probe_startup_disk_smart_status() -> SmartHealthStatus {
    probe_smart_status_with_runner(run_diskutil_info)
}

/// 使用可注入 diskutil 文本查询闭包沿 APFS 物理整盘多跳探测 SMART 健康状态。
#[cfg(target_os = "macos")]
pub(crate) fn probe_smart_status_with_runner<F>(run_info: F) -> SmartHealthStatus
where
    F: Fn(&str) -> Option<String>,
{
    let Some(mut current_output) = run_info("/") else {
        return SmartHealthStatus::Unknown;
    };
    let direct = parse_diskutil_smart_status(&current_output);
    if direct != SmartHealthStatus::Unknown {
        return direct;
    }

    let mut visited = HashSet::new();
    for _ in 0..MAX_SMART_DISK_HOPS {
        let Some(disk_id) = extract_physical_whole_disk_id(&current_output) else {
            break;
        };
        if !visited.insert(disk_id.clone()) {
            break;
        }
        let Some(next_output) = run_info(&disk_id) else {
            break;
        };
        let status = parse_diskutil_smart_status(&next_output);
        if status != SmartHealthStatus::Unknown {
            return status;
        }
        current_output = next_output;
    }
    SmartHealthStatus::Unknown
}

/// 在非 macOS 平台上优雅返回不支持 SMART 探测状态。
#[cfg(not(target_os = "macos"))]
pub(crate) fn probe_startup_disk_smart_status() -> SmartHealthStatus {
    SmartHealthStatus::Unsupported
}

/// 以有界超时执行 diskutil info <target> 并返回标准输出文本。
#[cfg(target_os = "macos")]
fn run_diskutil_info(target: &str) -> Option<String> {
    let output = run_command_output_sync(
        Path::new(DISKUTIL_BIN),
        &["info", target],
        DISKUTIL_SMART_TIMEOUT,
    )
    .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// 在 macOS 上通过 sysctlbyname 安全读取定长 POD 内核结构并严格校验返回字节数。
#[cfg(target_os = "macos")]
fn read_sysctl_pod<T: Copy>(key: &str) -> Option<T> {
    let c_key = CString::new(key).ok()?;
    let expected = std::mem::size_of::<T>();
    let mut val: T = unsafe { std::mem::zeroed() };
    let mut size = expected;
    let rc = unsafe {
        libc::sysctlbyname(
            c_key.as_ptr(),
            (&mut val as *mut T).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && size == expected).then_some(val)
}

/// 读取当前 macOS 宿主机的虚拟内存页大小字节数。
#[cfg(target_os = "macos")]
fn read_macos_page_size() -> u64 {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw > 0 {
        raw as u64
    } else {
        DEFAULT_PAGE_SIZE
    }
}
