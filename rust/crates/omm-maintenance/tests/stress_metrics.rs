//! 压力与性能测试：验证连续 600 次后台采样与 150 次高频传感器采样的耗时、RSS 有界性与零 Mach/IOKit 端口泄漏。

use std::error::Error;
use std::fs;
use std::sync::Mutex;
use std::time::Instant;

use omm_domain::MetricsSamplingMode;
use omm_maintenance::SystemMetricsSampler;

type TestResult = Result<(), Box<dyn Error>>;

const WARMUP_SAMPLES: usize = 20; // 预热分配器与页缓存的前置采样次数
const ACTIVE_WARMUP_SAMPLES: usize = 3; // 预热 IOKit HID 客户端单次初始化端口的前置活跃采样次数
const BACKGROUND_STRESS_ITERATIONS: usize = 600; // 后台省电模式连续高频采样总次数
const ACTIVE_SENSOR_STRESS_ITERATIONS: usize = 150; // 面板活跃模式连续 IOKit 与 HID 传感器采样次数
const MAX_BG_AVG_LATENCY_MS: f64 = 5.0; // 后台省电模式允许的单次平均采样耗时上限（毫秒）
const MAX_FD_DRIFT: usize = 8; // 压力循环前后允许的最大文件描述符偏移量
#[cfg(target_os = "macos")]
const MAX_MACH_PORT_DRIFT: usize = 16; // 150 次高频传感器循环前后允许的最大 Mach 端口数波动上限
const MAX_RSS_GROWTH_BYTES: u64 = 32 * 1024 * 1024; // 压力循环允许的最大常驻内存峰值增长上限（32 MiB）

static PROCESS_RESOURCE_TEST_LOCK: Mutex<()> = Mutex::new(()); // 串行化进程级句柄与内存压力基线测量的互斥锁

#[cfg(target_os = "macos")]
unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t; // 当前进程 Mach 任务端口全局静态句柄
    /// 枚举当前进程全部活跃 Mach 端口名称表以检测 Mach/IOKit 端口句柄泄漏。
    fn mach_port_names(
        task: libc::mach_port_t,
        names: *mut *mut libc::mach_port_t,
        names_cnt: *mut libc::mach_msg_type_number_t,
        types: *mut *mut libc::mach_port_t,
        types_cnt: *mut libc::mach_msg_type_number_t,
    ) -> libc::kern_return_t;
}

/// 统计当前进程打开的文件描述符数量用于检测管道或内核句柄泄漏。
fn count_open_file_descriptors() -> Option<usize> {
    for dir in ["/dev/fd", "/proc/self/fd"] {
        if let Ok(entries) = fs::read_dir(dir) {
            return Some(entries.count());
        }
    }
    None
}

/// 在 macOS 上通过 mach_port_names 统计当前进程活跃 Mach 端口总数并回收内核返回数组。
#[cfg(target_os = "macos")]
fn count_mach_ports() -> Option<usize> {
    let mut names: *mut libc::mach_port_t = std::ptr::null_mut();
    let mut names_cnt: libc::mach_msg_type_number_t = 0;
    let mut types: *mut libc::mach_port_t = std::ptr::null_mut();
    let mut types_cnt: libc::mach_msg_type_number_t = 0;

    let kr = unsafe {
        mach_port_names(
            mach_task_self_,
            &mut names,
            &mut names_cnt,
            &mut types,
            &mut types_cnt,
        )
    };
    if kr != libc::KERN_SUCCESS {
        return None;
    }

    let port_count = names_cnt as usize;
    if !names.is_null() {
        let size = port_count.saturating_mul(std::mem::size_of::<libc::mach_port_t>());
        unsafe {
            let _ = libc::vm_deallocate(
                mach_task_self_,
                names as libc::vm_address_t,
                size as libc::vm_size_t,
            );
        }
    }
    if !types.is_null() {
        let size = (types_cnt as usize).saturating_mul(std::mem::size_of::<libc::mach_port_t>());
        unsafe {
            let _ = libc::vm_deallocate(
                mach_task_self_,
                types as libc::vm_address_t,
                size as libc::vm_size_t,
            );
        }
    }
    Some(port_count)
}

/// 读取当前进程的最大常驻内存字节数（macOS 返回字节，Linux 将 KiB 换算为字节）。
#[cfg(unix)]
fn read_process_max_rss_bytes() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 || usage.ru_maxrss <= 0 {
        return 0;
    }
    #[cfg(target_os = "macos")]
    {
        usage.ru_maxrss as u64
    }
    #[cfg(not(target_os = "macos"))]
    {
        (usage.ru_maxrss as u64).saturating_mul(1024)
    }
}

/// 非 Unix 平台返回零常驻内存占位值以保证跨平台编译兼容。
#[cfg(not(unix))]
fn read_process_max_rss_bytes() -> u64 {
    0
}

/// 验证连续 600 次后台省电模式采样平均耗时低于 5ms、无文件句柄泄漏且常驻内存增长有界。
#[test]
fn stress_600_background_samples_stay_fast_and_leak_free() -> TestResult {
    let _serial_guard = PROCESS_RESOURCE_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut sampler = SystemMetricsSampler::new();
    for _ in 0..WARMUP_SAMPLES {
        let _ = sampler.sample(MetricsSamplingMode::Background);
    }

    let fd_before = count_open_file_descriptors();
    let rss_before = read_process_max_rss_bytes();
    let started = Instant::now();

    for _ in 0..BACKGROUND_STRESS_ITERATIONS {
        let snap = sampler.sample(MetricsSamplingMode::Background);
        assert!(snap.memory.total_bytes > 0);
        assert!(snap.disk.total_bytes > 0);
        assert!(snap.cpu.core_count > 0);
        assert!((0.0..=100.0).contains(&snap.cpu.total_usage_percent));
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let avg_ms = elapsed_ms / (BACKGROUND_STRESS_ITERATIONS as f64);
    assert!(
        avg_ms < MAX_BG_AVG_LATENCY_MS,
        "average background sample latency {avg_ms:.3} ms exceeded budget {MAX_BG_AVG_LATENCY_MS} ms"
    );

    if let (Some(before), Some(after)) = (fd_before, count_open_file_descriptors()) {
        assert!(
            after <= before + MAX_FD_DRIFT,
            "file descriptor leak detected after {BACKGROUND_STRESS_ITERATIONS} samples: before={before}, after={after}"
        );
    }

    let rss_after = read_process_max_rss_bytes();
    let rss_growth = rss_after.saturating_sub(rss_before);
    assert!(
        rss_growth <= MAX_RSS_GROWTH_BYTES,
        "unexpected RSS growth after {BACKGROUND_STRESS_ITERATIONS} samples: {rss_growth} bytes"
    );
    Ok(())
}

/// 验证连续 150 次面板活跃模式采样（覆盖 IOKit 电池、HID 温度与 Mach 接口）零 Mach 端口与零内存泄漏。
#[test]
fn stress_150_active_sensor_samples_leak_no_iokit_or_mach_handles() -> TestResult {
    let _serial_guard = PROCESS_RESOURCE_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut sampler = SystemMetricsSampler::new();
    for _ in 0..ACTIVE_WARMUP_SAMPLES {
        let _ = sampler.sample(MetricsSamplingMode::ActivePopover);
    }

    let fd_before = count_open_file_descriptors();
    let rss_before = read_process_max_rss_bytes();
    #[cfg(target_os = "macos")]
    let mach_ports_before = count_mach_ports();

    for _ in 0..ACTIVE_SENSOR_STRESS_ITERATIONS {
        let snap = sampler.sample(MetricsSamplingMode::ActivePopover);
        assert_eq!(snap.mode, MetricsSamplingMode::ActivePopover);
        assert!(snap.memory.total_bytes > 0);
        assert!(snap.cpu.core_count > 0);
        if let Some(charge) = snap.battery.charge_percent {
            assert!(charge <= 100);
        }
    }

    if let (Some(before), Some(after)) = (fd_before, count_open_file_descriptors()) {
        assert!(
            after <= before + MAX_FD_DRIFT,
            "file descriptor leak detected during active sensor loop: before={before}, after={after}"
        );
    }

    #[cfg(target_os = "macos")]
    if let (Some(before), Some(after)) = (mach_ports_before, count_mach_ports()) {
        assert!(
            after <= before + MAX_MACH_PORT_DRIFT,
            "Mach/IOKit port leak detected after {ACTIVE_SENSOR_STRESS_ITERATIONS} samples: before={before}, after={after}"
        );
    }

    let rss_after = read_process_max_rss_bytes();
    let rss_growth = rss_after.saturating_sub(rss_before);
    assert!(
        rss_growth <= MAX_RSS_GROWTH_BYTES,
        "RSS growth exceeded budget during active sensor loop: {rss_growth} bytes"
    );
    Ok(())
}
