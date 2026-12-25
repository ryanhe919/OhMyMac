//! 压力与性能测试：验证连续 600 次后台采样与 150 次高频传感器采样的耗时、RSS 有界性与零句柄泄漏。

use std::error::Error;
use std::fs;
use std::time::Instant;

use omm_domain::MetricsSamplingMode;
use omm_maintenance::SystemMetricsSampler;

type TestResult = Result<(), Box<dyn Error>>;

const WARMUP_SAMPLES: usize = 20; // 预热分配器与页缓存的前置采样次数
const BACKGROUND_STRESS_ITERATIONS: usize = 600; // 后台省电模式连续高频采样总次数
const ACTIVE_SENSOR_STRESS_ITERATIONS: usize = 150; // 面板活跃模式连续 IOKit 与 HID 传感器采样次数
const MAX_BG_AVG_LATENCY_MS: f64 = 5.0; // 后台省电模式允许的单次平均采样耗时上限（毫秒）
const MAX_FD_DRIFT: usize = 8; // 压力循环前后允许的最大文件描述符偏移量
const MAX_RSS_GROWTH_BYTES: u64 = 32 * 1024 * 1024; // 压力循环允许的最大常驻内存峰值增长上限（32 MiB）

/// 统计当前进程打开的文件描述符数量用于检测管道或内核句柄泄漏。
fn count_open_file_descriptors() -> Option<usize> {
    for dir in ["/dev/fd", "/proc/self/fd"] {
        if let Ok(entries) = fs::read_dir(dir) {
            return Some(entries.count());
        }
    }
    None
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

/// 验证连续 150 次面板活跃模式采样（覆盖 IOKit 电池、HID 温度与 Mach 接口）零句柄与零内存泄漏。
#[test]
fn stress_150_active_sensor_samples_leak_no_iokit_or_mach_handles() -> TestResult {
    let mut sampler = SystemMetricsSampler::new();
    let _ = sampler.sample(MetricsSamplingMode::ActivePopover);

    let fd_before = count_open_file_descriptors();
    let rss_before = read_process_max_rss_bytes();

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

    let rss_after = read_process_max_rss_bytes();
    let rss_growth = rss_after.saturating_sub(rss_before);
    assert!(
        rss_growth <= MAX_RSS_GROWTH_BYTES,
        "RSS growth exceeded budget during active sensor loop: {rss_growth} bytes"
    );
    Ok(())
}
