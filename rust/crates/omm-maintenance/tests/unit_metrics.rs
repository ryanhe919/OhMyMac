//! 硬件与系统实时指标采集引擎单元测试，覆盖 CPU/网络差分、测速 JSON、SMART、电池与模式切换。

use std::error::Error;
use std::fs;
use std::sync::{Arc, Mutex};

use omm_domain::{MemoryPressureLevel, MetricsSamplingMode, ProcessSample, SmartHealthStatus};
use omm_maintenance::{
    CpuCoreTicks, RawBatteryDictionary, SystemMetricsSampler, calculate_multi_volume_trash_bytes,
    calculate_trash_size_in, classify_macos_pressure_level, classify_thermal_sensors,
    collect_external_trash_dirs_in, compute_cpu_delta_percent, compute_network_rate_bytes_per_sec,
    compute_per_core_cpu_usage, discover_external_disk_metrics_in, extract_physical_whole_disk_id,
    normalize_battery_snapshot, normalize_whole_disk_identifier, parse_diskutil_smart_status,
    parse_network_quality_json, parse_proc_net_dev, parse_proc_stat_ticks,
    sample_system_metrics_async, select_top_consumers,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证单核与多核 CPU 差分百分比计算、零增量处理、计数器回绕防护及核心数不匹配降级。
#[test]
fn cpu_delta_math_and_counter_wrap_protection() {
    let prev = CpuCoreTicks {
        user: 100,
        system: 50,
        idle: 850,
        nice: 0,
    };
    let curr = CpuCoreTicks {
        user: 150,
        system: 100,
        idle: 950,
        nice: 0,
    };
    assert_eq!(compute_cpu_delta_percent(&prev, &curr), 50.0);
    assert_eq!(compute_cpu_delta_percent(&curr, &curr), 0.0);

    let wrapped = CpuCoreTicks {
        user: 10,
        system: 5,
        idle: 20,
        nice: 0,
    };
    assert_eq!(compute_cpu_delta_percent(&curr, &wrapped), 0.0);

    let (total, per_core) = compute_per_core_cpu_usage(
        &[prev, prev],
        &[
            curr,
            CpuCoreTicks {
                user: 200,
                system: 50,
                idle: 850,
                nice: 0,
            },
        ],
    );
    assert_eq!(per_core, vec![50.0, 100.0]);
    assert_eq!(total, 66.7);

    let (mismatch_total, mismatch_cores) = compute_per_core_cpu_usage(&[prev], &[curr, curr]);
    assert_eq!(mismatch_total, 0.0);
    assert_eq!(mismatch_cores, vec![0.0, 0.0]);
}

/// 验证网络吞吐字节速率差分计算及计数器回绕、零间隔与非法浮点时间的保护逻辑。
#[test]
fn network_rate_math_and_counter_wrap_protection() {
    assert_eq!(compute_network_rate_bytes_per_sec(1_000, 3_000, 2.0), 1_000);
    assert_eq!(compute_network_rate_bytes_per_sec(10_000, 500, 1.0), 0);
    assert_eq!(compute_network_rate_bytes_per_sec(100, 500, 0.0), 0);
    assert_eq!(compute_network_rate_bytes_per_sec(100, 500, f64::NAN), 0);
    assert_eq!(
        compute_network_rate_bytes_per_sec(100, 500, f64::INFINITY),
        0
    );
}

/// 验证 macOS networkQuality -c 标准与串行 JSON 输出解析及缺字段错误拦截。
#[test]
fn parse_network_quality_json_handles_standard_sequential_and_invalid_payloads() -> TestResult {
    let standard = r#"{
        "dl_throughput": 425600000,
        "ul_throughput": 98450000,
        "responsiveness": 842.6,
        "interface_name": "en0"
    }"#;
    let parsed = parse_network_quality_json(standard, 6_420, 1_766_550_000)?;
    assert_eq!(parsed.download_mbps, 425.6);
    assert_eq!(parsed.upload_mbps, 98.45);
    assert_eq!(parsed.responsiveness_rpm, Some(843));
    assert_eq!(parsed.interface_name.as_deref(), Some("en0"));
    assert_eq!(parsed.duration_ms, 6_420);
    assert_eq!(parsed.measured_at_epoch_secs, 1_766_550_000);

    let sequential = r#"{
        "dl_throughput": 120000000,
        "ul_throughput": 45000000,
        "dl_responsiveness": 600,
        "ul_responsiveness": 800
    }"#;
    let parsed_seq = parse_network_quality_json(sequential, 8_100, 1_766_550_010)?;
    assert_eq!(parsed_seq.responsiveness_rpm, Some(700));
    assert!(parsed_seq.interface_name.is_none());

    assert!(parse_network_quality_json("{invalid json", 100, 0).is_err());
    assert!(parse_network_quality_json(r#"{"dl_throughput": 100}"#, 100, 0).is_err());

    let error_payload = r#"{
        "error_domain": "NSURLErrorDomain",
        "error_code": -1009,
        "dl_throughput": 0,
        "ul_throughput": 0
    }"#;
    let err = parse_network_quality_json(error_payload, 250, 1_766_550_020);
    assert!(err.as_ref().is_err_and(|e| {
        let msg = e.to_string();
        msg.contains("NSURLErrorDomain") && msg.contains("-1009")
    }));
    Ok(())
}

/// 验证 diskutil info SMART 健康状态解析与 APFS 密封快照物理整盘标识追溯。
#[test]
fn parse_diskutil_smart_status_and_apfs_physical_store_resolution() {
    let verified =
        "   Volume Name:               Macintosh HD\n   SMART Status:              Verified\n";
    let failing = "   SMART Status:              Failing\n";
    let unsupported = "   SMART Status:              Not Supported\n";
    let sealed_snapshot = "\
   Device Identifier:         disk3s3s1\n\
   Part of Whole:             disk3\n\
   APFS Container:            disk3\n\
   APFS Physical Store:       disk0s2\n";
    let part_only = "   Device Identifier:         disk3s1\n   Part of Whole:             disk3\n";

    assert_eq!(
        parse_diskutil_smart_status(verified),
        SmartHealthStatus::Verified
    );
    assert_eq!(
        parse_diskutil_smart_status(failing),
        SmartHealthStatus::Failing
    );
    assert_eq!(
        parse_diskutil_smart_status(unsupported),
        SmartHealthStatus::Unsupported
    );
    assert_eq!(
        parse_diskutil_smart_status(sealed_snapshot),
        SmartHealthStatus::Unknown
    );
    assert_eq!(
        extract_physical_whole_disk_id(sealed_snapshot).as_deref(),
        Some("disk0")
    );
    assert_eq!(
        extract_physical_whole_disk_id(part_only).as_deref(),
        Some("disk3")
    );
    assert_eq!(
        normalize_whole_disk_identifier("/dev/disk2s1").as_deref(),
        Some("disk2")
    );
    assert!(normalize_whole_disk_identifier("--all").is_none());
    assert!(normalize_whole_disk_identifier("../disk0").is_none());
}

/// 验证电池快照归一化在台式 Mac 无电池场景、Apple Silicon 笔记本与老化电池场景下的精确输出。
#[test]
fn normalize_battery_snapshot_handles_desktop_unavailable_and_laptop_metrics() {
    let desktop_none = normalize_battery_snapshot(None);
    assert!(!desktop_none.is_available);
    assert!(desktop_none.charge_percent.is_none());

    let desktop_not_installed = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(false),
        ..Default::default()
    }));
    assert!(!desktop_not_installed.is_available);

    let laptop = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(80),
        max_capacity: Some(100),
        nominal_charge_capacity: Some(7_017),
        design_capacity: Some(8_579),
        cycle_count: Some(536),
        is_charging: Some(false),
        external_connected: Some(false),
        voltage_mv: Some(12_139),
        instant_amperage_ma: Some(-1_500),
        avg_time_to_empty_mins: Some(245),
        time_remaining_mins: Some(65_535),
        hid_battery_temp_celsius: Some(33.5),
        ..Default::default()
    }));
    assert!(laptop.is_available);
    assert_eq!(laptop.charge_percent, Some(80));
    assert_eq!(laptop.max_capacity_percent, Some(81.8));
    assert_eq!(laptop.cycle_count, Some(536));
    assert_eq!(laptop.power_watts, Some(-18.21));
    assert_eq!(laptop.temperature_celsius, Some(33.5));
    assert_eq!(laptop.time_remaining_mins, Some(245));
    assert_eq!(laptop.condition.as_deref(), Some("Normal"));

    let cold = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(60),
        max_capacity: Some(100),
        temperature_raw: Some(2_932),
        ..Default::default()
    }));
    assert_eq!(cold.temperature_celsius, Some(20.05));

    let aged = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(50),
        max_capacity: Some(100),
        apple_raw_max_capacity: Some(6_100),
        design_capacity: Some(8_500),
        temperature_raw: Some(3_052),
        avg_time_to_empty_mins: Some(65_535),
        time_remaining_mins: Some(65_535),
        ..Default::default()
    }));
    assert!(aged.is_available);
    assert_eq!(aged.temperature_celsius, Some(32.05));
    assert!(aged.time_remaining_mins.is_none());
    assert_eq!(aged.condition.as_deref(), Some("Service Recommended"));

    let overheating = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(90),
        max_capacity: Some(100),
        temperature_raw: Some(3_282),
        ..Default::default()
    }));
    assert_eq!(overheating.temperature_celsius, Some(55.05));

    let centi_kelvin = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(90),
        max_capacity: Some(100),
        temperature_raw: Some(30_315),
        ..Default::default()
    }));
    assert_eq!(centi_kelvin.temperature_celsius, Some(30.0));

    let invalid_raw_falls_back_to_hid = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(70),
        max_capacity: Some(100),
        temperature_raw: Some(9_999),
        hid_battery_temp_celsius: Some(34.2),
        ..Default::default()
    }));
    assert_eq!(
        invalid_raw_falls_back_to_hid.temperature_celsius,
        Some(34.2)
    );
}

/// 验证 Apple Silicon 温度传感器分类汇总、离群值过滤、压力等级与 Linux proc 解析器。
#[test]
fn classify_thermal_sensors_pressure_and_linux_proc_parsers() {
    let samples = vec![
        ("PMU tdie1".to_string(), 58.0),
        ("PMU tdie2".to_string(), 60.0),
        ("NAND CH0 temp".to_string(), 35.0),
        ("gas gauge battery".to_string(), 33.4),
        ("PMU tdie9".to_string(), 999.0),
        ("PMU tdie0".to_string(), f32::NAN),
    ];
    let readings = classify_thermal_sensors(&samples);
    assert_eq!(readings.cpu_celsius, Some(59.0));
    assert_eq!(readings.disk_celsius, Some(35.0));
    assert_eq!(readings.battery_celsius, Some(33.4));

    assert_eq!(
        classify_macos_pressure_level(1),
        MemoryPressureLevel::Normal
    );
    assert_eq!(
        classify_macos_pressure_level(2),
        MemoryPressureLevel::Warning
    );
    assert_eq!(
        classify_macos_pressure_level(4),
        MemoryPressureLevel::Critical
    );
    assert_eq!(
        classify_macos_pressure_level(9),
        MemoryPressureLevel::Unknown
    );

    let proc_stat = "cpu  100 0 50 850\ncpu0 40 2 10 100\ncpu1 60 0 40 200\nintr 123\n";
    let ticks = parse_proc_stat_ticks(proc_stat);
    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].user, 40);
    assert_eq!(ticks[0].nice, 2);
    assert_eq!(ticks[1].idle, 200);

    let net_dev = "Inter-|\n face |bytes\n  lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0: 5000 10 0 0 0 0 0 0 2500 5 0 0 0 0 0 0\n";
    let ifaces = parse_proc_net_dev(net_dev);
    assert_eq!(ifaces.len(), 2);
    assert_eq!(ifaces[1], ("eth0".to_string(), 5000, 2500));
}

/// 构造供 Top 进程筛选单测使用的最小进程采样条目。
fn make_process_sample(
    pid: u32,
    name: &str,
    cpu_percent_tenths: u32,
    memory_bytes: u64,
) -> ProcessSample {
    ProcessSample {
        pid,
        ppid: 1,
        uid: Some(501),
        name: name.to_string(),
        executable_path: None,
        bundle_id: None,
        user_name: "demo".to_string(),
        cpu_percent_tenths,
        memory_bytes,
        cpu_time_secs: 0,
        is_system_protected: false,
        is_self_process: false,
        is_gui_app: false,
        protection_reason: None,
    }
}

/// 验证 Top-N 进程筛选、隔离废纸篓统计与外置卷枚举规则过滤。
#[test]
fn select_top_consumers_trash_size_and_external_disks_in_sandbox() -> TestResult {
    let procs = vec![
        make_process_sample(10, "MemHog", 25, 2_000_000_000),
        make_process_sample(20, "CpuHog", 950, 120_000_000),
    ];
    let (top_cpu, top_mem) = select_top_consumers(&procs, 1);
    assert_eq!(top_cpu.len(), 1);
    assert_eq!(top_cpu[0].pid, 20);
    assert_eq!(top_mem.len(), 1);
    assert_eq!(top_mem[0].pid, 10);

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let trash = root.join("Trash");
    fs::create_dir_all(trash.join("nested"))?;
    let file_a = trash.join("a.bin");
    let file_b = trash.join("nested/b.bin");
    let ds_store = trash.join(".DS_Store");
    fs::write(&file_a, vec![1u8; 4096])?;
    fs::write(&file_b, vec![2u8; 1024])?;
    fs::write(&ds_store, vec![9u8; 6148])?;
    let expected_trash_bytes = omm_scanner::file_disk_bytes(&fs::symlink_metadata(&file_a)?)
        .saturating_add(omm_scanner::file_disk_bytes(&fs::symlink_metadata(
            &file_b,
        )?));
    assert_eq!(calculate_trash_size_in(&trash), expected_trash_bytes);

    let volumes = root.join("Volumes");
    fs::create_dir_all(volumes.join("MySSD/.Trashes/501"))?;
    let ext_file = volumes.join("MySSD/.Trashes/501/ext.bin");
    fs::write(&ext_file, vec![3u8; 2048])?;
    fs::write(
        volumes.join("MySSD/.Trashes/501/.DS_Store"),
        vec![8u8; 4096],
    )?;
    let expected_ext_bytes = omm_scanner::file_disk_bytes(&fs::symlink_metadata(&ext_file)?);
    fs::create_dir_all(volumes.join(".HiddenVol"))?;
    fs::create_dir_all(volumes.join("Preboot"))?;
    let found = discover_external_disk_metrics_in(&volumes, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "MySSD");
    assert_eq!(found[0].kind, "external_disk");
    assert!(found[0].total_bytes.is_some_and(|b| b > 0));

    let ext_trashes = collect_external_trash_dirs_in(&volumes, 501);
    assert_eq!(ext_trashes.len(), 1);
    let combined_trash = calculate_multi_volume_trash_bytes(Some(&trash), &ext_trashes);
    assert_eq!(
        combined_trash,
        expected_trash_bytes.saturating_add(expected_ext_bytes)
    );
    Ok(())
}

/// 验证有状态采样器在 Background 与 ActivePopover 模式下的真实指标采集与省电跳过行为。
#[tokio::test]
async fn sampler_background_vs_active_popover_mode_behavior() {
    let sampler = Arc::new(Mutex::new(SystemMetricsSampler::new()));

    let bg =
        sample_system_metrics_async(Arc::clone(&sampler), MetricsSamplingMode::Background).await;
    assert_eq!(bg.mode, MetricsSamplingMode::Background);
    assert!(bg.disk.total_bytes > 0);
    assert!(bg.memory.total_bytes > 0);
    assert!(bg.cpu.core_count > 0);
    assert_eq!(
        bg.cpu.per_core_usage_percent.len(),
        bg.cpu.core_count as usize
    );
    assert!(bg.cpu.top_processes.is_empty());
    assert!(bg.memory.top_processes.is_empty());
    assert!(bg.cpu.temperature_celsius.is_none());
    assert!(bg.external_devices.is_empty());

    let active =
        sample_system_metrics_async(Arc::clone(&sampler), MetricsSamplingMode::ActivePopover).await;
    assert_eq!(active.mode, MetricsSamplingMode::ActivePopover);
    assert!(active.disk.total_bytes > 0);
    assert!(active.memory.total_bytes > 0);
    assert!(active.cpu.core_count > 0);
    assert!(!active.cpu.top_processes.is_empty());
    assert!(active.cpu.top_processes.len() <= 5);
    assert!(!active.memory.top_processes.is_empty());
    assert!(active.memory.top_processes.len() <= 5);
    assert!((0.0..=100.0).contains(&active.cpu.total_usage_percent));
}
