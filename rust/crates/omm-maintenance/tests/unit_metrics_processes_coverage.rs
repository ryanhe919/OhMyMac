//! 覆盖硬件指标采样器、纯解析函数、电池/温度归一化、进程护栏与真实子进程安全终止的综合单元测试。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use omm_domain::{
    MemoryPressureLevel, MetricsSamplingMode, ProcessSample, ProcessSignalKind, SmartHealthStatus,
};
use omm_maintenance::{
    CpuCoreTicks, ProcessIdentity, RawBatteryDictionary, SelfProcessContext, SystemMetricsSampler,
    calculate_multi_volume_trash_bytes, classify_macos_pressure_level, classify_thermal_sensors,
    collect_external_trash_dirs_in, compute_cpu_delta_percent, compute_network_rate_bytes_per_sec,
    compute_per_core_cpu_usage, discover_external_disk_metrics_in, evaluate_process_protection,
    extract_physical_whole_disk_id, lookup_live_process_async, normalize_battery_snapshot,
    normalize_whole_disk_identifier, parse_diskutil_smart_status, parse_network_quality_json,
    parse_proc_net_dev, parse_proc_stat_ticks, parse_ps_cpu_time_secs, parse_ps_output,
    sample_running_processes_async, sample_system_metrics_async, select_top_consumers,
    terminate_process, validate_terminable_process, validate_terminable_process_with_context,
    verify_expected_identity,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造一个常规普通用户的进程样本供护栏与身份核验测试使用。
fn sample_user_process(pid: u32, name: &str, exe: Option<&str>) -> ProcessSample {
    ProcessSample {
        pid,
        ppid: 1,
        uid: Some(501),
        name: name.to_string(),
        executable_path: exe.map(ToOwned::to_owned),
        bundle_id: None,
        user_name: "alice".to_string(),
        cpu_percent_tenths: 100,
        memory_bytes: 128 * 1024 * 1024,
        cpu_time_secs: 5,
        is_system_protected: false,
        is_self_process: false,
        is_gui_app: false,
        protection_reason: None,
    }
}

/// 构造确定性普通用户进程护栏上下文以便跨机器复现校验结果。
fn sample_guard_ctx() -> SelfProcessContext {
    SelfProcessContext {
        current_pid: 50_000,
        parent_pid: 49_000,
        ancestor_pids: HashSet::from([48_000, 49_000]),
        effective_uid: 501,
        current_user: Some("alice".to_string()),
        self_bundle_lower: Some("/applications/ohmymac.app".to_string()),
    }
}

/// 验证硬件指标采样器在后台与活跃模式下的缓存命中、差分计算、外部卷过滤与废纸篓聚合。
#[tokio::test]
async fn system_metrics_sampler_and_external_trash_cover_caching_and_filters() -> TestResult {
    let mut sampler = SystemMetricsSampler::default();
    let bg1 = sampler.sample(MetricsSamplingMode::Background);
    let bg2 = sampler.sample(MetricsSamplingMode::Background);
    assert_eq!(bg1.mode, MetricsSamplingMode::Background);
    assert_eq!(bg2.mode, MetricsSamplingMode::Background);
    assert!(bg2.external_devices.is_empty());

    sampler.invalidate_trash_cache();
    sampler.invalidate_purgeable_cache();
    let act1 = sampler.sample(MetricsSamplingMode::ActivePopover);
    let act2 = sampler.sample(MetricsSamplingMode::ActivePopover);
    assert_eq!(act1.mode, MetricsSamplingMode::ActivePopover);
    assert_eq!(act2.mode, MetricsSamplingMode::ActivePopover);
    assert!(act2.disk.total_bytes > 0);

    let shared = Arc::new(Mutex::new(sampler));
    let async_bg =
        sample_system_metrics_async(Arc::clone(&shared), MetricsSamplingMode::Background).await;
    assert_eq!(async_bg.mode, MetricsSamplingMode::Background);
    let async_act =
        sample_system_metrics_async(Arc::clone(&shared), MetricsSamplingMode::ActivePopover).await;
    assert_eq!(async_act.mode, MetricsSamplingMode::ActivePopover);

    let tmp = tempfile::tempdir()?;
    let vols = tmp.path().join("Volumes");
    fs::create_dir_all(vols.join("BackupSSD/.Trashes/501/sub"))?;
    fs::create_dir_all(vols.join(".HiddenVol"))?;
    fs::create_dir_all(vols.join("Recovery"))?;
    fs::write(vols.join("regular_file"), b"ignored")?;
    fs::write(vols.join("BackupSSD/.Trashes/501/.DS_Store"), vec![1u8; 64])?;
    fs::write(
        vols.join("BackupSSD/.Trashes/501/sub/trash.bin"),
        vec![2u8; 4096],
    )?;
    #[cfg(unix)]
    symlink(&vols, vols.join("SymVol"))?;

    let ext = discover_external_disk_metrics_in(&vols, false);
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0].name, "BackupSSD");
    assert!(discover_external_disk_metrics_in(&tmp.path().join("missing"), false).is_empty());

    let trash_dirs = collect_external_trash_dirs_in(&vols, 501);
    assert_eq!(trash_dirs.len(), 1);
    assert!(collect_external_trash_dirs_in(&tmp.path().join("missing"), 501).is_empty());

    let home_trash = tmp.path().join("HomeTrash");
    fs::create_dir_all(&home_trash)?;
    fs::write(home_trash.join(".DS_Store"), vec![0u8; 512])?;
    fs::write(home_trash.join("item.dat"), vec![9u8; 4096])?;
    #[cfg(unix)]
    symlink(home_trash.join("item.dat"), home_trash.join("link.dat"))?;
    let total_trash = calculate_multi_volume_trash_bytes(Some(&home_trash), &trash_dirs);
    assert!(total_trash >= 4096);
    Ok(())
}

/// 验证 CPU、网络速率、内存压力、SMART 与磁盘标识解析函数的正例与边界条件。
#[test]
fn metrics_cpu_network_and_disk_parsers_cover_boundaries() {
    let t0 = CpuCoreTicks {
        user: 100,
        system: 50,
        idle: 200,
        nice: 10,
    };
    assert_eq!(t0.total(), 360);
    assert_eq!(t0.busy(), 160);
    assert_eq!(compute_cpu_delta_percent(&t0, &t0), 0.0);

    let (tot_empty, cores_empty) = compute_per_core_cpu_usage(&[t0], &[]);
    assert_eq!(tot_empty, 0.0);
    assert!(cores_empty.is_empty());
    let (tot_mismatch, cores_mismatch) = compute_per_core_cpu_usage(&[t0], &[t0, t0]);
    assert_eq!(tot_mismatch, 0.0);
    assert_eq!(cores_mismatch, vec![0.0, 0.0]);
    let (tot_zero, _) = compute_per_core_cpu_usage(&[t0], &[t0]);
    assert_eq!(tot_zero, 0.0);

    assert_eq!(compute_network_rate_bytes_per_sec(100, 50, 1.0), 0);
    assert_eq!(compute_network_rate_bytes_per_sec(100, 200, 0.0001), 0);
    assert_eq!(compute_network_rate_bytes_per_sec(100, 200, f64::NAN), 0);
    assert_eq!(compute_network_rate_bytes_per_sec(100, 1100, 2.0), 500);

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
        classify_macos_pressure_level(99),
        MemoryPressureLevel::Unknown
    );

    assert_eq!(
        parse_diskutil_smart_status("SMART Status: Verified"),
        SmartHealthStatus::Verified
    );
    assert_eq!(
        parse_diskutil_smart_status("SMART Status: Failing"),
        SmartHealthStatus::Failing
    );
    assert_eq!(
        parse_diskutil_smart_status("SMART Status: Not Supported"),
        SmartHealthStatus::Unsupported
    );
    assert_eq!(
        parse_diskutil_smart_status("No colon line"),
        SmartHealthStatus::Unknown
    );

    assert_eq!(
        normalize_whole_disk_identifier("/dev/disk3s3s1"),
        Some("disk3".to_string())
    );
    assert_eq!(normalize_whole_disk_identifier("disk"), None);
    assert_eq!(normalize_whole_disk_identifier("disk0bad"), None);
    assert_eq!(normalize_whole_disk_identifier("disk0s"), None);
    assert_eq!(
        extract_physical_whole_disk_id("Part of Whole: disk3\nAPFS Physical Store: disk0s2\n"),
        Some("disk0".to_string())
    );
    assert_eq!(
        extract_physical_whole_disk_id("Part of Whole: disk4\n"),
        Some("disk4".to_string())
    );
}

/// 验证 networkQuality JSON、Linux proc 解析与 Top 进程筛选的异常与正例分支。
#[test]
fn metrics_network_json_proc_and_top_consumer_parsers_cover_boundaries() {
    assert!(parse_network_quality_json("not json", 10, 1).is_err());
    assert!(
        parse_network_quality_json(r#"{"error_domain":"NSURLError","error_code":-1009}"#, 10, 1)
            .is_err()
    );
    assert!(parse_network_quality_json(r#"{"error_domain":"NSURLError"}"#, 10, 1).is_err());
    assert!(parse_network_quality_json(r#"{"error_code":5}"#, 10, 1).is_err());
    assert!(parse_network_quality_json(r#"{"ul_throughput":100}"#, 10, 1).is_err());
    assert!(parse_network_quality_json(r#"{"dl_throughput":100}"#, 10, 1).is_err());
    let avg_rpm = parse_network_quality_json(
        r#"{"dl_throughput":10000000,"ul_throughput":5000000,"dl_responsiveness":400,"ul_responsiveness":600}"#,
        100,
        10,
    );
    assert_eq!(avg_rpm.ok().and_then(|r| r.responsiveness_rpm), Some(500));
    let single_rpm = parse_network_quality_json(
        r#"{"dl_throughput":10000000,"ul_throughput":5000000,"dl_responsiveness":333}"#,
        100,
        10,
    );
    assert_eq!(
        single_rpm.ok().and_then(|r| r.responsiveness_rpm),
        Some(333)
    );

    let stat_cores =
        parse_proc_stat_ticks("cpu 1 2 3 4\ncpu0 10 2 5 83\ncpu1 20 0 10 70\nintr 0\n");
    assert_eq!(stat_cores.len(), 2);
    let net_rows = parse_proc_net_dev("Inter-|\n : 1 2 3\neth0: 100 0 0 0 0 0 0 0 200 0\n");
    assert_eq!(net_rows, vec![("eth0".to_string(), 100, 200)]);

    let procs = vec![
        sample_user_process(10, "A", None),
        sample_user_process(11, "B", None),
    ];
    let (top_cpu, top_mem) = select_top_consumers(&procs, 1);
    assert_eq!(top_cpu[0].pid, 10);
    assert_eq!(top_mem[0].pid, 10);
}

/// 验证电池属性归一化与 Apple Silicon HID 温度分类器的全分支与异常回退。
#[test]
fn hardware_battery_and_thermal_parsers_cover_all_branches() {
    assert!(!normalize_battery_snapshot(None).is_available);
    assert!(
        !normalize_battery_snapshot(Some(RawBatteryDictionary {
            battery_installed: Some(false),
            ..RawBatteryDictionary::default()
        }))
        .is_available
    );
    assert!(!normalize_battery_snapshot(Some(RawBatteryDictionary::default())).is_available);

    let apple_silicon = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(82),
        max_capacity: Some(100),
        nominal_charge_capacity: Some(4500),
        design_capacity: Some(6000),
        cycle_count: Some(320),
        is_charging: Some(true),
        external_connected: Some(true),
        voltage_mv: Some(12_000),
        amperage_ma: Some(1_500),
        temperature_raw: Some(30_815),
        avg_time_to_full_mins: Some(65_535),
        time_remaining_mins: Some(45),
        permanent_failure_status: Some(0),
        ..RawBatteryDictionary::default()
    }));
    assert!(apple_silicon.is_available);
    assert_eq!(apple_silicon.charge_percent, Some(82));
    assert_eq!(apple_silicon.max_capacity_percent, Some(75.0));
    assert_eq!(
        apple_silicon.condition.as_deref(),
        Some("Service Recommended")
    );
    assert_eq!(apple_silicon.time_remaining_mins, Some(45));
    assert_eq!(apple_silicon.power_watts, Some(18.0));
    assert_eq!(apple_silicon.temperature_celsius, Some(35.0));

    let intel_fallback = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        apple_raw_current_capacity: Some(2500),
        apple_raw_max_capacity: Some(5000),
        design_capacity: Some(5000),
        is_charging: Some(false),
        temperature_raw: Some(999_999),
        hid_battery_temp_celsius: Some(31.25),
        avg_time_to_empty_mins: Some(120),
        permanent_failure_status: Some(1),
        ..RawBatteryDictionary::default()
    }));
    assert_eq!(intel_fallback.charge_percent, Some(50));
    assert_eq!(intel_fallback.temperature_celsius, Some(31.25));
    assert_eq!(intel_fallback.time_remaining_mins, Some(120));
    assert_eq!(
        intel_fallback.condition.as_deref(),
        Some("Service Recommended")
    );

    let decikelvin = normalize_battery_snapshot(Some(RawBatteryDictionary {
        battery_installed: Some(true),
        current_capacity: Some(4000),
        max_capacity: Some(5000),
        design_capacity: Some(5000),
        temperature_raw: Some(3032),
        ..RawBatteryDictionary::default()
    }));
    assert_eq!(decikelvin.charge_percent, Some(80));
    assert_eq!(decikelvin.condition.as_deref(), Some("Normal"));
    assert_eq!(decikelvin.temperature_celsius, Some(30.05));

    let thermals = classify_thermal_sensors(&[
        ("PMU tdie1".to_string(), 55.0),
        ("SoC MTR Temp Sensor".to_string(), 65.0),
        ("NAND CH0 temp".to_string(), 38.0),
        ("gas gauge battery".to_string(), 32.0),
        ("CPU bogus low".to_string(), 1.0),
        ("CPU bogus NaN".to_string(), f32::NAN),
        ("Unknown sensor".to_string(), 42.0),
    ]);
    assert_eq!(thermals.cpu_celsius, Some(60.0));
    assert_eq!(thermals.disk_celsius, Some(38.0));
    assert_eq!(thermals.battery_celsius, Some(32.0));
    assert_eq!(classify_thermal_sensors(&[]).cpu_celsius, None);
}

/// 验证进程护栏对 uid 缺失用户名回退、自身应用包、符号链接指向系统目录及标记字段的全面校验。
#[test]
fn process_guard_and_identity_verification_cover_all_defensive_branches() -> TestResult {
    let ctx = sample_guard_ctx();
    let mut flagged_self = sample_user_process(9001, "Worker", Some("/usr/local/bin/worker"));
    flagged_self.is_self_process = true;
    assert!(validate_terminable_process_with_context(&flagged_self, &ctx).is_err());

    let mut flagged_sys = sample_user_process(9002, "Worker", Some("/usr/local/bin/worker"));
    flagged_sys.is_system_protected = true;
    assert!(validate_terminable_process_with_context(&flagged_sys, &ctx).is_err());

    let normal = sample_user_process(9003, "Worker", Some("/usr/local/bin/worker"));
    assert!(validate_terminable_process_with_context(&normal, &ctx).is_ok());

    let by_self_bundle = evaluate_process_protection(
        ProcessIdentity {
            pid: 9010,
            uid: Some(501),
            name: "Helper",
            executable_path: Some("/Applications/OhMyMac.app/Contents/MacOS/Helper"),
            bundle_id: None,
            user_name: "alice",
        },
        &ctx,
    );
    assert!(by_self_bundle.is_self_process);

    let by_bundle_id = evaluate_process_protection(
        ProcessIdentity {
            pid: 9011,
            uid: Some(501),
            name: "Daemon",
            executable_path: Some("/tmp/daemon"),
            bundle_id: Some("com.example.ohmymac.helper"),
            user_name: "alice",
        },
        &ctx,
    );
    assert!(by_bundle_id.is_self_process);

    for (uname, expected_protected) in [
        ("", true),
        ("root", true),
        ("_spotlight", true),
        ("bob", true),
        ("alice", false),
    ] {
        let verdict = evaluate_process_protection(
            ProcessIdentity {
                pid: 9012,
                uid: None,
                name: "UserJob",
                executable_path: Some("/tmp/job"),
                bundle_id: None,
                user_name: uname,
            },
            &ctx,
        );
        assert_eq!(verdict.is_system_protected, expected_protected);
    }

    #[cfg(unix)]
    if Path::new("/usr/sbin/diskutil").exists() {
        let tmp = tempfile::tempdir()?;
        let sym = tmp.path().join("fake_user_bin");
        symlink("/usr/sbin/diskutil", &sym)?;
        let verdict = evaluate_process_protection(
            ProcessIdentity {
                pid: 9013,
                uid: Some(501),
                name: "FakeBin",
                executable_path: Some(&sym.to_string_lossy()),
                bundle_id: None,
                user_name: "alice",
            },
            &ctx,
        );
        assert!(verdict.is_system_protected);
    }

    let app_sample = sample_user_process(
        9020,
        "Electron",
        Some("/Applications/MyEditor.app/Contents/MacOS/EditorBin"),
    );
    assert!(verify_expected_identity(&app_sample, Some("Electron"), None).is_ok());
    assert!(verify_expected_identity(&app_sample, Some("EditorBin"), None).is_ok());
    assert!(verify_expected_identity(&app_sample, Some("MyEditor"), None).is_ok());
    assert!(verify_expected_identity(&app_sample, Some("WrongApp"), None).is_err());
    assert!(
        verify_expected_identity(&app_sample, None, Some("/Applications/Other.app/bin")).is_err()
    );

    let self_sample = sample_user_process(std::process::id(), "test", None);
    assert!(validate_terminable_process(&self_sample).is_err());
    Ok(())
}

/// 验证实时进程采样、指定 PID 查表、畸形 ps 行解析以及对自有测试子进程的 SIGTERM/SIGKILL 安全终止。
#[tokio::test]
async fn process_monitor_and_controlled_child_termination_work() -> TestResult {
    let ctx = sample_guard_ctx();
    let parsed = parse_ps_output(
        "\n   bad_line\n 100 1 501 alice 12,5 2048 01:02 /tmp/app\n 101 1 501 alice -1.0 100 badtime relative_cmd\n",
        &ctx,
    );
    assert_eq!(parsed.total_process_count, 2);
    assert_eq!(parsed.processes[0].cpu_percent_tenths, 125);
    assert_eq!(parse_ps_cpu_time_secs("1:2:3:4"), 0);

    let live_all = sample_running_processes_async().await?;
    assert!(live_all.total_process_count > 0);
    let my_pid = std::process::id();
    let found_self = lookup_live_process_async(my_pid).await?;
    assert!(found_self.is_some_and(|p| p.pid == my_pid));
    assert!(lookup_live_process_async(999_999).await?.is_none());

    #[cfg(unix)]
    {
        let mut child1 = Command::new("/bin/sleep").arg("30").spawn()?;
        let pid1 = child1.id();
        let res1 = terminate_process(
            pid1,
            ProcessSignalKind::GracefulTerminate,
            Some("sleep"),
            None,
        )
        .await?;
        assert!(res1.succeeded);
        let _ = child1.wait();

        let mut child2 = Command::new("/bin/sleep").arg("30").spawn()?;
        let pid2 = child2.id();
        let res2 =
            terminate_process(pid2, ProcessSignalKind::ForceKill, Some("sleep"), None).await?;
        assert!(res2.succeeded);
        let _ = child2.wait();

        assert!(
            terminate_process(999_999, ProcessSignalKind::GracefulTerminate, None, None)
                .await
                .is_err()
        );
    }
    Ok(())
}
