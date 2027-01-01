//! 补充覆盖 Xcode CoreSimulator 运行时解析、平台映射、忽略规则、目录测量与命令超时边界。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::Duration;

use omm_domain::CleanupConfig;

use super::{
    SIMCTL_UNAVAILABLE_RESOURCE_ID, SimulatorRuntimeEntry, build_unavailable_simulators_item,
    build_unused_runtimes_item, measure_dir_bytes_blocking, parse_unavailable_simulators_json,
    parse_unused_simulator_runtimes_json, pretty_platform_name, run_xcrun_with_timeout,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证不可用模拟器 JSON 解析兼容 dataPath 目录回退统计与零数量/忽略边界。
#[test]
fn unavailable_simulators_parser_handles_datapath_fallback_and_ignores() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let device_dir = fs::canonicalize(tmp.path())?.join("DeviceA");
    fs::create_dir_all(&device_dir)?;
    fs::write(device_dir.join("data.bin"), vec![0x11u8; 8_192])?;

    let payload = format!(
        r#"{{"devices":{{"iOS-17":[{{"udid":"1","dataPath":"{}"}},{{"udid":"2","dataPath":"/nonexistent/sim/dir"}}]}}}}"#,
        device_dir.display()
    );
    let (count, bytes) =
        parse_unavailable_simulators_json(payload.as_bytes()).ok_or("parse failed")?;
    assert_eq!(count, 2);
    assert!(bytes >= 8_192);
    assert!(parse_unavailable_simulators_json(b"not-json").is_none());

    let cfg = CleanupConfig::default_macos();
    assert!(build_unavailable_simulators_item(Path::new("/Users/demo"), 0, 0, &cfg).is_none());

    let mut ignored_id = cfg.clone();
    ignored_id
        .ignored_paths
        .push(SIMCTL_UNAVAILABLE_RESOURCE_ID.to_string());
    assert!(
        build_unavailable_simulators_item(Path::new("/Users/demo"), 2, 1024, &ignored_id).is_none()
    );

    let mut ignored_path = cfg;
    ignored_path
        .ignored_paths
        .push("/Users/demo/Library/Developer/CoreSimulator/Devices".to_string());
    assert!(
        build_unavailable_simulators_item(Path::new("/Users/demo"), 2, 1024, &ignored_path)
            .is_none()
    );
    Ok(())
}

/// 验证模拟器运行时解析覆盖空列表、多平台排序升级、不可删除跳过、超限折叠提示与平台名称映射。
#[test]
fn unused_runtimes_parser_and_item_builder_cover_platforms_truncation_and_empty() -> TestResult {
    assert_eq!(
        pretty_platform_name("com.apple.platform.iphonesimulator"),
        "iOS"
    );
    assert_eq!(
        pretty_platform_name("com.apple.platform.watchsimulator"),
        "watchOS"
    );
    assert_eq!(
        pretty_platform_name("com.apple.platform.appletvsimulator"),
        "tvOS"
    );
    assert_eq!(
        pretty_platform_name("com.apple.platform.xrsimulator"),
        "visionOS"
    );
    assert_eq!(
        pretty_platform_name("com.apple.platform.unknown"),
        "Simulator"
    );

    assert!(parse_unused_simulator_runtimes_json(b"bad-json").is_none());
    let empty_parsed = parse_unused_simulator_runtimes_json(b"{}").ok_or("expected empty vec")?;
    assert!(empty_parsed.is_empty());

    let json = br#"{
        "OLD-IOS": {
            "identifier": "OLD-IOS",
            "platformIdentifier": "com.apple.platform.iphonesimulator",
            "version": "16.4",
            "state": "Ready",
            "deletable": true,
            "sizeBytes": 1000,
            "path": ""
        },
        "NEW-IOS": {
            "identifier": "NEW-IOS",
            "platformIdentifier": "com.apple.platform.iphonesimulator",
            "version": "18.2",
            "state": "Ready",
            "deletable": true,
            "sizeBytes": 2000,
            "path": "/p/ios18"
        },
        "LOCKED-OLD": {
            "identifier": "LOCKED-OLD",
            "platformIdentifier": "com.apple.platform.iphonesimulator",
            "version": "15.0",
            "state": "Unusable",
            "deletable": false,
            "sizeBytes": 3000,
            "path": "/p/locked"
        }
    }"#;
    let parsed = parse_unused_simulator_runtimes_json(json).ok_or("parse runtimes failed")?;
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].identifier, "OLD-IOS");

    let cfg = CleanupConfig::default_macos();
    assert!(build_unused_runtimes_item(&[], &cfg).is_none());

    let five_entries: Vec<SimulatorRuntimeEntry> = (0..5)
        .map(|idx| SimulatorRuntimeEntry {
            identifier: format!("RT-{idx}"),
            platform_id: match idx {
                0 => "com.apple.platform.watchsimulator",
                1 => "com.apple.platform.appletvsimulator",
                2 => "com.apple.platform.xrsimulator",
                3 => "com.apple.platform.custom",
                _ => "com.apple.platform.iphonesimulator",
            }
            .to_string(),
            version: format!("1{idx}.0"),
            state: "Unusable".to_string(),
            deletable: true,
            size_bytes: 1_073_741_824,
            path: if idx == 0 {
                String::new()
            } else {
                format!("/p/rt-{idx}")
            },
            reason_tag: "Unusable".to_string(),
        })
        .collect();
    let item = build_unused_runtimes_item(&five_entries, &cfg).ok_or("expected advisory")?;
    assert_eq!(item.size_bytes, 5 * 1_073_741_824);
    assert!(item.metadata_notes.iter().any(|n| n.contains("另有 1 个")));
    Ok(())
}

/// 验证模拟器目录占用异步统计与只读 xcrun 错误退出的健壮性。
#[tokio::test]
async fn simctl_measure_dir_bytes_and_failed_xcrun_invocation_handle_edges() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = fs::canonicalize(tmp.path())?;
    fs::write(dir.join("sim.dat"), vec![0x22u8; 8_192])?;

    assert_eq!(measure_dir_bytes_blocking(None).await, 0);
    assert_eq!(
        measure_dir_bytes_blocking(Some(dir.join("missing"))).await,
        0
    );
    assert!(measure_dir_bytes_blocking(Some(dir)).await >= 8_192);

    assert!(run_xcrun_with_timeout(&["--nonexistent-flag-omm"], Duration::from_secs(3)).is_none());
    Ok(())
}
