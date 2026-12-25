//! 命令行 `omm protect realtime` 与 `omm protect scan-incremental` 黑盒 E2E 测试（隔离 HOME）。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{
    IncrementalScanReport, PeriodicScanFrequency, RealtimeProtectionConfig,
    RealtimeProtectionStatus,
};

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径
const EICAR_CLI_RT_HEX: [&str; 4] = [
    // CLI 增量扫描黑盒测试使用的标准 EICAR 68 字节样本分段十六进制编码
    "58354f2150254041505b345c505a583534",
    "28505e2937434329377d2445494341522d",
    "5354414e444152442d414e544956495255",
    "532d544553542d46494c452124482b482a",
];

/// 在隔离临时主目录下执行 `omm` 子进程并返回完整标准输出与退出码。
fn run_omm_isolated(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 解码标准 68 字节 EICAR 测试样本字节序列。
fn decode_eicar_bytes() -> Result<Vec<u8>, Box<dyn Error>> {
    let hex = EICAR_CLI_RT_HEX.concat();
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let pair = std::str::from_utf8(&bytes[idx..idx + 2])?;
        out.push(u8::from_str_radix(pair, 16)?);
        idx += 2;
    }
    Ok(out)
}

/// 验证 `omm protect realtime status|config` 持久化读写以及 `scan-incremental` 跨进程未改跳过闭环。
#[test]
fn e2e_cli_protect_realtime_config_status_and_incremental_scan() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let sandbox_dir = home.join("Downloads");
    let build_target = sandbox_dir.join("repo/target/debug");
    fs::create_dir_all(&build_target)?;

    let clean_a = sandbox_dir.join("alpha.txt");
    let clean_b = sandbox_dir.join("beta.txt");
    let eicar_path = sandbox_dir.join("eicar_inc.com");
    let build_obj = build_target.join("ignored.o");
    fs::write(&clean_a, b"clean alpha")?;
    fs::write(&clean_b, b"clean beta")?;
    fs::write(&eicar_path, decode_eicar_bytes()?)?;
    fs::write(&build_obj, decode_eicar_bytes()?)?;

    let status_out = run_omm_isolated(&home, &["protect", "realtime", "status", "--json"])?;
    assert_eq!(status_out.status.code(), Some(0));
    let initial_status: RealtimeProtectionStatus = serde_json::from_slice(&status_out.stdout)?;
    assert!(!initial_status.is_running);

    let cfg_update = run_omm_isolated(
        &home,
        &[
            "protect",
            "realtime",
            "config",
            "--enabled",
            "true",
            "--frequency",
            "6h",
            "--debounce-ms",
            "500",
            "--max-files-per-sec",
            "30",
            "--json",
        ],
    )?;
    assert_eq!(cfg_update.status.code(), Some(0));
    let updated_cfg: RealtimeProtectionConfig = serde_json::from_slice(&cfg_update.stdout)?;
    assert!(updated_cfg.enabled);
    assert_eq!(
        updated_cfg.periodic_frequency,
        PeriodicScanFrequency::Every6Hours
    );
    assert_eq!(updated_cfg.debounce_ms, 500);
    assert_eq!(updated_cfg.max_files_per_sec, 30);

    let cfg_read = run_omm_isolated(&home, &["protect", "realtime", "config", "--json"])?;
    assert_eq!(cfg_read.status.code(), Some(0));
    let persisted_cfg: RealtimeProtectionConfig = serde_json::from_slice(&cfg_read.stdout)?;
    assert_eq!(persisted_cfg, updated_cfg);

    let bad_freq = run_omm_isolated(
        &home,
        &["protect", "realtime", "config", "--frequency", "every-sec"],
    )?;
    assert_ne!(bad_freq.status.code(), Some(0));

    let inc_pass1 = run_omm_isolated(
        &home,
        &[
            "protect",
            "scan-incremental",
            "--path",
            &sandbox_dir.to_string_lossy(),
            "--json",
        ],
    )?;
    assert_eq!(inc_pass1.status.code(), Some(0));
    let report1: IncrementalScanReport = serde_json::from_slice(&inc_pass1.stdout)?;
    assert_eq!(report1.scan_report.scanned_file_count, 3);
    assert_eq!(report1.skipped_unmodified_count, 0);
    assert_eq!(report1.scan_report.threats.len(), 1);
    assert_eq!(report1.cache_entries_count, 2);

    let inc_pass2 = run_omm_isolated(
        &home,
        &[
            "protect",
            "scan-incremental",
            "--path",
            &sandbox_dir.to_string_lossy(),
            "--json",
        ],
    )?;
    assert_eq!(inc_pass2.status.code(), Some(0));
    let report2: IncrementalScanReport = serde_json::from_slice(&inc_pass2.stdout)?;
    assert_eq!(report2.skipped_unmodified_count, 2);
    assert_eq!(report2.scan_report.scanned_file_count, 1);

    let status_after = run_omm_isolated(&home, &["protect", "realtime", "status", "--json"])?;
    assert_eq!(status_after.status.code(), Some(0));
    let post_status: RealtimeProtectionStatus = serde_json::from_slice(&status_after.stdout)?;
    assert_eq!(post_status.active_alert_count, 1);
    assert_eq!(post_status.last_incremental_skipped_unmodified, 2);
    Ok(())
}
