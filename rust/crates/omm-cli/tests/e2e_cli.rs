//! 命令行工具黑盒端到端集成测试，直接调用编译产物验证输出格式、退出码与清理扫描链路。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{
    ActivityEvent, ActivitySummary, CleanupCategory, CleanupConfig, CleanupScanReport,
    ExtensionCategory, ExtensionInventory, IgnoreRule, MaintenanceOverview, MaintenanceRunReport,
    MaintenanceTaskId, MaintenanceTaskStatus, SmartCareDimension, SmartCareDimensionStatus,
    SmartCareReport,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径
const EXIT_CODE_REJECTED: i32 = 2; // 路径受保护或参数被拒绝时的预期退出码
const E2E_DUPLICATE_FILE_BYTES: usize = 1_100_000; // 高于默认 1 MiB 阈值的合成重复文件大小

/// 执行命令行二进制子进程并返回完整输出。
fn run_omm(args: &[&str], custom_home: Option<&Path>) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(OMM_BIN);
    cmd.args(args);
    if let Some(home) = custom_home {
        cmd.env("HOME", home);
    }
    Ok(cmd.output()?)
}

/// 将子进程标准输出解析为通用 JSON 对象。
fn parse_stdout_json(output: &Output) -> Result<Value, Box<dyn Error>> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).map_err(|err| {
        format!(
            "stdout is not valid JSON ({err}): stdout={stdout:?}, stderr={:?}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok(parsed)
}

/// 验证 ping 子命令输出合法的健康状态 JSON 元信息。
#[test]
fn e2e_ping_json_outputs_engine_health() -> TestResult {
    let output = run_omm(&["ping", "--json"], None)?;
    assert_eq!(output.status.code(), Some(0));

    let json = parse_stdout_json(&output)?;
    let version = json
        .get("engine_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    let target = json
        .get("rust_target")
        .and_then(Value::as_str)
        .unwrap_or("");
    let arch = json.get("host_arch").and_then(Value::as_str).unwrap_or("");
    let providers = json
        .get("registered_providers")
        .and_then(Value::as_array)
        .ok_or("missing registered_providers array")?;

    assert!(!version.is_empty());
    assert!(!target.is_empty());
    assert!(!arch.is_empty());
    assert!(!providers.is_empty());
    Ok(())
}

/// 验证 check-safety 子命令放行普通应用路径并以退出码 2 拦截系统与凭据路径。
#[test]
fn e2e_check_safety_allows_user_app_and_rejects_protected_paths() -> TestResult {
    let safe_out = run_omm(
        &["check-safety", "/Applications/Example.app", "--json"],
        None,
    )?;
    assert_eq!(safe_out.status.code(), Some(0));
    let safe_json = parse_stdout_json(&safe_out)?;
    assert_eq!(
        safe_json.get("removable").and_then(Value::as_bool),
        Some(true)
    );

    let safari_out = run_omm(
        &["check-safety", "/System/Applications/Safari.app", "--json"],
        None,
    )?;
    assert_eq!(safari_out.status.code(), Some(EXIT_CODE_REJECTED));
    let safari_json = parse_stdout_json(&safari_out)?;
    assert_eq!(
        safari_json.get("removable").and_then(Value::as_bool),
        Some(false)
    );
    assert!(
        safari_json
            .get("reason")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    );

    let tilde_ssh_out = run_omm(&["check-safety", "~/.ssh", "--json"], None)?;
    assert_eq!(tilde_ssh_out.status.code(), Some(EXIT_CODE_REJECTED));
    let tilde_ssh_json = parse_stdout_json(&tilde_ssh_out)?;
    assert_eq!(
        tilde_ssh_json.get("removable").and_then(Value::as_bool),
        Some(false)
    );

    let isolated_home = tempfile::tempdir()?;
    let expanded_ssh = isolated_home.path().join(".ssh");
    let expanded_ssh_str = expanded_ssh.to_string_lossy().to_string();
    let ssh_out = run_omm(
        &["check-safety", &expanded_ssh_str, "--json"],
        Some(isolated_home.path()),
    )?;
    assert_eq!(ssh_out.status.code(), Some(EXIT_CODE_REJECTED));
    let ssh_json = parse_stdout_json(&ssh_out)?;
    assert_eq!(
        ssh_json.get("removable").and_then(Value::as_bool),
        Some(false)
    );
    Ok(())
}

/// 验证 cleanup config 子命令返回可反序列化的有效深度清理配置 JSON。
#[test]
fn e2e_cleanup_config_json_returns_valid_config() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let output = run_omm(&["cleanup", "config", "--json"], Some(isolated_home.path()))?;
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let config: CleanupConfig = serde_json::from_str(&stdout)?;
    assert!(config.stale_project_days > 0);
    assert!(config.duplicate_min_bytes > 0);
    assert!(!config.enabled_categories.is_empty());
    Ok(())
}

/// 验证 cleanup scan 子命令能准确检出合成目录中的重复文件与多版本旧安装包。
#[test]
fn e2e_cleanup_scan_detects_synthetic_duplicates_and_old_installers() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let scan_tmp = tempfile::tempdir()?;
    let scan_root = fs::canonicalize(scan_tmp.path())?;
    let docs_dir = scan_root.join("Documents");
    let downloads_dir = scan_root.join("Downloads");
    fs::create_dir_all(&docs_dir)?;
    fs::create_dir_all(&downloads_dir)?;

    let dup_payload = vec![0x42u8; E2E_DUPLICATE_FILE_BYTES];
    let unique_payload = vec![0x99u8; E2E_DUPLICATE_FILE_BYTES];
    fs::write(docs_dir.join("architecture.pdf"), &dup_payload)?;
    fs::write(downloads_dir.join("architecture (1).pdf"), &dup_payload)?;
    fs::write(downloads_dir.join("unique_report.pdf"), &unique_payload)?;
    fs::write(
        downloads_dir.join("SynthCliTool-1.0.0.dmg"),
        vec![1u8; 4096],
    )?;
    fs::write(
        downloads_dir.join("SynthCliTool-2.1.0.dmg"),
        vec![2u8; 4096],
    )?;

    let scan_root_str = scan_root.to_string_lossy().to_string();
    let output = run_omm(
        &[
            "cleanup",
            "scan",
            "--category",
            "duplicate_files",
            "--category",
            "old_installers",
            "--dir",
            &scan_root_str,
            "--json",
        ],
        Some(isolated_home.path()),
    )?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "cleanup scan failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: CleanupScanReport = serde_json::from_slice(&output.stdout)?;
    let dup_items: Vec<_> = report
        .items
        .iter()
        .filter(|item| item.category == CleanupCategory::DuplicateFiles)
        .collect();
    assert_eq!(dup_items.len(), 2);
    assert!(
        dup_items
            .iter()
            .any(|item| item.title == "architecture.pdf" && item.is_group_primary)
    );
    assert!(dup_items.iter().any(|item| {
        item.title == "architecture (1).pdf" && !item.is_group_primary && item.recommended_selected
    }));

    let installer_items: Vec<_> = report
        .items
        .iter()
        .filter(|item| item.category == CleanupCategory::OldInstallers)
        .collect();
    assert_eq!(installer_items.len(), 2);
    assert!(
        installer_items
            .iter()
            .any(|item| item.title == "SynthCliTool-2.1.0.dmg" && item.is_group_primary)
    );
    assert!(installer_items.iter().any(|item| {
        item.title == "SynthCliTool-1.0.0.dmg"
            && !item.is_group_primary
            && item.recommended_selected
    }));
    assert!(report.total_reclaimable_bytes > 0);
    assert!(report.safe_reclaimable_bytes > 0);
    Ok(())
}

/// 验证非法子命令、未知分类与缺失必填参数均返回非零退出码且无崩溃堆栈。
#[test]
fn e2e_invalid_subcommands_and_missing_args_exit_nonzero_without_panic() -> TestResult {
    let invalid_invocations: &[&[&str]] = &[
        &["nonexistent-subcommand"],
        &["check-safety"],
        &["inspect"],
        &["cleanup", "ignore"],
        &["cleanup", "scan", "--category", "unknown_category_xyz"],
        &["history", "--module", "unknown_module_xyz"],
        &["ignore", "list", "--scope", "unknown_scope_xyz"],
        &[
            "ignore",
            "add",
            "/",
            "--scope",
            "global",
            "--match-kind",
            "path_prefix",
        ],
    ];

    for args in invalid_invocations {
        let output = run_omm(args, None)?;
        let code = output.status.code().unwrap_or(0);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_ne!(
            code,
            0,
            "invocation {args:?} must exit non-zero, stdout={:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            !stderr.contains("panicked at"),
            "invocation {args:?} must not panic: {stderr}"
        );
        assert!(
            !stderr.contains("stack backtrace"),
            "invocation {args:?} must not print backtrace: {stderr}"
        );
    }
    Ok(())
}

/// 验证 ignore 与 history 命令行子命令完整持久化增删查及旧版清理忽略项同步契约。
#[test]
fn e2e_ignore_and_history_cli_persist_across_invocations() -> TestResult {
    let isolated_home = tempfile::tempdir()?;

    let add_out = run_omm(
        &[
            "ignore",
            "add",
            "/Users/demo/KeepRepo/",
            "--scope",
            "global",
            "--note",
            "core repo",
            "--json",
        ],
        Some(isolated_home.path()),
    )?;
    assert_eq!(add_out.status.code(), Some(0));
    let added: IgnoreRule = serde_json::from_slice(&add_out.stdout)?;
    assert_eq!(added.target, "/Users/demo/KeepRepo");

    let legacy_out = run_omm(
        &["cleanup", "ignore", "docker:image:redis:7", "--json"],
        Some(isolated_home.path()),
    )?;
    assert_eq!(legacy_out.status.code(), Some(0));

    let list_out = run_omm(&["ignore", "list", "--json"], Some(isolated_home.path()))?;
    assert_eq!(list_out.status.code(), Some(0));
    let rules: Vec<IgnoreRule> = serde_json::from_slice(&list_out.stdout)?;
    assert!(
        rules
            .iter()
            .any(|rule| rule.target == "/Users/demo/KeepRepo")
    );
    assert!(
        rules
            .iter()
            .any(|rule| rule.target == "docker:image:redis:7")
    );

    let remove_out = run_omm(
        &["ignore", "remove", &added.id, "--json"],
        Some(isolated_home.path()),
    )?;
    assert_eq!(remove_out.status.code(), Some(0));
    let remove_json = parse_stdout_json(&remove_out)?;
    assert_eq!(
        remove_json.get("removed").and_then(Value::as_bool),
        Some(true)
    );

    let history_out = run_omm(&["history", "--json"], Some(isolated_home.path()))?;
    assert_eq!(history_out.status.code(), Some(0));
    let events_json = parse_stdout_json(&history_out)?;
    assert_eq!(events_json.as_array().map(Vec::len), Some(0));

    let summary_out = run_omm(
        &["history", "--summary", "--json"],
        Some(isolated_home.path()),
    )?;
    assert_eq!(summary_out.status.code(), Some(0));
    let summary: ActivitySummary = serde_json::from_slice(&summary_out.stdout)?;
    assert_eq!(summary.total_events, 0);
    assert_eq!(summary.total_reclaimed_bytes, 0);
    Ok(())
}

/// 验证 smart-care 子命令以 JSON 与文本表格模式输出完整的五维卡片、健康评分与建议。
#[test]
fn e2e_smart_care_cli_outputs_five_cards_health_score_and_recommendations() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let home_root = fs::canonicalize(isolated_home.path())?;
    let docs_dir = home_root.join("Documents");
    let downloads_dir = home_root.join("Downloads");
    fs::create_dir_all(&docs_dir)?;
    fs::create_dir_all(&downloads_dir)?;

    let dup_payload = vec![0x33u8; E2E_DUPLICATE_FILE_BYTES];
    fs::write(docs_dir.join("smart-care-spec.pdf"), &dup_payload)?;
    fs::write(downloads_dir.join("smart-care-spec (1).pdf"), &dup_payload)?;

    let json_out = run_omm(
        &["smart-care", "--skip-cleanup", "--skip-updates", "--json"],
        Some(&home_root),
    )?;
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "smart-care --json failed: stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );

    let report: SmartCareReport = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(report.cards.len(), 5);
    assert_eq!(report.cards[0].dimension, SmartCareDimension::Clean);
    assert_eq!(report.cards[0].status, SmartCareDimensionStatus::Skipped);
    assert_eq!(report.cards[1].dimension, SmartCareDimension::Protect);
    assert_eq!(report.cards[1].target_section, "protection");
    assert_ne!(
        report.cards[1].status,
        SmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].dimension, SmartCareDimension::SpeedUp);
    assert_ne!(
        report.cards[2].status,
        SmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].target_section, "performance");
    assert_eq!(report.cards[3].dimension, SmartCareDimension::Update);
    assert_eq!(report.cards[3].status, SmartCareDimensionStatus::Skipped);
    assert_eq!(report.cards[4].dimension, SmartCareDimension::Declutter);
    assert_eq!(report.cards[4].status, SmartCareDimensionStatus::Actionable);
    assert!(report.cards[4].reclaimable_bytes >= E2E_DUPLICATE_FILE_BYTES as u64);
    assert!(report.health_score.score <= 100);
    assert_eq!(report.health_score.factors.len(), 5);
    assert!(!report.recommendations.is_empty());

    let table_out = run_omm(
        &[
            "smart-care",
            "--skip-cleanup",
            "--skip-updates",
            "--skip-clutter",
        ],
        Some(&home_root),
    )?;
    assert_eq!(table_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&table_out.stdout);
    assert!(stdout.contains("Mac Health Score:"));
    assert!(stdout.contains("Smart Care Dimensions:"));
    assert!(stdout.contains("protect"));
    assert!(!stdout.contains("planned_slot"));
    Ok(())
}

/// 验证 perf list 与 perf run 子命令输出合法概览、安全拦截非法卷并落盘性能维护活动历史。
#[test]
fn e2e_perf_list_and_run_cli_contract() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let home_root = fs::canonicalize(isolated_home.path())?;
    fs::create_dir_all(home_root.join("Library/Logs"))?;
    fs::write(home_root.join("Library/Logs/test.log"), b"sample-log")?;

    let list_json_out = run_omm(&["perf", "list", "--json"], Some(&home_root))?;
    assert_eq!(list_json_out.status.code(), Some(0));
    let overview: MaintenanceOverview = serde_json::from_slice(&list_json_out.stdout)?;
    assert_eq!(overview.tasks.len(), 8);
    assert_eq!(overview.recommended_task_count, 4);
    assert!(!overview.volumes.is_empty());

    let list_table_out = run_omm(&["perf", "list"], Some(&home_root))?;
    assert_eq!(list_table_out.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list_table_out.stdout);
    assert!(list_stdout.contains("free_up_ram"));
    assert!(list_stdout.contains("periodic_maintenance"));

    let blocked_out = run_omm(
        &[
            "perf",
            "run",
            "reindex_spotlight",
            "--volume",
            "/System/Volumes/VM",
            "--json",
        ],
        Some(&home_root),
    )?;
    assert_eq!(blocked_out.status.code(), Some(0));
    let blocked_report: MaintenanceRunReport = serde_json::from_slice(&blocked_out.stdout)?;
    assert_eq!(blocked_report.blocked_count, 1);
    assert_eq!(
        blocked_report.results[0].status,
        MaintenanceTaskStatus::Blocked
    );

    let periodic_out = run_omm(
        &["perf", "run", "periodic_maintenance", "--json"],
        Some(&home_root),
    )?;
    assert_eq!(periodic_out.status.code(), Some(0));
    let periodic_report: MaintenanceRunReport = serde_json::from_slice(&periodic_out.stdout)?;
    assert_eq!(periodic_report.succeeded_count, 1);
    assert_eq!(
        periodic_report.results[0].task_id,
        MaintenanceTaskId::PeriodicMaintenance
    );
    assert_eq!(
        periodic_report.results[0].status,
        MaintenanceTaskStatus::Succeeded
    );

    let history_out = run_omm(
        &["history", "--module", "performance", "--json"],
        Some(&home_root),
    )?;
    assert_eq!(history_out.status.code(), Some(0));
    let events: Vec<ActivityEvent> = serde_json::from_slice(&history_out.stdout)?;
    assert!(events.len() >= 2);

    let invalid_out = run_omm(&["perf", "run", "unknown_perf_task_xyz"], Some(&home_root))?;
    assert_eq!(invalid_out.status.code(), Some(EXIT_CODE_REJECTED));
    let stderr = String::from_utf8_lossy(&invalid_out.stderr);
    assert!(!stderr.contains("panicked at"));
    Ok(())
}

/// 验证 extensions list 子命令支持 JSON 与表格输出、分类过滤及非法分类安全拒绝。
#[test]
fn e2e_extensions_list_cli_contract() -> TestResult {
    let isolated_home = tempfile::tempdir()?;
    let home_root = fs::canonicalize(isolated_home.path())?;
    let spotlight_bundle = home_root.join("Library/Spotlight/CliSynth.mdimporter/Contents");
    fs::create_dir_all(&spotlight_bundle)?;
    fs::write(
        spotlight_bundle.join("Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleDisplayName</key><string>CLI Synth Spotlight</string>\
         <key>CFBundleIdentifier</key><string>com.ohmymac.cli.synth</string>\
         <key>CFBundleShortVersionString</key><string>1.2.0</string>\
         </dict></plist>",
    )?;

    let list_json_out = run_omm(&["extensions", "list", "--json"], Some(&home_root))?;
    assert_eq!(
        list_json_out.status.code(),
        Some(0),
        "extensions list --json failed: stderr={}",
        String::from_utf8_lossy(&list_json_out.stderr)
    );
    let inventory: ExtensionInventory = serde_json::from_slice(&list_json_out.stdout)?;
    assert!(inventory.scanned_at_epoch_secs > 0);
    assert!(
        inventory
            .items
            .iter()
            .any(|item| item.name == "CLI Synth Spotlight"
                && item.category == ExtensionCategory::SpotlightImporter
                && item.can_remove)
    );

    let filtered_out = run_omm(
        &[
            "extensions",
            "list",
            "--category",
            "spotlight_importer",
            "--json",
        ],
        Some(&home_root),
    )?;
    assert_eq!(filtered_out.status.code(), Some(0));
    let filtered: ExtensionInventory = serde_json::from_slice(&filtered_out.stdout)?;
    assert!(
        filtered
            .items
            .iter()
            .all(|item| item.category == ExtensionCategory::SpotlightImporter)
    );
    assert!(
        filtered
            .items
            .iter()
            .any(|item| item.name == "CLI Synth Spotlight")
    );

    let table_out = run_omm(
        &["extensions", "list", "--category", "spotlight_importer"],
        Some(&home_root),
    )?;
    assert_eq!(table_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&table_out.stdout);
    assert!(stdout.contains("CLI Synth Spotlight"));

    let invalid_out = run_omm(
        &["extensions", "list", "--category", "nonexistent_cat_xyz"],
        Some(&home_root),
    )?;
    assert_eq!(invalid_out.status.code(), Some(EXIT_CODE_REJECTED));
    let stderr = String::from_utf8_lossy(&invalid_out.stderr);
    assert!(!stderr.contains("panicked at"));
    Ok(())
}
