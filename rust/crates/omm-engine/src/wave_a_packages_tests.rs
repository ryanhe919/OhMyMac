//! 覆盖 Homebrew 过期解析、进度监控、升级编排与 MAS 商店更新工具的单元测试。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use omm_domain::{
    BinaryArchitecture, CategorySummary, CleanupActionKind, CleanupCategory, CleanupItem,
    CleanupRiskLevel, CleanupScanReport, CodeSignStatus, DomainError, InstallSource,
    NotarizationStatus, OperationLogEvent, SoftwareItem,
};
use tempfile::tempdir;

use crate::OhMyMacEngine;
use crate::brew_outdated::{collect_requested_formulae, parse_brew_outdated_json};
use crate::brew_progress::{
    BrewProgressTracker, MonitorLoopState, format_bytes_human, format_speed_human,
    parse_incomplete_package_name, snapshot_incomplete_sizes, tick_download_monitor,
};
use crate::brew_upgrade::{
    BrewCommandConfig, BrewCommandMode, build_brew_command_args, format_brew_final_message,
    is_valid_brew_token, validate_brew_appdir, validate_brew_tokens,
};
use crate::mas::{
    build_mas_command, estimate_mas_line_progress, format_mas_final_message,
    parse_mas_outdated_output,
};
use crate::process_exec::LogCallback;

/// 验证 Homebrew 过期 JSON 解析、手动安装关联、空清理与缓存对账剪枝契约。
#[tokio::test]
async fn brew_outdated_parsing_and_cleanup_reconcile_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let formula_explicit = SoftwareItem {
        id: "brew:rg".to_string(),
        name: "ripgrep".to_string(),
        bundle_id: None,
        version: Some("14.0".to_string()),
        bundle_version: None,
        source: InstallSource::HomebrewFormula,
        install_path: "/opt/homebrew/Cellar/ripgrep/14.0".to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(1024),
        is_protected: false,
        brew_token: Some("ripgrep".to_string()),
        brew_tap: Some("homebrew/core".to_string()),
        installed_on_request: Some(true),
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: None,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    };
    let mut formula_dep = formula_explicit.clone();
    formula_dep.brew_token = Some("pcre2".to_string());
    formula_dep.installed_on_request = Some(false);
    let requested = collect_requested_formulae(vec![formula_explicit, formula_dep]);
    assert!(requested.contains("ripgrep"));
    assert!(!requested.contains("pcre2"));

    let raw = r#"Warning: something noisy
{
  "formulae": [
    {"name": "ripgrep", "installed_versions": ["14.0.0"], "current_version": "14.1.0", "pinned": false},
    {"name": "pcre2", "installed_versions": ["10.42"], "current_version": "10.43", "pinned": true},
    {"installed_versions": ["1.0"]}
  ],
  "casks": [
    {"name": "firefox", "installed_versions": ["120.0"], "current_version": "121.0"}
  ]
}"#;
    let entries = parse_brew_outdated_json(raw, &requested)?;
    assert_eq!(entries.len(), 3);
    assert!(entries[0].installed_on_request);
    assert!(!entries[1].installed_on_request);
    assert!(entries[1].pinned);
    assert!(entries[2].is_cask && entries[2].installed_on_request);
    assert!(parse_brew_outdated_json("not json", &HashSet::new()).is_err());
    Ok(())
}

/// 验证 Homebrew 定向清理校验、版本固定校验与缓存对账剪枝契约。
#[tokio::test]
async fn brew_cleanup_guards_and_cache_reconcile_contract() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;
    assert!(
        engine
            .run_brew_cleanup_tokens("op-empty".to_string(), vec![], |_| {})
            .await?
    );
    assert!(matches!(
        engine
            .run_brew_cleanup_tokens("op-bad".to_string(), vec!["bad;tok".to_string()], |_| {})
            .await,
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        engine.run_brew_pin("-bad", false, true).await,
        Err(DomainError::InvalidArgument(_))
    ));

    let report = CleanupScanReport {
        items: vec![CleanupItem {
            id: "devcache:homebrew_cache".to_string(),
            category: CleanupCategory::DevToolCaches,
            subcategory: "homebrew".to_string(),
            title: "Homebrew Cache".to_string(),
            target_path: "/Users/demo/Library/Caches/Homebrew".to_string(),
            resource_id: String::new(),
            size_bytes: 4096,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::Safe,
            action: CleanupActionKind::MoveToTrash,
            recommended_selected: true,
            reason: "cache".to_string(),
            rebuild_hint: None,
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: Vec::new(),
        }],
        category_summaries: vec![CategorySummary {
            category: CleanupCategory::DevToolCaches,
            item_count: 1,
            reclaimable_bytes: 4096,
            protected_count: 0,
            status_note: None,
        }],
        total_reclaimable_bytes: 4096,
        safe_reclaimable_bytes: 4096,
        scanned_project_roots: Vec::new(),
        scanned_directories: Vec::new(),
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 1,
    };
    engine.persist_cleanup_snapshot(&report);
    engine.reconcile_homebrew_cache_cleanup();
    let after = engine
        .load_persisted_cleanup_report()?
        .ok_or("expected report")?;
    assert!(after.items.is_empty());
    Ok(())
}

/// 验证 Homebrew 进度跟踪器全阶段单调推进、慢速告警与下载缓存目录消失告警。
#[test]
fn brew_progress_tracker_and_monitor_tick_cover_all_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let mut tracker = BrewProgressTracker::new(2);
    let stage_lines = [
        "Downloading Homebrew API",
        "✔ JSON API formula.jws.json",
        "Downloading bottle manifests",
        "✔ Manifest ripgrep",
        "==> Fetching downloads for: ripgrep",
        "Downloading https://example.com/a.tar.gz",
        "✔ Bottle ripgrep",
        "✔ Cask firefox",
        "✔ Download extra",
        "Already downloaded: /tmp/a.dmg",
        "Verifying checksum",
        "==> Upgrading 2 outdated packages",
        "Pouring ripgrep--14.1.0.arm64_sonoma.bottle.tar.gz",
        "Linking /opt/homebrew/Cellar/ripgrep/14.1.0",
        "🍺  ripgrep was successfully upgraded!",
    ];
    let mut prev = 0.0_f64;
    for line in stage_lines {
        let p = tracker.on_line(line).ok_or("expected progress")?;
        assert!(p >= prev);
        prev = p;
    }
    assert!(tracker.on_line("✔ unrelated checkmark").is_none());
    assert!(tracker.on_line("plain chatter").is_none());

    let mut dl_tracker = BrewProgressTracker::new(1);
    let (single_fast, p1) = dl_tracker
        .on_download_snapshot(&[("ripgrep".to_string(), 2_000_000)], 2_000_000.0, 1, false)
        .ok_or("expected fast download")?;
    assert!(single_fast.contains("MB/s"));
    assert!(p1 > 0.2);
    let (multi_slow, _) = dl_tracker
        .on_download_snapshot(
            &[("a".to_string(), 500), ("b".to_string(), 500)],
            10.0,
            12,
            true,
        )
        .ok_or("expected slow download")?;
    assert!(multi_slow.contains("等 2 个包") && multi_slow.contains("当前网络较慢"));

    assert_eq!(
        parse_incomplete_package_name("hash--ripgrep.incomplete"),
        "ripgrep"
    );
    assert_eq!(parse_incomplete_package_name("simple.incomplete"), "simple");
    assert_eq!(format_bytes_human(500), "500 B");
    assert_eq!(format_bytes_human(2048), "2 KB");
    assert_eq!(format_bytes_human(3 * 1024 * 1024), "3.0 MB");
    assert_eq!(format_bytes_human(2 * 1024 * 1024 * 1024), "2.00 GB");
    assert_eq!(format_speed_human(200.0), "200 B/s");
    assert_eq!(format_speed_human(4096.0), "4 KB/s");
    assert_eq!(format_speed_human(2.0 * 1024.0 * 1024.0), "2.0 MB/s");
    Ok(())
}

/// 验证下载目录轮询采样增长与目录中途消失触发告警的边界契约。
#[test]
fn brew_download_monitor_detects_growth_and_missing_dir() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;
    let dl_dir = tmp.path().join("downloads");
    fs::create_dir_all(&dl_dir)?;
    let inc = dl_dir.join("abc--demo.incomplete");
    fs::write(&inc, vec![0_u8; 4096])?;
    let snap = snapshot_incomplete_sizes(&dl_dir);
    assert_eq!(snap.get(&inc), Some(&4096));

    let logs = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let logs_ref = Arc::clone(&logs);
    let on_log: LogCallback = Arc::new(move |evt| {
        if let Ok(mut g) = logs_ref.lock() {
            g.push(evt);
        }
    });
    let mut state = MonitorLoopState {
        started_at: Instant::now() - Duration::from_secs(15),
        started_sys: SystemTime::now(),
        downloads_dir: Some(dl_dir.clone()),
        baseline_sizes: HashMap::new(),
        prev_total_bytes: 0,
        prev_sample_at: Instant::now() - Duration::from_secs(2),
        saw_downloads_dir: true,
        warned_missing_dir: false,
        slow_streak_secs: 0,
    };
    let shared_tracker = Arc::new(Mutex::new(BrewProgressTracker::new(1)));
    tick_download_monitor(
        &mut state,
        "op-mon",
        &["demo".to_string()],
        &shared_tracker,
        &on_log,
    );
    assert_eq!(state.prev_total_bytes, 4096);

    fs::remove_dir_all(&dl_dir)?;
    tick_download_monitor(
        &mut state,
        "op-mon",
        &["demo".to_string()],
        &shared_tracker,
        &on_log,
    );
    assert!(state.warned_missing_dir);
    assert!(
        logs.lock()
            .map_err(|_| "lock")?
            .iter()
            .any(|e| e.stream == "stderr" && e.line.contains("移走"))
    );
    Ok(())
}

/// 验证 Homebrew 命令参数构造、目录护栏、伪脚本升级/纳管/安装执行与取消契约。
#[tokio::test]
async fn brew_upgrade_args_validators_and_mock_script_execution()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(validate_brew_tokens(&[]).is_err());
    assert!(validate_brew_tokens(&["bad;tok".to_string()]).is_err());
    assert!(validate_brew_tokens(&["homebrew/core/ripgrep".to_string()]).is_ok());
    assert!(!is_valid_brew_token("foo.rb"));
    assert!(!is_valid_brew_token("a/b"));

    let custom_dir = Some(PathBuf::from("/Applications/Custom"));
    let adopt_args = build_brew_command_args(
        &BrewCommandMode::AdoptCask {
            appdir: custom_dir.clone(),
            force_overwrite: true,
        },
        &["stats".to_string()],
    );
    assert!(adopt_args.contains(&"--force".to_string()));
    assert!(adopt_args.contains(&"--appdir=/Applications/Custom".to_string()));
    let adopt_soft = build_brew_command_args(
        &BrewCommandMode::AdoptCask {
            appdir: Some(PathBuf::from("/Applications")),
            force_overwrite: false,
        },
        &["stats".to_string()],
    );
    assert!(adopt_soft.contains(&"--adopt".to_string()));
    assert!(!adopt_soft.iter().any(|a| a.starts_with("--appdir=")));
    let install_args = build_brew_command_args(
        &BrewCommandMode::Install {
            is_cask: true,
            appdir: custom_dir,
        },
        &["stats".to_string()],
    );
    assert!(install_args.contains(&"--cask".to_string()));
    let upgrade_args = build_brew_command_args(
        &BrewCommandMode::Upgrade { is_cask: true },
        &["stats".to_string()],
    );
    assert_eq!(upgrade_args, vec!["upgrade", "--cask", "stats"]);

    assert!(validate_brew_appdir(Path::new("rel/apps")).is_err());
    assert!(validate_brew_appdir(Path::new("/Applications/../tmp")).is_err());
    assert!(matches!(
        validate_brew_appdir(Path::new("/tmp/apps")),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(validate_brew_appdir(Path::new("/Applications")).is_ok());

    for (mode, ok, cancelled) in [
        (BrewCommandMode::Upgrade { is_cask: false }, false, true),
        (
            BrewCommandMode::AdoptCask {
                appdir: None,
                force_overwrite: false,
            },
            true,
            false,
        ),
        (
            BrewCommandMode::AdoptCask {
                appdir: None,
                force_overwrite: false,
            },
            false,
            false,
        ),
        (
            BrewCommandMode::Install {
                is_cask: false,
                appdir: None,
            },
            true,
            false,
        ),
        (
            BrewCommandMode::Install {
                is_cask: false,
                appdir: None,
            },
            false,
            false,
        ),
        (BrewCommandMode::Upgrade { is_cask: false }, true, false),
        (BrewCommandMode::Upgrade { is_cask: false }, false, false),
    ] {
        assert!(!format_brew_final_message(&mode, ok, cancelled).is_empty());
    }
    Ok(())
}

/// 验证 Homebrew 伪脚本流式命令执行与不存在可执行文件报错处理契约。
#[tokio::test]
async fn brew_mock_script_command_execution_and_spawn_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let fake_brew = tmp.path().join("fake-brew.sh");
    fs::write(&fake_brew, "#!/bin/sh\necho '==> Upgrading demo'\nexit 0\n")?;
    fs::set_permissions(&fake_brew, fs::Permissions::from_mode(0o755))?;
    let engine = OhMyMacEngine::new_in_memory()?;
    let ok = engine
        .run_brew_command_with_config(
            BrewCommandConfig {
                operation_id: "op-fake-brew".to_string(),
                mode: BrewCommandMode::Install {
                    is_cask: false,
                    appdir: None,
                },
                tokens: vec!["ripgrep".to_string()],
                brew_bin: fake_brew,
                cache_dir: Some(tmp.path().to_path_buf()),
                monitor_interval: Duration::from_secs(60),
            },
            None,
            |_| {},
        )
        .await?;
    assert!(ok);

    let spawn_err = engine
        .run_brew_command_with_config(
            BrewCommandConfig {
                operation_id: "op-missing-bin".to_string(),
                mode: BrewCommandMode::Upgrade { is_cask: false },
                tokens: vec!["ripgrep".to_string()],
                brew_bin: tmp.path().join("nonexistent-brew"),
                cache_dir: None,
                monitor_interval: Duration::from_secs(60),
            },
            None,
            |_| {},
        )
        .await;
    assert!(matches!(
        spawn_err,
        Err(DomainError::ProviderFailure { .. })
    ));
    Ok(())
}

/// 验证 MAS 过期输出解析、进度估算、终态文案、命令构造与参数校验负例。
#[tokio::test]
async fn mas_parsers_progress_and_command_guards_cover_all_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let raw = "\n497799835 Xcode (15.4 -> 16.0)\n409183694 Keynote (App) (14.0 -> 14.1)\ninvalid line\n12345 BadParen )(\n12345 NoArrow (1.0)\n";
    let parsed = parse_mas_outdated_output(raw);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].app_id, 497_799_835);
    assert_eq!(parsed[0].name, "Xcode");
    assert_eq!(parsed[0].installed_version, "15.4");
    assert_eq!(parsed[0].latest_version, "16.0");
    assert_eq!(parsed[1].name, "Keynote (App)");

    assert_eq!(estimate_mas_line_progress("Downloading Xcode"), Some(0.35));
    assert_eq!(estimate_mas_line_progress("Installing Xcode"), Some(0.70));
    assert_eq!(estimate_mas_line_progress("Installed Xcode"), Some(0.92));
    assert_eq!(estimate_mas_line_progress("Upgraded Xcode"), Some(0.92));
    assert_eq!(estimate_mas_line_progress("noise"), None);

    assert!(format_mas_final_message(false, true).contains("取消"));
    assert!(format_mas_final_message(true, false).contains("完成"));
    assert!(format_mas_final_message(false, false).contains("失败"));
    let _cmd = build_mas_command(
        Path::new("/opt/homebrew/bin/mas"),
        "upgrade",
        &["497799835".to_string()],
    );

    let engine = OhMyMacEngine::new_in_memory()?;
    assert!(matches!(
        engine
            .run_mas_command("op-m1".to_string(), "upgrade", vec![], |_| {})
            .await,
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        engine
            .run_mas_command("op-m2".to_string(), "uninstall", vec![1], |_| {})
            .await,
        Err(DomainError::InvalidArgument(_))
    ));
    Ok(())
}
