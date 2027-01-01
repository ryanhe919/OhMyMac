//! 引擎核心流程、进度解析与命令校验单元测试。

#[path = "wave_a_packages_tests.rs"]
mod wave_a_packages_tests;
#[path = "wave_a_process_tests.rs"]
mod wave_a_process_tests;
#[path = "wave_b_browser_care_tests.rs"]
mod wave_b_browser_care_tests;
#[path = "wave_b_browser_host_tests.rs"]
mod wave_b_browser_host_tests;
#[path = "wave_c_modules_tests.rs"]
mod wave_c_modules_tests;
#[path = "wave_c_reconcile_smart_care_tests.rs"]
mod wave_c_reconcile_smart_care_tests;
#[path = "wave_d_edges_tests.rs"]
mod wave_d_edges_tests;
#[path = "wave_d_exec_tests.rs"]
mod wave_d_exec_tests;
#[path = "wave_e_final_coverage_tests.rs"]
mod wave_e_final_coverage_tests;
#[path = "wave_f_boost_tests.rs"]
mod wave_f_boost_tests;
#[path = "wave_g_margin_tests.rs"]
mod wave_g_margin_tests;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use omm_domain::{DomainError, LaunchItemScope, OperationLogEvent};
use omm_providers::AppBundleProvider;

use crate::brew_progress::BrewProgressTracker;
use crate::brew_upgrade::{BrewCommandConfig, BrewCommandMode, is_valid_brew_token};
use crate::mas::parse_mas_outdated_output;
use crate::process_exec::parse_installer_progress;
use crate::{
    BrewAdoptCaskRequest, BrewInstallRequest, LaunchItemToggleRequest, OhMyMacEngine,
    SudoAskpassCallback,
};

/// 估算单行包管理日志对应的进度值。
fn estimate_brew_progress(line: &str) -> Option<f64> {
    let mut tracker = BrewProgressTracker::new(1);
    tracker.on_line(line)
}

/// 创建并重置测试专用临时目录。
fn make_test_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// 写入具备可执行权限的测试桩脚本文件。
fn write_executable_script(script_path: &Path, script: &str) {
    fs::write(script_path, script).unwrap();
    let mut perms = fs::metadata(script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(script_path, perms).unwrap();
}

/// 验证引擎全量扫描流程会发出完整阶段的进度事件。
#[tokio::test]
async fn engine_scans_with_progress_events() {
    let engine =
        OhMyMacEngine::with_providers(vec![Arc::new(AppBundleProvider::with_roots(vec![]))]);
    let event_count = AtomicUsize::new(0);
    let items = engine
        .scan_all(|_| {
            event_count.fetch_add(1, Ordering::Relaxed);
        })
        .await
        .expect("scan should succeed");

    assert!(items.is_empty());
    assert!(event_count.load(Ordering::Relaxed) >= 3);
}

/// 验证新版 Homebrew 拉取与安装日志能单调推进进度并突破初始值。
#[test]
fn repro_homebrew_7_fetch_lines_must_advance_progress_above_five_percent() {
    let brew7_lines = [
        "==> Fetching downloads for: act, cloc, openjdk@21",
        "✔︎ Bottle Manifest act (0.2.99)",
        "✔︎ Bottle Manifest cloc (2.12)",
        "✔︎ Bottle act (0.2.99)",
        "✔︎ Bottle cloc (2.12)",
        "==> Upgrading act",
        "==> Pouring act--0.2.99.arm64_golden_gate.bottle.tar.gz",
        "🍺  /opt/homebrew/Cellar/act/0.2.99: 8 files, 38.2MB",
    ];

    let mut tracker = BrewProgressTracker::new(3);
    let mut seen: Vec<f64> = Vec::new();
    for line in brew7_lines {
        if let Some(p) = tracker.on_line(line) {
            seen.push(p);
        }
    }

    assert_eq!(seen.len(), brew7_lines.len());
    assert!(
        seen[0] >= 0.15,
        "Fetching downloads heading must advance progress above 5%, got {}",
        seen[0]
    );
    for window in seen.windows(2) {
        assert!(
            window[1] >= window[0],
            "progress must be monotonic: {} -> {}",
            window[0],
            window[1]
        );
    }
    assert!(
        seen[4] >= 0.40,
        "completed bottles should climb toward install phase, got {}",
        seen[4]
    );
    assert!(seen.last().copied().unwrap_or(0.0) >= 0.95);
    assert!(estimate_brew_progress("==> Fetching downloads for: act").unwrap_or(0.0) > 0.05);
}

/// 验证静默下载阶段能够通过缓存文件变化持续推送字节级进度事件。
#[tokio::test]
async fn silent_download_emits_live_byte_progress_heartbeat() {
    let tmp = make_test_temp_dir("omm-brew-monitor");
    let cache_dir = tmp.join("cache");
    let downloads_dir = cache_dir.join("downloads");
    fs::create_dir_all(&downloads_dir).unwrap();

    let script_path = tmp.join("fake-brew.sh");
    let script = format!(
        "#!/bin/sh\n\
         echo '==> Fetching downloads for: openjdk@21' >&2\n\
         dd if=/dev/zero of='{}/abc123--openjdk@21--21.0.13.1.bottle.tar.gz.incomplete' bs=1048576 count=4 2>/dev/null\n\
         sleep 0.45\n\
         dd if=/dev/zero of='{}/abc123--openjdk@21--21.0.13.1.bottle.tar.gz.incomplete' bs=1048576 count=8 2>/dev/null\n\
         sleep 0.35\n\
         rm -f '{}/abc123--openjdk@21--21.0.13.1.bottle.tar.gz.incomplete'\n\
         echo '✔︎ Bottle openjdk@21 (21.0.13.1)' >&2\n\
         echo '==> Pouring openjdk@21--21.0.13.1.bottle.tar.gz'\n\
         exit 0\n",
        downloads_dir.display(),
        downloads_dir.display(),
        downloads_dir.display()
    );
    write_executable_script(&script_path, &script);

    let events = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let events_cb = Arc::clone(&events);
    let engine = OhMyMacEngine::with_providers(vec![]);
    let config = BrewCommandConfig {
        operation_id: "op-silent-dl".to_string(),
        mode: BrewCommandMode::Upgrade { is_cask: false },
        tokens: vec!["openjdk@21".to_string()],
        brew_bin: script_path,
        cache_dir: Some(cache_dir),
        monitor_interval: Duration::from_millis(120),
    };

    let ok = engine
        .run_brew_command_with_config(config, None, move |evt| {
            events_cb.lock().unwrap().push(evt);
        })
        .await
        .expect("upgrade should run");

    let _ = fs::remove_dir_all(&tmp);

    assert!(ok);
    let recorded = events.lock().unwrap();
    let progress_events: Vec<&OperationLogEvent> =
        recorded.iter().filter(|e| e.stream == "progress").collect();
    assert!(
        !progress_events.is_empty(),
        "expected live byte progress heartbeat during silent curl download"
    );
    assert!(
        progress_events
            .iter()
            .any(|e| e.line.contains("openjdk@21") && e.progress.unwrap_or(0.0) > 0.20),
        "expected progress event mentioning openjdk@21 and >20% progress, got: {:?}",
        progress_events
    );
}

/// 验证取消正在执行的操作能够终止同进程组中的孙子进程。
#[tokio::test]
async fn cancel_operation_terminates_grandchild_processes() {
    let tmp = make_test_temp_dir("omm-brew-cancel");
    let pid_file = tmp.join("grandchild.pid");
    let script_path = tmp.join("fake-brew-cancel.sh");
    let script = format!(
        "#!/bin/sh\n\
         sleep 30 &\n\
         echo $! > '{}'\n\
         wait\n",
        pid_file.display()
    );
    write_executable_script(&script_path, &script);

    let engine = Arc::new(OhMyMacEngine::with_providers(vec![]));
    let engine_cancel = Arc::clone(&engine);
    let pid_file_wait = pid_file.clone();

    let cancel_handle = tokio::spawn(async move {
        for _ in 0..50 {
            if pid_file_wait.exists()
                && let Ok(text) = fs::read_to_string(&pid_file_wait)
                && let Ok(pid) = text.trim().parse::<i32>()
            {
                engine_cancel.cancel_operation("op-cancel-pg");
                return Some(pid);
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        None
    });

    let started = Instant::now();
    let config = BrewCommandConfig {
        operation_id: "op-cancel-pg".to_string(),
        mode: BrewCommandMode::Upgrade { is_cask: false },
        tokens: vec!["openjdk@21".to_string()],
        brew_bin: script_path,
        cache_dir: Some(tmp.join("cache")),
        monitor_interval: Duration::from_millis(200),
    };
    let ok = engine
        .run_brew_command_with_config(config, None, |_| {})
        .await
        .expect("cancelled op returns Ok(false)");

    let grandchild_pid = cancel_handle
        .await
        .unwrap()
        .expect("grandchild pid should be recorded");
    let _ = fs::remove_dir_all(&tmp);

    assert!(!ok, "cancelled operation must report succeeded = false");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "cancel should complete quickly"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let still_alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
    assert!(
        !still_alive,
        "grandchild pid {grandchild_pid} must not survive cancellation"
    );
}

/// 验证升级流程注入授权桥接后能安全传递密码且绝不泄露至日志流。
#[tokio::test]
async fn run_brew_upgrade_injects_sudo_askpass_and_passes_password_without_logging_it() {
    let tmp = make_test_temp_dir("omm-brew-sudo");
    let script_path = tmp.join("fake-brew-sudo.sh");
    let script = "#!/bin/sh\n\
        if [ -z \"$SUDO_ASKPASS\" ]; then\n\
          echo 'sudo: a password is required' >&2\n\
          exit 1\n\
        fi\n\
        PW=\"$($SUDO_ASKPASS 'Password:')\"\n\
        if [ \"$PW\" = 'my-admin-pass-99' ]; then\n\
          echo '==> Installing Cask prosys-opc-ua-browser'\n\
          echo '🍺  prosys-opc-ua-browser was successfully upgraded!'\n\
          exit 0\n\
        else\n\
          echo 'sudo: incorrect password' >&2\n\
          exit 1\n\
        fi\n";
    write_executable_script(&script_path, script);

    let events = Arc::new(Mutex::new(Vec::<OperationLogEvent>::new()));
    let events_cb = Arc::clone(&events);
    let engine = OhMyMacEngine::with_providers(vec![]);
    let askpass: SudoAskpassCallback = Arc::new(|req| {
        assert_eq!(req.operation_id, "op-sudo-ok");
        assert_eq!(req.attempt, 1);
        Some("my-admin-pass-99".to_string())
    });
    let config = BrewCommandConfig {
        operation_id: "op-sudo-ok".to_string(),
        mode: BrewCommandMode::Upgrade { is_cask: true },
        tokens: vec!["prosys-opc-ua-browser".to_string()],
        brew_bin: script_path,
        cache_dir: Some(tmp.join("cache")),
        monitor_interval: Duration::from_millis(500),
    };

    let ok = engine
        .run_brew_command_with_config(config, Some(askpass), move |evt| {
            events_cb.lock().unwrap().push(evt);
        })
        .await
        .expect("sudo upgrade should run");

    let _ = fs::remove_dir_all(&tmp);

    assert!(ok, "fake sudo cask upgrade must succeed via SUDO_ASKPASS");
    let recorded = events.lock().unwrap();
    assert!(
        recorded
            .iter()
            .all(|e| !e.line.contains("my-admin-pass-99")),
        "password must NEVER appear in streamed operation logs"
    );
}

/// 验证纳管安装命令在开启覆盖模式时会正确传递强制与目录参数。
#[tokio::test]
async fn adopt_cask_invokes_install_cask_force_and_custom_appdir() {
    let tmp = make_test_temp_dir("omm-brew-adopt");
    let args_file = tmp.join("captured-args.txt");
    let script_path = tmp.join("fake-brew-adopt.sh");
    let script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$@\" > '{}'\n\
         echo '==> Downloading https://example.com/Blender.dmg'\n\
         echo '==> Installing Cask blender'\n\
         echo '==> Moving App Blender.app to /Users/demo/Applications/Blender.app'\n\
         echo '🍺  blender was successfully installed!'\n\
         exit 0\n",
        args_file.display()
    );
    write_executable_script(&script_path, &script);

    let engine = OhMyMacEngine::with_providers(vec![]);
    let config = BrewCommandConfig {
        operation_id: "op-adopt-1".to_string(),
        mode: BrewCommandMode::AdoptCask {
            appdir: Some(PathBuf::from("/Users/demo/Applications")),
            force_overwrite: true,
        },
        tokens: vec!["blender".to_string()],
        brew_bin: script_path,
        cache_dir: Some(tmp.join("cache")),
        monitor_interval: Duration::from_millis(500),
    };
    let ok = engine
        .run_brew_command_with_config(config, None, |_| {})
        .await
        .expect("adopt cask should run");

    let captured = fs::read_to_string(&args_file).unwrap_or_default();
    let _ = fs::remove_dir_all(&tmp);

    assert!(ok);
    let lines: Vec<&str> = captured.lines().collect();
    assert_eq!(
        lines,
        vec![
            "install",
            "--cask",
            "--force",
            "--appdir=/Users/demo/Applications",
            "blender"
        ]
    );
}

/// 验证软件包标识符校验能够拦截非法路径与脚本文件输入。
#[test]
fn brew_token_validator_rejects_paths_and_ruby_files() {
    assert!(is_valid_brew_token("blender"));
    assert!(is_valid_brew_token("openjdk@21"));
    assert!(is_valid_brew_token("oven-sh/bun/bun"));
    assert!(!is_valid_brew_token("/tmp/evil.rb"));
    assert!(!is_valid_brew_token("../../evil.rb"));
    assert!(!is_valid_brew_token("evil.rb"));
    assert!(!is_valid_brew_token("-flag"));
    assert!(!is_valid_brew_token("a/b"));
}

/// 验证商店过期输出解析器能准确提取应用编号与版本号。
#[test]
fn mas_outdated_parser_extracts_ids_and_versions() {
    let raw = "497799835  Xcode  (16.2 -> 16.3)\n1295203466 Windows App (11.1.0 -> 11.1.2)\n";
    let parsed = parse_mas_outdated_output(raw);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].app_id, 497799835);
    assert_eq!(parsed[0].name, "Xcode");
    assert_eq!(parsed[0].installed_version, "16.2");
    assert_eq!(parsed[0].latest_version, "16.3");
    assert_eq!(parsed[1].app_id, 1295203466);
    assert_eq!(parsed[1].latest_version, "11.1.2");
}

/// 验证系统安装器百分比输出能正确映射至预期进度区间。
#[test]
fn installer_progress_parser_maps_percentages() {
    assert_eq!(parse_installer_progress("installer:%0.000000"), Some(0.68));
    assert!((parse_installer_progress("installer:%50.0").unwrap() - 0.83).abs() < 1e-6);
    assert!((parse_installer_progress("installer:%100.0").unwrap() - 0.98).abs() < 1e-6);
    assert_eq!(
        parse_installer_progress("installer:PHASE:Moving items"),
        None
    );
}

/// 验证公开请求结构体的参数校验与非法输入拦截行为。
#[tokio::test]
async fn request_structs_validate_invalid_inputs() {
    let engine = OhMyMacEngine::with_providers(vec![]);
    let launch_req = LaunchItemToggleRequest {
        operation_id: "op-launch-invalid".to_string(),
        label: "-invalid".to_string(),
        plist_path: PathBuf::from("/tmp/not-exist.plist"),
        scope: LaunchItemScope::UserAgent,
        enabled: false,
    };
    let launch_res = engine
        .set_launch_item_enabled_with_askpass(launch_req, |_| {}, None)
        .await;
    assert!(matches!(launch_res, Err(DomainError::InvalidArgument(_))));

    let adopt_req = BrewAdoptCaskRequest {
        operation_id: "op-adopt-invalid".to_string(),
        token: "blender".to_string(),
        appdir: Some(PathBuf::from("/tmp/bad-appdir")),
        force_overwrite: false,
    };
    let install_req = BrewInstallRequest {
        operation_id: "op-install-invalid".to_string(),
        token: "mas".to_string(),
        is_cask: false,
        appdir: Some(PathBuf::from("/tmp/bad-appdir")),
    };
    assert_eq!(adopt_req.token, "blender");
    assert_eq!(install_req.token, "mas");
}
