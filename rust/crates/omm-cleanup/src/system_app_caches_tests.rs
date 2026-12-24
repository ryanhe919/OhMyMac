//! 全量用户缓存、系统缓存与用户及系统日志扫描规则的单元测试。

use std::error::Error;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::time::{Duration, SystemTime};

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

/// 将指定测试文件的最后修改时间回拨给定天数。
fn backdate_days(path: &Path, days: u64) -> TestResult {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_modified(target)?;
    Ok(())
}

/// 验证用户缓存泛化扫描排除苹果系统前缀、自身缓存、专项重复项并保护运行中应用。
#[test]
fn generalized_user_caches_excludes_apple_self_curated_and_protects_running_apps() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let caches = home.join("Library/Caches");

    let chrome = caches.join("Google/Chrome");
    let third_party_idle = caches.join("com.example.idletool");
    let third_party_running = caches.join("com.example.activeapp");
    let apple_cache = caches.join("com.apple.Safari");
    let cloudkit = caches.join("CloudKit");
    let self_cache = caches.join("dev.ohmymac.desktop");
    fs::create_dir_all(&chrome)?;
    fs::create_dir_all(&third_party_idle)?;
    fs::create_dir_all(&third_party_running)?;
    fs::create_dir_all(&apple_cache)?;
    fs::create_dir_all(&cloudkit)?;
    fs::create_dir_all(&self_cache)?;

    fs::write(chrome.join("c.bin"), vec![1u8; 8192])?;
    fs::write(third_party_idle.join("i.bin"), vec![2u8; 8192])?;
    fs::write(third_party_running.join("r.bin"), vec![3u8; 8192])?;
    fs::write(apple_cache.join("a.bin"), vec![4u8; 8192])?;
    fs::write(cloudkit.join("k.bin"), vec![5u8; 8192])?;
    fs::write(self_cache.join("s.bin"), vec![6u8; 8192])?;
    symlink(&third_party_idle, caches.join("com.example.link"))?;

    let active_guard = ActiveUsageSnapshot::default().with_running_apps(vec![(
        Some("com.example.activeapp".to_string()),
        "ActiveApp".to_string(),
    )]);

    let cfg = CleanupConfig::default_macos();
    let items = scan_system_and_app_caches_with_context(
        &home,
        None,
        &cfg,
        &active_guard,
        SystemCacheThresholds::uniform(1024),
    );

    assert!(items.iter().any(|i| i.id == "syscache:chrome_cache"));
    assert!(!items.iter().any(|i| i.id == "syscache:user:Google"));
    assert!(!items.iter().any(|i| i.target_path.contains("com.apple.")));
    assert!(!items.iter().any(|i| i.target_path.contains("CloudKit")));
    assert!(!items.iter().any(|i| i.target_path.contains("dev.ohmymac")));
    assert!(
        !items
            .iter()
            .any(|i| i.target_path.contains("com.example.link"))
    );

    let idle_item = items
        .iter()
        .find(|i| i.id == "syscache:user:com.example.idletool")
        .ok_or("missing idle third-party cache")?;
    assert_eq!(idle_item.risk, CleanupRiskLevel::Safe);
    assert_eq!(idle_item.action, CleanupActionKind::MoveToTrash);
    assert!(idle_item.recommended_selected);

    let running_item = items
        .iter()
        .find(|i| i.id == "syscache:user:com.example.activeapp")
        .ok_or("missing running app cache protection item")?;
    assert_eq!(running_item.risk, CleanupRiskLevel::Protected);
    assert_eq!(running_item.action, CleanupActionKind::AdvisoryOnly);
    assert!(!running_item.recommended_selected);
    assert!(running_item.protection_reason.is_some());
    Ok(())
}

/// 在合成目录树中准备用户日志、系统缓存与只读系统日志测试夹具。
fn prepare_system_cache_and_log_fixtures(
    home: &Path,
    sys_lib: &Path,
) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let user_logs = home.join("Library/Logs");
    let sys_caches = sys_lib.join("Caches");
    let sys_logs = sys_lib.join("Logs");
    fs::create_dir_all(&user_logs)?;
    fs::create_dir_all(&sys_caches)?;
    fs::create_dir_all(&sys_logs)?;

    fs::write(user_logs.join("RecentHeavy.log"), vec![1u8; 16_384])?;
    let aged_small_log = user_logs.join("OldIdle.log");
    fs::write(&aged_small_log, vec![2u8; 4_096])?;
    backdate_days(&aged_small_log, 45)?;
    fs::write(user_logs.join("TinyRecent.log"), vec![3u8; 512])?;

    let readonly_sys_cache = sys_caches.join("com.vendor.readonlycache");
    fs::create_dir_all(&readonly_sys_cache)?;
    fs::write(readonly_sys_cache.join("data.bin"), vec![4u8; 8_192])?;
    fs::set_permissions(&readonly_sys_cache, fs::Permissions::from_mode(0o555))?;

    let apple_sys_cache = sys_caches.join("com.apple.systemcache");
    fs::create_dir_all(&apple_sys_cache)?;
    fs::write(apple_sys_cache.join("sys.bin"), vec![5u8; 8_192])?;

    let readonly_sys_log = sys_logs.join("VendorDaemon.log");
    fs::write(&readonly_sys_log, vec![6u8; 16_384])?;
    fs::set_permissions(&readonly_sys_log, fs::Permissions::from_mode(0o444))?;

    let apple_diag_log = sys_logs.join("DiagnosticReports");
    fs::create_dir_all(&apple_diag_log)?;
    fs::write(apple_diag_log.join("core.ips"), vec![7u8; 16_384])?;
    Ok((readonly_sys_cache, readonly_sys_log))
}

/// 验证系统级缓存与日志的只读管理员权限标记以及用户日志按体积与过期天数双阈值筛选。
#[test]
fn scans_system_caches_and_dual_threshold_user_and_system_logs() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let sys_lib = root.join("SystemLibrary");
    let (readonly_sys_cache, readonly_sys_log) =
        prepare_system_cache_and_log_fixtures(&home, &sys_lib)?;

    let thresholds = SystemCacheThresholds {
        app_cache_min_bytes: 4_096,
        general_cache_min_bytes: 4_096,
        large_log_min_bytes: 12_000,
        aged_log_min_bytes: 2_048,
        aged_log_min_days: 30,
    };
    let cfg = CleanupConfig::default_macos();
    let items = scan_system_and_app_caches_with_context(
        &home,
        Some(&sys_lib),
        &cfg,
        &ActiveUsageSnapshot::default(),
        thresholds,
    );

    fs::set_permissions(&readonly_sys_cache, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&readonly_sys_log, fs::Permissions::from_mode(0o644))?;

    let recent_log_item = items
        .iter()
        .find(|i| i.id == "syscache:log:RecentHeavy.log")
        .ok_or("missing large recent user log")?;
    assert_eq!(recent_log_item.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!recent_log_item.recommended_selected);

    let aged_log_item = items
        .iter()
        .find(|i| i.id == "syscache:log:OldIdle.log")
        .ok_or("missing aged user log")?;
    assert_eq!(aged_log_item.risk, CleanupRiskLevel::Safe);
    assert!(aged_log_item.recommended_selected);

    assert!(!items.iter().any(|i| i.id == "syscache:log:TinyRecent.log"));
    assert!(
        !items
            .iter()
            .any(|i| i.target_path.contains("com.apple.systemcache"))
    );
    assert!(
        !items
            .iter()
            .any(|i| i.id == "syscache:syslog:DiagnosticReports")
    );

    let sys_cache_item = items
        .iter()
        .find(|i| i.id == "syscache:system:com.vendor.readonlycache")
        .ok_or("missing readonly system cache")?;
    assert_eq!(sys_cache_item.risk, CleanupRiskLevel::Protected);
    assert_eq!(sys_cache_item.action, CleanupActionKind::AdvisoryOnly);
    assert!(sys_cache_item.size_bytes > 0);
    assert!(sys_cache_item.protection_reason.is_some());

    let sys_log_item = items
        .iter()
        .find(|i| i.id == "syscache:syslog:VendorDaemon.log")
        .ok_or("missing readonly system log")?;
    assert_eq!(sys_log_item.risk, CleanupRiskLevel::Protected);
    assert_eq!(sys_log_item.action, CleanupActionKind::AdvisoryOnly);
    assert!(sys_log_item.size_bytes > 0);
    Ok(())
}

/// 验证外层陈旧但内含最新写入日志的目录与运行中应用日志不会被误标为安全默认清理。
#[test]
fn active_nested_log_dir_and_running_app_logs_are_not_auto_selected_safe() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let user_logs = home.join("Library/Logs");
    let user_caches = home.join("Library/Caches");
    fs::create_dir_all(&user_logs)?;
    fs::create_dir_all(user_caches.join("ColorSync"))?;
    fs::write(user_caches.join("ColorSync/profile.icc"), vec![1u8; 8_192])?;

    let active_old_dir = user_logs.join("ActiveAppLogs");
    fs::create_dir_all(&active_old_dir)?;
    let nested_log = active_old_dir.join("app.log");
    fs::write(&nested_log, vec![2u8; 16_384])?;
    let old_time = SystemTime::now() - Duration::from_secs(65 * 86_400);
    fs::File::open(&active_old_dir)?.set_modified(old_time)?;

    let small_active_dir = user_logs.join("SmallActiveAppLogs");
    fs::create_dir_all(&small_active_dir)?;
    fs::write(small_active_dir.join("live.log"), vec![3u8; 4_096])?;
    fs::File::open(&small_active_dir)?.set_modified(old_time)?;

    let running_app_log = user_logs.join("RunningWorker");
    fs::create_dir_all(&running_app_log)?;
    let running_file = running_app_log.join("worker.log");
    fs::write(&running_file, vec![4u8; 16_384])?;
    backdate_days(&running_file, 65)?;
    fs::File::open(&running_app_log)?.set_modified(old_time)?;

    let self_logs = user_logs.join("OhMyMac");
    fs::create_dir_all(&self_logs)?;
    fs::write(self_logs.join("app.log"), vec![5u8; 16_384])?;

    let active_guard =
        ActiveUsageSnapshot::default().with_running_apps(vec![(None, "RunningWorker".to_string())]);
    let thresholds = SystemCacheThresholds {
        app_cache_min_bytes: 4_096,
        general_cache_min_bytes: 4_096,
        large_log_min_bytes: 12_000,
        aged_log_min_bytes: 2_048,
        aged_log_min_days: 30,
    };
    let cfg = CleanupConfig::default_macos();
    let items =
        scan_system_and_app_caches_with_context(&home, None, &cfg, &active_guard, thresholds);

    assert!(!items.iter().any(|i| i.target_path.contains("ColorSync")));
    assert!(!items.iter().any(|i| i.id == "syscache:log:OhMyMac"));
    assert!(
        !items
            .iter()
            .any(|i| i.id == "syscache:log:SmallActiveAppLogs")
    );

    let active_dir_item = items
        .iter()
        .find(|i| i.id == "syscache:log:ActiveAppLogs")
        .ok_or("missing large active nested log dir")?;
    assert_eq!(active_dir_item.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!active_dir_item.recommended_selected);
    assert!(active_dir_item.inactive_days.unwrap_or(99) < 30);

    let running_log_item = items
        .iter()
        .find(|i| i.id == "syscache:log:RunningWorker")
        .ok_or("missing running app protected log")?;
    assert_eq!(running_log_item.risk, CleanupRiskLevel::Protected);
    assert_eq!(running_log_item.action, CleanupActionKind::AdvisoryOnly);
    assert!(!running_log_item.recommended_selected);
    Ok(())
}
