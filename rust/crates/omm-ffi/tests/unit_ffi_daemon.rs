//! 验证 UniFFI 核心句柄暴露的后台健康告警、废纸篓卸载残留联动与只读定时计划任务完整桥接链路。

use std::error::Error;
use std::fs;

use omm_ffi::{
    FfiHealthAlertConfig, FfiHealthAlertEvaluationInput, FfiHealthAlertKind, FfiHungAppCandidate,
    FfiScheduleFrequency, FfiScheduledTaskKind, OhMyMacCoreHandle,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证健康告警配置读写、多维阈值评估、持续内存压力计数、冷却防骚扰与确认告警的 FFI 链路。
#[test]
fn unit_ffi_daemon_alerts_and_cooldown() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let default_cfg = handle.get_health_alert_config()?;
    assert!(default_cfg.enabled);
    assert_eq!(default_cfg.cooldown_minutes, 60);

    let saved_cfg = handle.save_health_alert_config(FfiHealthAlertConfig {
        enabled: true,
        low_disk_free_percent_threshold: 10,
        low_disk_free_gb_threshold: 15,
        trash_overflow_gb_threshold: 5,
        memory_pressure_percent_threshold: 85,
        memory_pressure_sustained_samples: 2,
        hung_app_alerts_enabled: true,
        malware_alerts_enabled: true,
        trash_app_watcher_enabled: true,
        cooldown_minutes: 15,
    })?;
    assert_eq!(saved_cfg.cooldown_minutes, 15);
    assert_eq!(saved_cfg.memory_pressure_sustained_samples, 2);

    let eval_input = FfiHealthAlertEvaluationInput {
        startup_disk_total_bytes: 500_000_000_000,
        startup_disk_free_bytes: 10_000_000_000,
        trash_total_bytes: 7_000_000_000,
        memory_used_percent: 90,
        hung_apps: vec![FfiHungAppCandidate {
            pid: 9001,
            name: "StuckApp".to_string(),
            bundle_id: Some("com.ffi.stuck".to_string()),
        }],
        active_malware_alert_count: 1,
        now_epoch_secs: 1_770_400_000,
    };
    let outcome1 = handle.evaluate_health_alerts(eval_input.clone())?;
    assert_eq!(outcome1.triggered_alerts.len(), 4);
    assert_eq!(outcome1.consecutive_memory_pressure_samples, 1);

    let mut second_input = eval_input;
    second_input.now_epoch_secs = 1_770_400_030;
    let outcome2 = handle.evaluate_health_alerts(second_input)?;
    assert_eq!(outcome2.consecutive_memory_pressure_samples, 2);
    assert_eq!(outcome2.suppressed_by_cooldown_count, 4);
    assert_eq!(outcome2.triggered_alerts.len(), 1);
    assert_eq!(
        outcome2.triggered_alerts[0].kind,
        FfiHealthAlertKind::SustainedMemoryPressure
    );

    let alert_id = outcome1.triggered_alerts[0].id.clone();
    assert!(handle.acknowledge_health_alert(alert_id)?);
    Ok(())
}

/// 验证废纸篓应用残留检测、监听启停以及严格只读定时计划任务规则与执行的 FFI 链路。
#[tokio::test]
async fn unit_ffi_daemon_trash_offer_and_read_only_scheduler() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches/com.ffi.trashed");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&caches)?;
    fs::write(caches.join("cache.bin"), vec![0x77u8; 1024])?;
    let app = trash.join("FfiTrashed.app");
    fs::create_dir_all(app.join("Contents"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.ffi.trashed</string>
<key>CFBundleName</key><string>FfiTrashed</string>
</dict></plist>"#,
    )?;

    let maybe_offer = handle.inspect_trashed_app_now(
        app.to_string_lossy().to_string(),
        Some(home.to_string_lossy().to_string()),
    )?;
    let Some(offer) = maybe_offer else {
        return Err("expected trash leftover offer from FFI".into());
    };
    assert_eq!(offer.app_name, "FfiTrashed");
    assert_eq!(offer.leftover_paths.len(), 1);
    assert!(handle.dismiss_trash_app_leftover_offer(offer.id)?);
    assert!(handle.list_trash_app_leftover_offers(true)?.is_empty());

    let watcher_started = handle.start_trash_app_watcher(None, None)?;
    assert!(watcher_started.is_running);
    let watcher_stopped = handle.stop_trash_app_watcher()?;
    assert!(!watcher_stopped.is_running);

    let rules = handle.list_scheduled_task_rules()?;
    assert_eq!(rules.len(), 2);
    let mut tampered = rules[0].clone();
    tampered.enabled = true;
    tampered.frequency = FfiScheduleFrequency::Daily;
    tampered.read_only_enforced = false;
    let saved_rule = handle.save_scheduled_task_rule(tampered)?;
    assert!(saved_rule.read_only_enforced);

    let smart_run = handle
        .execute_scheduled_task(FfiScheduledTaskKind::SmartCareSilentScan, 1_770_400_500)
        .await?;
    assert_eq!(smart_run.files_deleted_count, 0);
    assert_eq!(smart_run.status, "succeeded");

    let rule_run = handle
        .execute_scheduled_task(FfiScheduledTaskKind::MalwareRuleDbCheck, 1_770_400_600)
        .await?;
    assert_eq!(rule_run.files_deleted_count, 0);
    assert_eq!(rule_run.status, "succeeded");

    let runs = handle.list_scheduled_task_runs(10)?;
    assert_eq!(runs.len(), 2);
    assert!(runs.iter().all(|r| r.files_deleted_count == 0));
    Ok(())
}
