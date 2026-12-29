//! 验证后台健康告警阈值触发、持续内存压力计数重置、冷却防骚扰、定时任务到期与废纸篓监听联动。

use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use omm_domain::{
    BYTES_PER_DECIMAL_GB, HealthAlertConfig, HealthAlertEvaluationInput, HealthAlertKind,
    HealthAlertSeverity, HungAppCandidate, SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MONTH,
    SECS_PER_WEEK, ScheduleFrequency, ScheduledTaskKind,
};
use omm_engine::OhMyMacEngine;
use omm_storage::SqliteStorage;

type TestResult = Result<(), Box<dyn Error>>;

/// 构造默认健康无异常的宿主机评估采样输入，方便逐项注入单维异常。
fn healthy_input(now_epoch_secs: i64) -> HealthAlertEvaluationInput {
    HealthAlertEvaluationInput {
        startup_disk_total_bytes: 500 * BYTES_PER_DECIMAL_GB,
        startup_disk_free_bytes: 200 * BYTES_PER_DECIMAL_GB,
        trash_total_bytes: 100_000_000,
        memory_used_percent: 45,
        hung_apps: Vec::new(),
        active_malware_alert_count: 0,
        now_epoch_secs,
    }
}

/// 验证低磁盘比例/容量双阈值、废纸篓超限、无响应应用与实时恶意软件告警触发以及冷却抑制与过期重触发。
#[test]
fn unit_health_alerts_thresholds_and_cooldown_window() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let cfg = engine.save_health_alert_config(HealthAlertConfig {
        enabled: true,
        low_disk_free_percent_threshold: 10,
        low_disk_free_gb_threshold: 15,
        trash_overflow_gb_threshold: 5,
        memory_pressure_percent_threshold: 85,
        memory_pressure_sustained_samples: 3,
        hung_app_alerts_enabled: true,
        malware_alerts_enabled: true,
        trash_app_watcher_enabled: true,
        cooldown_minutes: 30,
    })?;
    assert_eq!(cfg.cooldown_minutes, 30);

    let t0 = 1_770_000_000;
    let mut input = healthy_input(t0);
    input.startup_disk_free_bytes = 12 * BYTES_PER_DECIMAL_GB;
    input.trash_total_bytes = 6 * BYTES_PER_DECIMAL_GB;
    input.hung_apps = vec![HungAppCandidate {
        pid: 4242,
        name: "FrozenEditor".to_string(),
        bundle_id: Some("com.example.frozen".to_string()),
    }];
    input.active_malware_alert_count = 2;

    let first = engine.evaluate_health_alerts(input.clone())?;
    assert_eq!(first.triggered_alerts.len(), 4);
    assert_eq!(first.suppressed_by_cooldown_count, 0);
    assert!(
        first
            .triggered_alerts
            .iter()
            .any(|a| a.kind == HealthAlertKind::LowDiskSpace)
    );
    assert!(
        first
            .triggered_alerts
            .iter()
            .any(|a| a.kind == HealthAlertKind::TrashOverflow)
    );
    assert!(
        first
            .triggered_alerts
            .iter()
            .any(|a| a.kind == HealthAlertKind::HungApplication
                && a.subject_key == "hung:4242:FrozenEditor")
    );
    assert!(
        first
            .triggered_alerts
            .iter()
            .any(|a| a.kind == HealthAlertKind::RealtimeMalwareThreat
                && a.severity == HealthAlertSeverity::Critical)
    );

    input.now_epoch_secs = t0 + 1_799;
    let suppressed = engine.evaluate_health_alerts(input.clone())?;
    assert!(suppressed.triggered_alerts.is_empty());
    assert_eq!(suppressed.suppressed_by_cooldown_count, 4);
    assert_eq!(engine.list_health_alerts(50, true)?.len(), 4);

    input.now_epoch_secs = t0 + 1_800;
    let retriggered = engine.evaluate_health_alerts(input)?;
    assert_eq!(retriggered.triggered_alerts.len(), 4);
    assert_eq!(retriggered.suppressed_by_cooldown_count, 0);

    let first_id = retriggered.triggered_alerts[0].id.clone();
    assert!(engine.acknowledge_health_alert(&first_id)?);
    let active = engine.list_health_alerts(50, true)?;
    assert!(active.iter().all(|a| a.id != first_id));
    Ok(())
}

/// 验证持续高内存压力须连续达到 3 次采样才触发，中间跌破阈值会清零计数重新累计。
#[test]
fn unit_sustained_memory_pressure_requires_consecutive_samples_and_resets() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let t0 = 1_770_100_000;

    let mut high = healthy_input(t0);
    high.memory_used_percent = 88;
    let s1 = engine.evaluate_health_alerts(high.clone())?;
    assert!(s1.triggered_alerts.is_empty());
    assert_eq!(s1.consecutive_memory_pressure_samples, 1);

    high.now_epoch_secs = t0 + 15;
    let s2 = engine.evaluate_health_alerts(high.clone())?;
    assert!(s2.triggered_alerts.is_empty());
    assert_eq!(s2.consecutive_memory_pressure_samples, 2);

    let mut normal = healthy_input(t0 + 30);
    normal.memory_used_percent = 60;
    let reset = engine.evaluate_health_alerts(normal)?;
    assert!(reset.triggered_alerts.is_empty());
    assert_eq!(reset.consecutive_memory_pressure_samples, 0);

    high.now_epoch_secs = t0 + 45;
    let r1 = engine.evaluate_health_alerts(high.clone())?;
    assert!(r1.triggered_alerts.is_empty());
    assert_eq!(r1.consecutive_memory_pressure_samples, 1);

    high.now_epoch_secs = t0 + 60;
    let r2 = engine.evaluate_health_alerts(high.clone())?;
    assert!(r2.triggered_alerts.is_empty());
    assert_eq!(r2.consecutive_memory_pressure_samples, 2);

    high.now_epoch_secs = t0 + 75;
    high.memory_used_percent = 94;
    let r3 = engine.evaluate_health_alerts(high)?;
    assert_eq!(r3.consecutive_memory_pressure_samples, 3);
    assert_eq!(r3.triggered_alerts.len(), 1);
    assert_eq!(
        r3.triggered_alerts[0].kind,
        HealthAlertKind::SustainedMemoryPressure
    );
    assert_eq!(
        r3.triggered_alerts[0].severity,
        HealthAlertSeverity::Critical
    );
    Ok(())
}

/// 验证日/周/月定时计划任务到期判定、运行状态落盘与跨文件数据库重启持久化一致性。
#[tokio::test]
async fn unit_scheduled_tasks_due_calculation_and_sqlite_v6_persistence() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db_path = fs::canonicalize(tmp.path())?.join("daemon_v6.db");
    let store = Arc::new(SqliteStorage::open(&db_path)?);
    let engine = OhMyMacEngine::with_storage(Vec::new(), store);

    let initial_rules = engine.list_scheduled_task_rules()?;
    assert_eq!(initial_rules.len(), 2);
    assert!(
        initial_rules
            .iter()
            .all(|r| !r.enabled && r.read_only_enforced)
    );

    let t0 = 1_770_200_000;
    let mut smart_rule = initial_rules[0].clone();
    smart_rule.enabled = true;
    smart_rule.frequency = ScheduleFrequency::Weekly;
    smart_rule.last_run_epoch_secs = Some(t0);
    smart_rule.next_run_epoch_secs = Some(t0 + SECS_PER_WEEK);
    let _ = engine.save_scheduled_task_rule(smart_rule)?;

    let mut rule_check = initial_rules[1].clone();
    rule_check.enabled = true;
    rule_check.frequency = ScheduleFrequency::Daily;
    rule_check.last_run_epoch_secs = Some(t0);
    rule_check.next_run_epoch_secs = Some(t0 + SECS_PER_DAY);
    let _ = engine.save_scheduled_task_rule(rule_check)?;

    assert!(
        engine
            .due_scheduled_tasks(t0 + SECS_PER_DAY - 1)?
            .is_empty()
    );
    let due_day1 = engine.due_scheduled_tasks(t0 + SECS_PER_DAY)?;
    assert_eq!(due_day1.len(), 1);
    assert_eq!(due_day1[0].kind, ScheduledTaskKind::MalwareRuleDbCheck);

    let ran = engine.run_due_scheduled_tasks(t0 + SECS_PER_DAY).await?;
    assert_eq!(ran.len(), 1);
    assert_eq!(ran[0].files_deleted_count, 0);
    assert_eq!(ran[0].status, "succeeded");

    let mut monthly = engine
        .list_scheduled_task_rules()?
        .into_iter()
        .find(|r| r.kind == ScheduledTaskKind::SmartCareSilentScan)
        .ok_or("missing smart care rule")?;
    monthly.frequency = ScheduleFrequency::Monthly;
    monthly.last_run_epoch_secs = Some(t0);
    monthly.next_run_epoch_secs = Some(t0 + SECS_PER_MONTH);
    let _ = engine.save_scheduled_task_rule(monthly)?;
    assert!(
        engine
            .due_scheduled_tasks(t0 + SECS_PER_MONTH - 1)?
            .iter()
            .all(|r| r.kind != ScheduledTaskKind::SmartCareSilentScan)
    );
    assert!(
        engine
            .due_scheduled_tasks(t0 + SECS_PER_MONTH)?
            .iter()
            .any(|r| r.kind == ScheduledTaskKind::SmartCareSilentScan)
    );

    drop(engine);

    let reopened =
        OhMyMacEngine::with_storage(Vec::new(), Arc::new(SqliteStorage::open(&db_path)?));
    let persisted_runs = reopened.list_scheduled_task_runs(10)?;
    assert_eq!(persisted_runs.len(), 1);
    assert_eq!(
        persisted_runs[0].kind,
        ScheduledTaskKind::MalwareRuleDbCheck
    );
    assert_eq!(persisted_runs[0].files_deleted_count, 0);
    Ok(())
}

/// 验证引擎废纸篓监听会话接收合成 `.app` 事件后自动落盘提议与联动告警并可安全忽略停止。
#[test]
fn unit_engine_trash_watcher_persists_offer_and_dismisses_cleanly() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches/com.engine.demo");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&caches)?;
    fs::write(caches.join("state.bin"), vec![0x11u8; 512])?;

    let app = trash.join("EngineDemo.app");
    fs::create_dir_all(app.join("Contents"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.engine.demo</string>
<key>CFBundleName</key><string>EngineDemo</string>
</dict></plist>"#,
    )?;

    let engine = OhMyMacEngine::new_in_memory()?;
    let started = engine.start_trash_app_watcher(Some(trash.clone()), Some(home.clone()))?;
    assert!(started.is_running);

    assert!(engine.submit_synthetic_trash_events(&[app])?);
    assert!(engine.wait_trash_watcher_idle(Duration::from_secs(4)));

    let offers = engine.list_trash_app_leftover_offers(true)?;
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].app_name, "EngineDemo");
    assert_eq!(offers[0].leftover_paths.len(), 1);

    let alerts = engine.list_health_alerts(20, true)?;
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
    );

    assert!(engine.dismiss_trash_app_leftover_offer(&offers[0].id)?);
    assert!(engine.list_trash_app_leftover_offers(true)?.is_empty());
    let remaining_trash_alerts = engine
        .list_health_alerts(20, true)?
        .into_iter()
        .filter(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
        .count();
    assert_eq!(remaining_trash_alerts, 0);

    let stopped = engine.stop_trash_app_watcher()?;
    assert!(!stopped.is_running);
    Ok(())
}

/// 验证更改计划任务频率或偏好小时会自动重算下次执行时间、显式时间戳执行确定且大磁盘容量百分比计算不溢出。
#[tokio::test]
async fn unit_scheduler_recomputes_next_run_and_disk_percent_handles_large_u64() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let mut rule = engine
        .list_scheduled_task_rules()?
        .into_iter()
        .find(|r| r.kind == ScheduledTaskKind::MalwareRuleDbCheck)
        .ok_or("missing malware rule check")?;

    rule.enabled = true;
    rule.frequency = ScheduleFrequency::Weekly;
    rule.preferred_hour = 6;
    let saved_h6 = engine.save_scheduled_task_rule(rule)?;
    let next_h6 = saved_h6.next_run_epoch_secs.ok_or("missing next_run h6")?;
    assert_eq!(next_h6.rem_euclid(SECS_PER_DAY), 6 * SECS_PER_HOUR);

    let mut updated_h15 = saved_h6.clone();
    updated_h15.preferred_hour = 15;
    let saved_h15 = engine.save_scheduled_task_rule(updated_h15)?;
    let next_h15 = saved_h15
        .next_run_epoch_secs
        .ok_or("missing next_run h15")?;
    assert_eq!(next_h15.rem_euclid(SECS_PER_DAY), 15 * SECS_PER_HOUR);
    assert_ne!(next_h15, next_h6);

    let explicit_ts = 1_770_400_000;
    let run = engine
        .execute_scheduled_task(ScheduledTaskKind::MalwareRuleDbCheck, explicit_ts)
        .await?;
    assert_eq!(run.started_at_epoch_secs, explicit_ts);
    assert_eq!(run.finished_at_epoch_secs, explicit_ts);

    let huge_total = u64::MAX / 2;
    let huge_free = huge_total / 2;
    let outcome = engine.evaluate_health_alerts(HealthAlertEvaluationInput {
        startup_disk_total_bytes: huge_total,
        startup_disk_free_bytes: huge_free,
        trash_total_bytes: 0,
        memory_used_percent: 40,
        hung_apps: Vec::new(),
        active_malware_alert_count: 0,
        now_epoch_secs: explicit_ts,
    })?;
    assert!(
        outcome
            .triggered_alerts
            .iter()
            .all(|a| a.kind != HealthAlertKind::LowDiskSpace),
        "50% free on huge u64 disk must not overflow into false low-disk alert"
    );
    Ok(())
}

/// 验证告警条件恢复后自动清除活跃待处置项，且跨冷却窗口重触发时按类别与主题键去重不堆积重复告警。
#[test]
fn unit_health_alerts_auto_resolve_when_cleared_and_deduplicate_across_cooldown() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let _ = engine.save_health_alert_config(HealthAlertConfig {
        enabled: true,
        low_disk_free_percent_threshold: 10,
        low_disk_free_gb_threshold: 15,
        trash_overflow_gb_threshold: 5,
        memory_pressure_percent_threshold: 85,
        memory_pressure_sustained_samples: 1,
        hung_app_alerts_enabled: true,
        malware_alerts_enabled: true,
        trash_app_watcher_enabled: true,
        cooldown_minutes: 10,
    })?;

    let t0 = 1_770_500_000;
    let mut strained = healthy_input(t0);
    strained.startup_disk_free_bytes = 12 * BYTES_PER_DECIMAL_GB;
    strained.trash_total_bytes = 8 * BYTES_PER_DECIMAL_GB;
    strained.memory_used_percent = 90;
    strained.hung_apps = vec![HungAppCandidate {
        pid: 38059,
        name: "Xcode".to_string(),
        bundle_id: Some("com.apple.dt.Xcode".to_string()),
    }];
    strained.active_malware_alert_count = 2;

    let first = engine.evaluate_health_alerts(strained.clone())?;
    assert_eq!(first.triggered_alerts.len(), 5);
    assert_eq!(engine.list_health_alerts(50, true)?.len(), 5);

    let mut retrigger = strained.clone();
    retrigger.now_epoch_secs = t0 + 601;
    retrigger.startup_disk_free_bytes = 10 * BYTES_PER_DECIMAL_GB;
    let second = engine.evaluate_health_alerts(retrigger)?;
    assert_eq!(second.triggered_alerts.len(), 5);
    assert_eq!(engine.list_health_alerts(50, true)?.len(), 5);

    let mut partial = healthy_input(t0 + 660);
    partial.startup_disk_free_bytes = 11 * BYTES_PER_DECIMAL_GB;
    let _ = engine.evaluate_health_alerts(partial)?;
    let remaining = engine.list_health_alerts(50, true)?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].kind, HealthAlertKind::LowDiskSpace);
    assert!(remaining[0].detail.contains("11.0 GB"));

    let _ = engine.evaluate_health_alerts(healthy_input(t0 + 720))?;
    assert!(engine.list_health_alerts(50, true)?.is_empty());
    Ok(())
}

/// 验证废纸篓应用残留文件被外部清理或删空时，活跃提议与配对健康告警自动裁剪或消解。
#[test]
fn unit_trash_leftover_offers_reconcile_when_leftovers_removed_externally() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches/com.reconcile.demo");
    let logs = home.join("Library/Logs/com.reconcile.demo");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&caches)?;
    fs::create_dir_all(&logs)?;
    fs::write(caches.join("cache.dat"), vec![0x22u8; 1024])?;
    fs::write(logs.join("app.log"), vec![0x33u8; 512])?;

    let app = trash.join("ReconcileDemo.app");
    fs::create_dir_all(app.join("Contents"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.reconcile.demo</string>
<key>CFBundleName</key><string>ReconcileDemo</string>
</dict></plist>"#,
    )?;

    let engine = OhMyMacEngine::new_in_memory()?;
    let offer = engine
        .inspect_trashed_app_in_trash_now(&app, &trash, &home)?
        .ok_or("expected initial trash leftover offer")?;
    assert_eq!(offer.leftover_paths.len(), 2);
    assert_eq!(engine.list_trash_app_leftover_offers(true)?.len(), 1);
    let initial_alert = engine
        .list_health_alerts(20, true)?
        .into_iter()
        .find(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
        .ok_or("expected paired trash leftover alert")?;
    assert!(
        initial_alert
            .detail
            .contains("2 removable leftover item(s)")
    );
    assert_eq!(initial_alert.reclaimable_bytes, offer.total_leftover_bytes);

    fs::remove_dir_all(&caches)?;
    let partial_offers = engine.list_trash_app_leftover_offers(true)?;
    assert_eq!(partial_offers.len(), 1);
    assert_eq!(partial_offers[0].leftover_paths.len(), 1);
    let updated_alert = engine
        .list_health_alerts(20, true)?
        .into_iter()
        .find(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
        .ok_or("expected updated trash leftover alert")?;
    assert!(
        updated_alert
            .detail
            .contains("1 removable leftover item(s)")
    );
    assert_eq!(
        updated_alert.reclaimable_bytes,
        partial_offers[0].total_leftover_bytes
    );

    fs::remove_dir_all(&logs)?;
    assert!(engine.list_trash_app_leftover_offers(true)?.is_empty());
    let remaining_alerts = engine
        .list_health_alerts(20, true)?
        .into_iter()
        .filter(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
        .count();
    assert_eq!(remaining_alerts, 0);
    Ok(())
}

/// 验证禁用全局或废纸篓残留告警开关时会立即确认活跃废纸篓残留及对应关闭通道的告警，且冷却过期重触发不堆积重复废纸篓告警。
#[test]
fn unit_disabling_alert_channels_clears_trash_alerts_and_retrigger_deduplicates() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let trash = home.join(".Trash");
    let caches = home.join("Library/Caches/com.channel.demo");
    fs::create_dir_all(&trash)?;
    fs::create_dir_all(&caches)?;
    fs::write(caches.join("a.bin"), vec![0x41u8; 1024])?;
    let app = trash.join("ChannelDemo.app");
    fs::create_dir_all(app.join("Contents"))?;
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.channel.demo</string>
<key>CFBundleName</key><string>ChannelDemo</string>
</dict></plist>"#,
    )?;

    let store = Arc::new(SqliteStorage::open_in_memory()?);
    let engine = OhMyMacEngine::with_storage(Vec::new(), Arc::clone(&store));
    let offer = engine
        .inspect_trashed_app_in_trash_now(&app, &trash, &home)?
        .ok_or("expected initial offer")?;
    let subject = format!("trash_app:{}", offer.trashed_app_path);
    store.set_alert_cooldown(HealthAlertKind::TrashAppLeftovers, &subject, 1)?;
    let _ = engine.inspect_trashed_app_in_trash_now(&app, &trash, &home)?;
    let trash_alert_count = engine
        .list_health_alerts(50, true)?
        .into_iter()
        .filter(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
        .count();
    assert_eq!(trash_alert_count, 1);

    let mut strained = healthy_input(1_780_000_000);
    strained.startup_disk_free_bytes = 8 * BYTES_PER_DECIMAL_GB;
    strained.hung_apps = vec![HungAppCandidate {
        pid: 9876,
        name: "HungChannel".to_string(),
        bundle_id: None,
    }];
    let _ = engine.evaluate_health_alerts(strained)?;
    assert_eq!(engine.list_health_alerts(50, true)?.len(), 3);

    let mut disable_trash = engine.health_alert_config()?;
    disable_trash.trash_app_watcher_enabled = false;
    let _ = engine.save_health_alert_config(disable_trash)?;
    let after_disable_trash = engine.list_health_alerts(50, true)?;
    assert!(
        after_disable_trash
            .iter()
            .all(|a| a.kind != HealthAlertKind::TrashAppLeftovers)
    );
    assert_eq!(after_disable_trash.len(), 2);

    let mut reenable_trash = engine.health_alert_config()?;
    reenable_trash.trash_app_watcher_enabled = true;
    let _ = engine.save_health_alert_config(reenable_trash)?;
    store.set_alert_cooldown(HealthAlertKind::TrashAppLeftovers, &subject, 1)?;
    let _ = engine.inspect_trashed_app_in_trash_now(&app, &trash, &home)?;
    assert!(
        engine
            .list_health_alerts(50, true)?
            .iter()
            .any(|a| a.kind == HealthAlertKind::TrashAppLeftovers)
    );

    let mut disable_all = engine.health_alert_config()?;
    disable_all.enabled = false;
    let _ = engine.save_health_alert_config(disable_all)?;
    assert!(engine.list_health_alerts(50, true)?.is_empty());
    Ok(())
}
