//! 验证后台健康告警、防骚扰冷却、只读定时计划任务及废纸篓残留提议的 SQLite v6 迁移与容量裁剪。

use omm_domain::{
    ArtifactCategory, AssociatedArtifact, ConfidenceLevel, DomainError, HealthAlertConfig,
    HealthAlertEvent, HealthAlertKind, HealthAlertSeverity, ScheduleFrequency, ScheduledTaskKind,
    ScheduledTaskRule, ScheduledTaskRunResult, TrashAppLeftoverOffer,
};
use rusqlite::Connection;

use super::{record_scheduled_task_run_in, upsert_health_alert_in};
use crate::SqliteStorage;
use crate::daemon_trash_store::upsert_trash_app_leftover_offer_in;

/// 验证告警配置钳位、告警记录容量裁剪、已确认过滤及冷却时间戳持久化。
#[test]
fn daemon_store_alerts_and_cooldown_caps() -> Result<(), DomainError> {
    let storage = SqliteStorage::open_in_memory()?;

    let default_cfg = storage.load_health_alert_config()?;
    assert!(default_cfg.enabled);
    assert_eq!(default_cfg.cooldown_minutes, 60);

    let saved_cfg = storage.save_health_alert_config(HealthAlertConfig {
        low_disk_free_percent_threshold: 1,
        cooldown_minutes: 9999,
        ..Default::default()
    })?;
    assert_eq!(saved_cfg.low_disk_free_percent_threshold, 3);
    assert_eq!(saved_cfg.cooldown_minutes, 1_440);
    assert_eq!(storage.load_health_alert_config()?, saved_cfg);

    for idx in 0..6 {
        let alert = HealthAlertEvent {
            id: format!("halert:{idx}"),
            kind: HealthAlertKind::LowDiskSpace,
            severity: HealthAlertSeverity::Warning,
            title: format!("Alert {idx}"),
            detail: "low disk".to_string(),
            subject_key: "startup_disk".to_string(),
            reclaimable_bytes: 1_000,
            action_label: "Clean Space".to_string(),
            target_section: "deep_cleanup".to_string(),
            created_at_epoch_secs: 1_700_000_000 + idx,
            acknowledged: false,
        };
        let _ = storage.with_conn(|conn| upsert_health_alert_in(conn, &alert, 4))?;
    }
    let alerts = storage.list_health_alerts(50, false)?;
    assert_eq!(alerts.len(), 4);
    assert_eq!(alerts[0].id, "halert:5");
    assert!(storage.acknowledge_health_alert("halert:5")?);
    assert_eq!(storage.list_health_alerts(50, true)?.len(), 3);

    storage.set_alert_cooldown(HealthAlertKind::LowDiskSpace, "startup_disk", 1_700_000_500)?;
    assert_eq!(
        storage.get_alert_cooldown(HealthAlertKind::LowDiskSpace, "startup_disk")?,
        Some(1_700_000_500)
    );
    Ok(())
}

/// 验证只读定时计划规则强制只读、执行历史裁剪以及废纸篓残留提议受保护路径剔除与容量上限。
#[test]
fn daemon_store_scheduled_tasks_and_trash_offer_caps() -> Result<(), DomainError> {
    let storage = SqliteStorage::open_in_memory()?;

    let default_rules = storage.list_scheduled_task_rules()?;
    assert_eq!(default_rules.len(), 2);
    assert!(
        default_rules
            .iter()
            .all(|r| !r.enabled && r.read_only_enforced)
    );

    let mut rule = default_rules[0].clone();
    rule.enabled = true;
    rule.frequency = ScheduleFrequency::Daily;
    rule.read_only_enforced = false;
    let saved_rule = storage.save_scheduled_task_rule(rule)?;
    assert!(saved_rule.read_only_enforced);

    let bad_run = ScheduledTaskRunResult {
        rule_id: saved_rule.id.clone(),
        kind: ScheduledTaskKind::SmartCareSilentScan,
        started_at_epoch_secs: 1_700_001_000,
        finished_at_epoch_secs: 1_700_001_010,
        status: "succeeded".to_string(),
        summary: "bad".to_string(),
        findings_count: 1,
        reclaimable_bytes: 100,
        files_deleted_count: 1,
    };
    assert!(storage.record_scheduled_task_run(&bad_run).is_err());

    for idx in 0..5 {
        let run = ScheduledTaskRunResult {
            rule_id: saved_rule.id.clone(),
            kind: ScheduledTaskKind::SmartCareSilentScan,
            started_at_epoch_secs: 1_700_002_000 + idx,
            finished_at_epoch_secs: 1_700_002_005 + idx,
            status: "succeeded".to_string(),
            summary: format!("run {idx}"),
            findings_count: 2,
            reclaimable_bytes: 4096,
            files_deleted_count: 0,
        };
        let _ = storage.with_conn(|conn| record_scheduled_task_run_in(conn, &run, 3))?;
    }
    let runs = storage.list_scheduled_task_runs(20)?;
    assert_eq!(runs.len(), 3);
    assert!(runs.iter().all(|r| r.files_deleted_count == 0));

    for idx in 0..4 {
        let offer = TrashAppLeftoverOffer {
            id: format!("offer:{idx}"),
            app_name: format!("DemoApp{idx}"),
            bundle_id: Some(format!("com.example.demo{idx}")),
            trashed_app_path: format!("/Users/demo/.Trash/DemoApp{idx}.app"),
            leftover_paths: vec![
                AssociatedArtifact {
                    id: format!("art:ok:{idx}"),
                    path: format!("/Users/demo/Library/Caches/com.example.demo{idx}"),
                    display_name: format!("com.example.demo{idx}"),
                    size_bytes: Some(2048),
                    confidence: ConfidenceLevel::Exact,
                    category: ArtifactCategory::Cache,
                    reason: "exact".to_string(),
                    is_protected: false,
                    requires_admin: false,
                    safe_to_clean: true,
                },
                AssociatedArtifact {
                    id: format!("art:prot:{idx}"),
                    path: "/System/Library/Protected".to_string(),
                    display_name: "Protected".to_string(),
                    size_bytes: Some(9999),
                    confidence: ConfidenceLevel::Exact,
                    category: ArtifactCategory::UserData,
                    reason: "protected".to_string(),
                    is_protected: true,
                    requires_admin: true,
                    safe_to_clean: false,
                },
            ],
            total_leftover_bytes: 12047,
            detected_at_epoch_secs: 1_700_003_000 + idx,
            dismissed: false,
        };
        let _ = storage.with_conn(|conn| upsert_trash_app_leftover_offer_in(conn, &offer, 2))?;
    }
    let offers = storage.list_trash_app_leftover_offers(true)?;
    assert_eq!(offers.len(), 2);
    assert_eq!(offers[0].leftover_paths.len(), 1);
    assert_eq!(offers[0].total_leftover_bytes, 2048);
    assert!(storage.dismiss_trash_app_leftover_offer(&offers[0].id)?);
    assert_eq!(storage.list_trash_app_leftover_offers(true)?.len(), 1);
    Ok(())
}

/// 验证 `user_version = 5` 文件数据库可幂等迁移至版本 6 并保留既有表与新增守护进程表。
#[test]
fn v5_file_database_migrates_idempotently_to_v6() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(tmp.path())?;
    let db_path = root.join("ohmymac_v5.db");

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "
            CREATE TABLE malware_incremental_cache (
                canonical_path TEXT PRIMARY KEY NOT NULL,
                mtime_secs INTEGER NOT NULL,
                mtime_nanos INTEGER NOT NULL DEFAULT 0,
                file_size INTEGER NOT NULL,
                rule_version INTEGER NOT NULL,
                last_scanned_epoch_secs INTEGER NOT NULL
            );
            INSERT INTO malware_incremental_cache
                VALUES ('/tmp/clean.txt', 1700000000, 10, 64, 1, 1700000000);
            PRAGMA user_version = 5;
            ",
        )?;
    }

    {
        let migrated = SqliteStorage::open(&db_path)?;
        assert_eq!(migrated.count_incremental_cache()?, 1);
        assert_eq!(migrated.list_scheduled_task_rules()?.len(), 2);
        let mut rule = ScheduledTaskRule::default_malware_rule_check();
        rule.enabled = true;
        rule.frequency = ScheduleFrequency::Weekly;
        let _ = migrated.save_scheduled_task_rule(rule)?;
    }

    {
        let reopened = SqliteStorage::open(&db_path)?;
        let rules = reopened.list_scheduled_task_rules()?;
        let check_rule = rules
            .into_iter()
            .find(|r| r.kind == ScheduledTaskKind::MalwareRuleDbCheck);
        assert!(check_rule.is_some_and(|r| r.enabled && r.read_only_enforced));
        let raw = Connection::open(&db_path)?;
        let version: i32 = raw.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, crate::schema::SCHEMA_VERSION);
        assert_eq!(version, 6);
    }
    Ok(())
}

/// 构造同时包含普通用户残留与需管理员权限残留的废纸篓提议夹具。
fn sample_sticky_trash_offer(trashed_path: &str) -> TrashAppLeftoverOffer {
    TrashAppLeftoverOffer {
        id: "offer:sticky".to_string(),
        app_name: "StickyApp".to_string(),
        bundle_id: Some("com.example.sticky".to_string()),
        trashed_app_path: trashed_path.to_string(),
        leftover_paths: vec![
            AssociatedArtifact {
                id: "art:user".to_string(),
                path: "/Users/demo/Library/Caches/com.example.sticky".to_string(),
                display_name: "com.example.sticky".to_string(),
                size_bytes: Some(1024),
                confidence: ConfidenceLevel::Exact,
                category: ArtifactCategory::Cache,
                reason: "exact".to_string(),
                is_protected: false,
                requires_admin: false,
                safe_to_clean: true,
            },
            AssociatedArtifact {
                id: "art:root".to_string(),
                path: "/Library/LaunchDaemons/com.example.sticky.plist".to_string(),
                display_name: "com.example.sticky.plist".to_string(),
                size_bytes: Some(4096),
                confidence: ConfidenceLevel::Exact,
                category: ArtifactCategory::LaunchAgent,
                reason: "root".to_string(),
                is_protected: false,
                requires_admin: true,
                safe_to_clean: false,
            },
        ],
        total_leftover_bytes: 5120,
        detected_at_epoch_secs: 1_700_010_000,
        dismissed: false,
    }
}

/// 验证废纸篓提议同次忽略幂等保活、新删应用事件重置为活跃、过滤需管理员路径及按主题批量确认告警。
#[test]
fn daemon_store_dismissed_offer_preserves_same_event_and_resets_on_fresh_trash_event()
-> Result<(), DomainError> {
    let storage = SqliteStorage::open_in_memory()?;
    let trashed_path = "/Users/demo/.Trash/StickyApp.app".to_string();
    let offer = sample_sticky_trash_offer(&trashed_path);

    let saved = storage.upsert_trash_app_leftover_offer(&offer)?;
    assert_eq!(saved.leftover_paths.len(), 1);
    assert_eq!(saved.total_leftover_bytes, 1024);
    assert_eq!(
        storage.trash_offer_app_path(&saved.id)?.as_deref(),
        Some(trashed_path.as_str())
    );

    assert!(storage.dismiss_trash_app_leftover_offer(&saved.id)?);
    assert!(storage.list_trash_app_leftover_offers(true)?.is_empty());

    let same_event_replay = TrashAppLeftoverOffer {
        dismissed: false,
        ..offer.clone()
    };
    let after_replay = storage.upsert_trash_app_leftover_offer(&same_event_replay)?;
    assert!(after_replay.dismissed);
    assert_eq!(after_replay.id, saved.id);
    assert!(storage.list_trash_app_leftover_offers(true)?.is_empty());

    let fresh_newer_ts = TrashAppLeftoverOffer {
        detected_at_epoch_secs: 1_700_010_100,
        dismissed: false,
        ..offer.clone()
    };
    let after_newer = storage.upsert_trash_app_leftover_offer(&fresh_newer_ts)?;
    assert!(!after_newer.dismissed);
    assert_eq!(after_newer.detected_at_epoch_secs, 1_700_010_100);
    assert_eq!(storage.list_trash_app_leftover_offers(true)?.len(), 1);

    assert!(storage.dismiss_trash_app_leftover_offer(&after_newer.id)?);
    assert!(storage.list_trash_app_leftover_offers(true)?.is_empty());

    let fresh_new_id = TrashAppLeftoverOffer {
        id: "offer:sticky:reinstalled".to_string(),
        detected_at_epoch_secs: 1_700_010_100,
        dismissed: false,
        ..offer
    };
    let after_new_id = storage.upsert_trash_app_leftover_offer(&fresh_new_id)?;
    assert!(!after_new_id.dismissed);
    assert_eq!(after_new_id.id, "offer:sticky:reinstalled");
    assert_eq!(storage.list_trash_app_leftover_offers(true)?.len(), 1);

    let subject = format!("trash_app:{trashed_path}");
    let _ = storage.upsert_health_alert(&HealthAlertEvent {
        id: "halert:trash:1".to_string(),
        kind: HealthAlertKind::TrashAppLeftovers,
        severity: HealthAlertSeverity::Info,
        title: "StickyApp Leftovers Found".to_string(),
        detail: "1 leftover".to_string(),
        subject_key: subject.clone(),
        reclaimable_bytes: 1024,
        action_label: "Clean Leftovers".to_string(),
        target_section: "applications".to_string(),
        created_at_epoch_secs: 1_700_010_000,
        acknowledged: false,
    })?;
    let acked = storage
        .acknowledge_health_alerts_by_subject(HealthAlertKind::TrashAppLeftovers, &subject)?;
    assert_eq!(acked, 1);
    assert!(storage.list_health_alerts(10, true)?.is_empty());
    Ok(())
}
