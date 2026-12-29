//! 验证实时防护 SQLite 配置持久化、增量缓存纳秒戳与容量裁剪、告警去重与幂等迁移。

use omm_domain::{
    DomainError, IncrementalCacheEntry, MalwareDetectionLayer, MalwareSeverity, MalwareThreat,
    PeriodicScanFrequency, RealtimeAlertSource, RealtimeMalwareAlert, RealtimeProtectionConfig,
};
use rusqlite::Connection;

use super::upsert_incremental_cache_batch;
use crate::SqliteStorage;

/// 构造用于持久化单测的确定性实时恶意威胁告警夹具。
fn sample_alert(id: &str, path: &str, sha_char: char, ts: i64) -> RealtimeMalwareAlert {
    RealtimeMalwareAlert {
        id: id.to_string(),
        threat: MalwareThreat {
            id: format!("thr-{id}"),
            rule_id: "OMM_HASH_EICAR".to_string(),
            rule_name: "EICAR".to_string(),
            family: "Test.EICAR".to_string(),
            severity: MalwareSeverity::High,
            layer: MalwareDetectionLayer::Sha256Hash,
            file_path: path.to_string(),
            archive_member: None,
            sha256_hex: sha_char.to_string().repeat(64),
            file_size_bytes: 68,
            description: "test".to_string(),
            matched_indicators: vec!["eicar".to_string()],
            can_quarantine: true,
            protection_reason: None,
            detected_at_epoch_secs: ts,
        },
        source: RealtimeAlertSource::FSEventsRealtime,
        detected_at_epoch_secs: ts,
        acknowledged: false,
        quarantined: false,
    }
}

/// 验证实时配置持久化、增量缓存批量写入与容量裁剪、告警去重、不复活忽略告警与隔离后重新告警。
#[test]
fn realtime_store_config_cache_pruning_and_alert_dedup() -> Result<(), DomainError> {
    let storage = SqliteStorage::open_in_memory()?;
    let default_cfg = storage.load_realtime_protection_config()?;
    assert!(!default_cfg.enabled);
    assert_eq!(default_cfg.periodic_frequency, PeriodicScanFrequency::Off);

    let saved_cfg = storage.save_realtime_protection_config(RealtimeProtectionConfig {
        enabled: true,
        periodic_frequency: PeriodicScanFrequency::Every6Hours,
        watch_paths: vec!["/Users/demo/Downloads".to_string()],
        excluded_dir_names: vec!["custom_build".to_string()],
        debounce_ms: 10,
        max_files_per_sec: 1000,
        auto_notify: false,
    })?;
    assert_eq!(saved_cfg.debounce_ms, 50);
    assert_eq!(saved_cfg.max_files_per_sec, 500);
    assert_eq!(storage.load_realtime_protection_config()?, saved_cfg);

    let cache_batch: Vec<IncrementalCacheEntry> = (0..6)
        .map(|i| IncrementalCacheEntry {
            canonical_path: format!("/tmp/file_{i}.txt"),
            mtime_secs: 1_700_000_000 + i,
            mtime_nanos: 123_456_789,
            file_size: 128,
            rule_version: 2026_0401,
            last_scanned_epoch_secs: 1_700_000_000 + i,
        })
        .collect();
    let remaining =
        storage.with_conn(|conn| upsert_incremental_cache_batch(conn, &cache_batch, 4))?;
    assert_eq!(remaining, 4);
    let loaded_cache = storage.load_incremental_cache()?;
    assert!(!loaded_cache.contains_key("/tmp/file_0.txt"));
    assert!(!loaded_cache.contains_key("/tmp/file_1.txt"));
    assert_eq!(
        loaded_cache.get("/tmp/file_5.txt").map(|e| e.mtime_nanos),
        Some(123_456_789)
    );
    assert_eq!(
        storage.remove_incremental_cache_paths(&["/tmp/file_5.txt".to_string()])?,
        1
    );

    let a1 = sample_alert("rta-1", "/tmp/eicar.com", 'a', 100);
    let a2_dup = sample_alert("rta-2", "/tmp/eicar.com", 'a', 200);
    let s1 = storage.upsert_realtime_alert(&a1)?;
    let s2 = storage.upsert_realtime_alert(&a2_dup)?;
    assert_eq!(s1.id, s2.id);
    assert_eq!(s2.detected_at_epoch_secs, 200);
    assert_eq!(storage.count_active_realtime_alerts()?, 1);

    assert!(storage.acknowledge_realtime_alert(&s1.id)?);
    assert_eq!(storage.count_active_realtime_alerts()?, 0);

    let mut inc_rescan = sample_alert("rta-inc", "/tmp/eicar.com", 'a', 250);
    inc_rescan.source = RealtimeAlertSource::PeriodicIncremental;
    let kept_ack = storage.upsert_realtime_alert(&inc_rescan)?;
    assert!(kept_ack.acknowledged);
    assert_eq!(storage.count_active_realtime_alerts()?, 0);

    let a3 = sample_alert("rta-3", "/tmp/other.com", 'b', 300);
    let s3 = storage.upsert_realtime_alert(&a3)?;
    assert_eq!(storage.count_active_realtime_alerts()?, 1);
    assert!(storage.mark_realtime_alert_quarantined(&s3.id)?);
    assert_eq!(storage.count_active_realtime_alerts()?, 0);

    let a3_redropped = sample_alert("rta-3", "/tmp/other.com", 'b', 400);
    let s3_new = storage.upsert_realtime_alert(&a3_redropped)?;
    assert_ne!(s3_new.id, s3.id);
    assert!(!s3_new.acknowledged && !s3_new.quarantined);
    assert_eq!(storage.count_active_realtime_alerts()?, 1);
    Ok(())
}

/// 验证 `user_version = 3` 磁盘数据库可幂等迁移至最新版本并完整保留已有恶意软件白名单记录。
#[test]
fn v3_file_database_migrates_idempotently_to_latest() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(tmp.path())?;
    let db_path = root.join("ohmymac_v3.db");

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "
            CREATE TABLE malware_whitelist (
                id TEXT PRIMARY KEY NOT NULL,
                match_kind TEXT NOT NULL,
                value TEXT NOT NULL,
                note TEXT,
                created_at_epoch_secs INTEGER NOT NULL,
                UNIQUE(match_kind, value)
            );
            INSERT INTO malware_whitelist VALUES ('mwl:legacy:1', 'canonical_path', '/Users/demo/ok.sh', 'keep', 1700000000);
            PRAGMA user_version = 3;
            ",
        )?;
    }

    {
        let migrated = SqliteStorage::open(&db_path)?;
        assert_eq!(migrated.list_malware_whitelist()?.len(), 1);
        let _ = migrated.save_realtime_protection_config(RealtimeProtectionConfig {
            enabled: true,
            ..Default::default()
        })?;
    }

    {
        let reopened = SqliteStorage::open(&db_path)?;
        assert!(reopened.load_realtime_protection_config()?.enabled);
        let raw = Connection::open(&db_path)?;
        let version: i32 = raw.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, crate::schema::SCHEMA_VERSION);
    }
    Ok(())
}

/// 验证实时告警按目标路径消解与写入去重均正确归一化 `/private/var`、`/private/tmp` 与尾部斜杠。
#[test]
fn realtime_alert_resolution_and_dedup_normalize_private_prefix_and_trailing_slash()
-> Result<(), DomainError> {
    let storage = SqliteStorage::open_in_memory()?;

    let tmp_alert = sample_alert("rta-tmp", "/private/tmp/drop.com", 'c', 500);
    let var_alert = sample_alert("rta-var", "/private/var/folders/x/evil.sh", 'd', 510);
    let saved_tmp = storage.upsert_realtime_alert(&tmp_alert)?;
    let _ = storage.upsert_realtime_alert(&var_alert)?;
    assert_eq!(storage.count_active_realtime_alerts()?, 2);

    let dup_alias = sample_alert("rta-tmp-dup", "/tmp/drop.com/", 'c', 520);
    let merged = storage.upsert_realtime_alert(&dup_alias)?;
    assert_eq!(merged.id, saved_tmp.id);
    assert_eq!(storage.count_active_realtime_alerts()?, 2);

    let resolved_tmp =
        storage.mark_realtime_alerts_resolved_for_target("/tmp/drop.com/", "", true)?;
    assert_eq!(resolved_tmp, 1);
    assert_eq!(storage.count_active_realtime_alerts()?, 1);

    let resolved_var =
        storage.mark_realtime_alerts_resolved_for_target("/var/folders/x/evil.sh/", "", false)?;
    assert_eq!(resolved_var, 1);
    assert_eq!(storage.count_active_realtime_alerts()?, 0);

    let all = storage.list_realtime_alerts(10, false)?;
    let found_tmp = all
        .iter()
        .find(|item| item.id == saved_tmp.id)
        .ok_or_else(|| DomainError::InvalidArgument("missing tmp alert".to_string()))?;
    assert!(found_tmp.acknowledged && found_tmp.quarantined);
    Ok(())
}
