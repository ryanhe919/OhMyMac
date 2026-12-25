//! 实现实时恶意软件监控配置、增量扫描洁净缓存与实时威胁告警的 SQLite 持久化读写与有界裁剪。

use std::collections::HashMap;

use omm_domain::{
    DomainError, IncrementalCacheEntry, RealtimeMalwareAlert, RealtimeProtectionConfig,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::now_epoch_secs;
use crate::schema::map_sqlite_err;

pub const MAX_INCREMENTAL_CACHE_ENTRIES: usize = 50_000; // 增量扫描洁净文件缓存允许保留的最大记录上限
pub const MAX_REALTIME_ALERTS: usize = 500; // 实时恶意软件告警历史表允许保留的最大条数上限
const DEFAULT_ALERT_LIST_LIMIT: u32 = 100; // 默认查询实时告警列表的最大条数

/// 读取持久化保存的实时防护配置，缺失时返回默认安全配置并容错钳位边界。
pub fn load_realtime_protection_config(
    conn: &Connection,
) -> Result<RealtimeProtectionConfig, DomainError> {
    let raw_json: Option<String> = conn
        .query_row(
            "SELECT config_json FROM realtime_protection_config WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;

    let Some(json) = raw_json else {
        return Ok(RealtimeProtectionConfig::default());
    };
    let parsed = serde_json::from_str::<RealtimeProtectionConfig>(&json).unwrap_or_default();
    Ok(parsed.sanitize_lossy())
}

/// 严格校验并持久化保存实时恶意软件监控配置单行记录。
pub fn save_realtime_protection_config(
    conn: &Connection,
    config: &RealtimeProtectionConfig,
) -> Result<RealtimeProtectionConfig, DomainError> {
    let validated = config.validate_and_clamp()?;
    let payload = serde_json::to_string(&validated)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    let now = now_epoch_secs();
    conn.execute(
        "INSERT INTO realtime_protection_config (id, config_json, updated_at_epoch_secs)
         VALUES (1, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET
             config_json = excluded.config_json,
             updated_at_epoch_secs = excluded.updated_at_epoch_secs",
        params![payload, now],
    )
    .map_err(map_sqlite_err)?;
    Ok(validated)
}

/// 将持久化增量扫描洁净文件缓存全量载入哈希表以便 O(1) 判定未修改跳过。
pub fn load_incremental_cache(
    conn: &Connection,
) -> Result<HashMap<String, IncrementalCacheEntry>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT canonical_path, mtime_secs, file_size, rule_version, last_scanned_epoch_secs
             FROM malware_incremental_cache",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            let file_size_raw: i64 = row.get(2)?;
            let rule_ver_raw: i64 = row.get(3)?;
            Ok(IncrementalCacheEntry {
                canonical_path: row.get(0)?,
                mtime_secs: row.get(1)?,
                file_size: u64::try_from(file_size_raw).unwrap_or(0),
                rule_version: u32::try_from(rule_ver_raw).unwrap_or(0),
                last_scanned_epoch_secs: row.get(4)?,
            })
        })
        .map_err(map_sqlite_err)?;

    let mut map = HashMap::new();
    for row in rows {
        let entry = row.map_err(map_sqlite_err)?;
        map.insert(entry.canonical_path.clone(), entry);
    }
    Ok(map)
}

/// 批量幂等写入或刷新增量扫描洁净文件缓存，并在超过容量上限时裁剪最旧记录。
pub fn upsert_incremental_cache_batch(
    conn: &Connection,
    entries: &[IncrementalCacheEntry],
    max_entries: usize,
) -> Result<u64, DomainError> {
    if !entries.is_empty() {
        let sp = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        {
            let mut stmt = sp
                .prepare(
                    "INSERT INTO malware_incremental_cache
                        (canonical_path, mtime_secs, file_size, rule_version, last_scanned_epoch_secs)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(canonical_path) DO UPDATE SET
                        mtime_secs = excluded.mtime_secs,
                        file_size = excluded.file_size,
                        rule_version = excluded.rule_version,
                        last_scanned_epoch_secs = excluded.last_scanned_epoch_secs",
                )
                .map_err(map_sqlite_err)?;
            for entry in entries {
                let file_size_i64 = i64::try_from(entry.file_size).unwrap_or(i64::MAX);
                let rule_ver_i64 = i64::from(entry.rule_version);
                stmt.execute(params![
                    entry.canonical_path,
                    entry.mtime_secs,
                    file_size_i64,
                    rule_ver_i64,
                    entry.last_scanned_epoch_secs,
                ])
                .map_err(map_sqlite_err)?;
            }
        }
        prune_incremental_cache_in_conn(&sp, max_entries)?;
        sp.commit().map_err(map_sqlite_err)?;
    } else {
        prune_incremental_cache_in_conn(conn, max_entries)?;
    }
    count_incremental_cache(conn)
}

/// 清空全部增量扫描洁净文件缓存并返回被清除的记录条数。
pub fn clear_incremental_cache(conn: &Connection) -> Result<u64, DomainError> {
    let deleted = conn
        .execute("DELETE FROM malware_incremental_cache", [])
        .map_err(map_sqlite_err)?;
    Ok(deleted as u64)
}

/// 返回当前持久化增量扫描缓存中的总记录数量。
pub fn count_incremental_cache(conn: &Connection) -> Result<u64, DomainError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM malware_incremental_cache",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// 按检出时间倒序查询持久化实时恶意软件告警列表，支持仅查询未确认且未隔离的活跃告警。
pub fn list_realtime_alerts(
    conn: &Connection,
    limit: u32,
    active_only: bool,
) -> Result<Vec<RealtimeMalwareAlert>, DomainError> {
    let capped = if limit == 0 {
        DEFAULT_ALERT_LIST_LIMIT
    } else {
        limit.min(MAX_REALTIME_ALERTS as u32)
    };
    let sql = if active_only {
        "SELECT alert_json, acknowledged, quarantined
         FROM malware_realtime_alerts
         WHERE acknowledged = 0 AND quarantined = 0
         ORDER BY detected_at_epoch_secs DESC, id DESC
         LIMIT ?1"
    } else {
        "SELECT alert_json, acknowledged, quarantined
         FROM malware_realtime_alerts
         ORDER BY detected_at_epoch_secs DESC, id DESC
         LIMIT ?1"
    };
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![i64::from(capped)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? != 0,
                row.get::<_, i64>(2)? != 0,
            ))
        })
        .map_err(map_sqlite_err)?;

    let mut alerts = Vec::new();
    for row in rows {
        let (json, acknowledged, quarantined) = row.map_err(map_sqlite_err)?;
        if let Ok(mut parsed) = serde_json::from_str::<RealtimeMalwareAlert>(&json) {
            parsed.acknowledged = acknowledged;
            parsed.quarantined = quarantined;
            alerts.push(parsed);
        }
    }
    Ok(alerts)
}

/// 幂等写入单条实时恶意威胁告警，对同 `(file_path, sha256_hex)` 活跃告警执行去重刷新并裁剪超限历史。
pub fn upsert_realtime_alert(
    conn: &Connection,
    alert: &RealtimeMalwareAlert,
    max_alerts: usize,
) -> Result<RealtimeMalwareAlert, DomainError> {
    let existing =
        find_active_alert_by_target(conn, &alert.threat.file_path, &alert.threat.sha256_hex)?;
    let stored = if let Some(mut prev) = existing {
        prev.detected_at_epoch_secs = alert.detected_at_epoch_secs;
        prev.source = alert.source;
        prev.threat = alert.threat.clone();
        prev
    } else {
        alert.clone()
    };

    let json = serde_json::to_string(&stored)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    conn.execute(
        "INSERT INTO malware_realtime_alerts
            (id, alert_json, detected_at_epoch_secs, acknowledged, quarantined)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET
            alert_json = excluded.alert_json,
            detected_at_epoch_secs = excluded.detected_at_epoch_secs,
            acknowledged = excluded.acknowledged,
            quarantined = excluded.quarantined",
        params![
            stored.id,
            json,
            stored.detected_at_epoch_secs,
            i64::from(stored.acknowledged),
            i64::from(stored.quarantined),
        ],
    )
    .map_err(map_sqlite_err)?;
    prune_realtime_alerts_in_conn(conn, max_alerts)?;
    Ok(stored)
}

/// 将指定实时恶意威胁告警标记为已确认忽略，返回是否命中现有记录。
pub fn acknowledge_realtime_alert(conn: &Connection, alert_id: &str) -> Result<bool, DomainError> {
    let trimmed = alert_id.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidArgument(
            "realtime alert id cannot be empty".to_string(),
        ));
    }
    update_single_alert_flags(conn, trimmed, true, None)
}

/// 将指定实时恶意威胁告警标记为已隔离并同步确认，返回是否命中现有记录。
pub fn mark_realtime_alert_quarantined(
    conn: &Connection,
    alert_id: &str,
) -> Result<bool, DomainError> {
    let trimmed = alert_id.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidArgument(
            "realtime alert id cannot be empty".to_string(),
        ));
    }
    update_single_alert_flags(conn, trimmed, true, Some(true))
}

/// 批量将匹配指定路径或 SHA-256 摘要的未处置实时告警标记为已隔离或已加白确认。
pub fn mark_realtime_alerts_resolved_for_target(
    conn: &Connection,
    file_path: &str,
    sha256_hex: &str,
    quarantined: bool,
) -> Result<u32, DomainError> {
    let alerts = list_realtime_alerts(conn, MAX_REALTIME_ALERTS as u32, false)?;
    let mut updated = 0u32;
    for mut alert in alerts {
        let path_match = !file_path.is_empty() && alert.threat.file_path == file_path;
        let hash_match =
            !sha256_hex.is_empty() && alert.threat.sha256_hex.eq_ignore_ascii_case(sha256_hex);
        if !(path_match || hash_match) {
            continue;
        }
        let next_quarantined = alert.quarantined || quarantined;
        if alert.acknowledged && alert.quarantined == next_quarantined {
            continue;
        }
        alert.acknowledged = true;
        alert.quarantined = next_quarantined;
        let json = serde_json::to_string(&alert)
            .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
        conn.execute(
            "UPDATE malware_realtime_alerts
             SET alert_json = ?1, acknowledged = 1, quarantined = ?2
             WHERE id = ?3",
            params![json, i64::from(alert.quarantined), alert.id],
        )
        .map_err(map_sqlite_err)?;
        updated = updated.saturating_add(1);
    }
    Ok(updated)
}

/// 统计当前尚未确认且尚未隔离的活跃实时恶意威胁告警条数。
pub fn count_active_realtime_alerts(conn: &Connection) -> Result<u32, DomainError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM malware_realtime_alerts
             WHERE acknowledged = 0 AND quarantined = 0",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

/// 按标识读取并更新单条实时告警的确认与隔离状态位及 JSON 快照。
fn update_single_alert_flags(
    conn: &Connection,
    alert_id: &str,
    acknowledged: bool,
    quarantined_override: Option<bool>,
) -> Result<bool, DomainError> {
    let existing: Option<(String, bool)> = conn
        .query_row(
            "SELECT alert_json, quarantined FROM malware_realtime_alerts WHERE id = ?1",
            params![alert_id],
            |row| Ok((row.get(0)?, row.get::<_, i64>(1)? != 0)),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some((raw_json, current_quarantined)) = existing else {
        return Ok(false);
    };
    let next_quarantined = quarantined_override.unwrap_or(current_quarantined);
    let updated_json = match serde_json::from_str::<RealtimeMalwareAlert>(&raw_json) {
        Ok(mut parsed) => {
            parsed.acknowledged = acknowledged;
            parsed.quarantined = next_quarantined;
            serde_json::to_string(&parsed).unwrap_or(raw_json)
        }
        Err(_) => raw_json,
    };
    let rows = conn
        .execute(
            "UPDATE malware_realtime_alerts
             SET alert_json = ?1, acknowledged = ?2, quarantined = ?3
             WHERE id = ?4",
            params![
                updated_json,
                i64::from(acknowledged),
                i64::from(next_quarantined),
                alert_id,
            ],
        )
        .map_err(map_sqlite_err)?;
    Ok(rows > 0)
}

/// 查找尚未确认且尚未隔离的同目标路径与哈希活跃告警以便幂等去重更新。
fn find_active_alert_by_target(
    conn: &Connection,
    file_path: &str,
    sha256_hex: &str,
) -> Result<Option<RealtimeMalwareAlert>, DomainError> {
    let active = list_realtime_alerts(conn, MAX_REALTIME_ALERTS as u32, true)?;
    Ok(active.into_iter().find(|item| {
        item.threat.file_path == file_path
            && item.threat.sha256_hex.eq_ignore_ascii_case(sha256_hex)
    }))
}

/// 按最旧扫描时间裁剪超出容量上限的增量扫描缓存条目。
fn prune_incremental_cache_in_conn(
    conn: &Connection,
    max_entries: usize,
) -> Result<(), DomainError> {
    let cap = max_entries.max(1) as i64;
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM malware_incremental_cache",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    if total <= cap {
        return Ok(());
    }
    let excess = total - cap;
    conn.execute(
        "DELETE FROM malware_incremental_cache
         WHERE canonical_path IN (
             SELECT canonical_path
             FROM malware_incremental_cache
             ORDER BY last_scanned_epoch_secs ASC, canonical_path ASC
             LIMIT ?1
         )",
        params![excess],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

/// 按检出时间裁剪超出上限的历史实时告警，仅保留最新的有界告警记录。
fn prune_realtime_alerts_in_conn(conn: &Connection, max_alerts: usize) -> Result<(), DomainError> {
    let cap = max_alerts.max(1) as i64;
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM malware_realtime_alerts", [], |row| {
            row.get(0)
        })
        .map_err(map_sqlite_err)?;
    if total <= cap {
        return Ok(());
    }
    let excess = total - cap;
    conn.execute(
        "DELETE FROM malware_realtime_alerts
         WHERE id IN (
             SELECT id
             FROM malware_realtime_alerts
             ORDER BY detected_at_epoch_secs ASC, id ASC
             LIMIT ?1
         )",
        params![excess],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use omm_domain::{
        MalwareDetectionLayer, MalwareSeverity, MalwareThreat, PeriodicScanFrequency,
        RealtimeAlertSource,
    };

    use super::*;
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

    /// 验证实时配置持久化、增量缓存批量写入与容量裁剪、告警去重与状态流转。
    #[test]
    fn realtime_store_config_cache_pruning_and_alert_dedup() -> Result<(), DomainError> {
        let storage = SqliteStorage::open_in_memory()?;
        let default_cfg = storage.load_realtime_protection_config()?;
        assert!(!default_cfg.enabled);
        assert_eq!(default_cfg.periodic_frequency, PeriodicScanFrequency::Daily);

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
        assert!(loaded_cache.contains_key("/tmp/file_5.txt"));

        let a1 = sample_alert("rta-1", "/tmp/eicar.com", 'a', 100);
        let a2_dup = sample_alert("rta-2", "/tmp/eicar.com", 'a', 200);
        let s1 = storage.upsert_realtime_alert(&a1)?;
        let s2 = storage.upsert_realtime_alert(&a2_dup)?;
        assert_eq!(s1.id, s2.id);
        assert_eq!(s2.detected_at_epoch_secs, 200);
        assert_eq!(storage.count_active_realtime_alerts()?, 1);

        assert!(storage.acknowledge_realtime_alert(&s1.id)?);
        assert_eq!(storage.count_active_realtime_alerts()?, 0);

        let a3 = sample_alert("rta-3", "/tmp/other.com", 'b', 300);
        let s3 = storage.upsert_realtime_alert(&a3)?;
        assert_eq!(storage.count_active_realtime_alerts()?, 1);
        assert!(storage.mark_realtime_alert_quarantined(&s3.id)?);
        assert_eq!(storage.count_active_realtime_alerts()?, 0);
        let all = storage.list_realtime_alerts(10, false)?;
        assert_eq!(all.len(), 2);
        assert!(all[0].quarantined);
        Ok(())
    }

    /// 验证 `user_version = 3` 磁盘数据库可幂等迁移至 v4 并完整保留已有恶意软件白名单记录。
    #[test]
    fn v3_file_database_migrates_idempotently_to_v4() -> Result<(), Box<dyn std::error::Error>> {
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
}
