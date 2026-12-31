//! 实现实时恶意软件监控配置、增量扫描洁净缓存与实时威胁告警的 SQLite 持久化读写与有界裁剪。

use std::collections::HashMap;

use omm_domain::{
    DomainError, IncrementalCacheEntry, RealtimeAlertSource, RealtimeMalwareAlert,
    RealtimeProtectionConfig, normalize_reconcile_path,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::schema::map_sqlite_err;
use crate::{next_unique_id, now_epoch_secs};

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
            "SELECT canonical_path, mtime_secs, mtime_nanos, file_size, rule_version, last_scanned_epoch_secs
             FROM malware_incremental_cache",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            let mtime_nanos_raw: i64 = row.get(2)?;
            let file_size_raw: i64 = row.get(3)?;
            let rule_ver_raw: i64 = row.get(4)?;
            Ok(IncrementalCacheEntry {
                canonical_path: row.get(0)?,
                mtime_secs: row.get(1)?,
                mtime_nanos: u32::try_from(mtime_nanos_raw).unwrap_or(0),
                file_size: u64::try_from(file_size_raw).unwrap_or(0),
                rule_version: u32::try_from(rule_ver_raw).unwrap_or(0),
                last_scanned_epoch_secs: row.get(5)?,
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
                        (canonical_path, mtime_secs, mtime_nanos, file_size, rule_version, last_scanned_epoch_secs)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(canonical_path) DO UPDATE SET
                        mtime_secs = excluded.mtime_secs,
                        mtime_nanos = excluded.mtime_nanos,
                        file_size = excluded.file_size,
                        rule_version = excluded.rule_version,
                        last_scanned_epoch_secs = excluded.last_scanned_epoch_secs",
                )
                .map_err(map_sqlite_err)?;
            for entry in entries {
                let mtime_nanos_i64 = i64::from(entry.mtime_nanos);
                let file_size_i64 = i64::try_from(entry.file_size).unwrap_or(i64::MAX);
                let rule_ver_i64 = i64::from(entry.rule_version);
                stmt.execute(params![
                    entry.canonical_path,
                    entry.mtime_secs,
                    mtime_nanos_i64,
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

/// 从增量扫描洁净缓存中批量剔除已检出威胁的过时洁净路径记录。
pub fn remove_incremental_cache_paths(
    conn: &Connection,
    paths: &[String],
) -> Result<u64, DomainError> {
    if paths.is_empty() {
        return Ok(0);
    }
    let sp = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    let mut removed = 0u64;
    {
        let mut stmt = sp
            .prepare("DELETE FROM malware_incremental_cache WHERE canonical_path = ?1")
            .map_err(map_sqlite_err)?;
        for path in paths {
            let count = stmt.execute(params![path]).map_err(map_sqlite_err)?;
            removed = removed.saturating_add(count as u64);
        }
    }
    sp.commit().map_err(map_sqlite_err)?;
    Ok(removed)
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

/// 幂等写入单条实时恶意威胁告警：活跃告警去重刷新、增量扫描不复活已忽略告警、隔离后再次落地生成新告警。
pub fn upsert_realtime_alert(
    conn: &Connection,
    alert: &RealtimeMalwareAlert,
    max_alerts: usize,
) -> Result<RealtimeMalwareAlert, DomainError> {
    let latest_match =
        find_latest_alert_by_target(conn, &alert.threat.file_path, &alert.threat.sha256_hex)?;
    let stored = match latest_match {
        Some(mut prev) if !prev.acknowledged && !prev.quarantined => {
            prev.detected_at_epoch_secs = alert.detected_at_epoch_secs;
            prev.source = alert.source;
            prev.threat = alert.threat.clone();
            prev
        }
        Some(prev)
            if prev.acknowledged
                && !prev.quarantined
                && alert.source == RealtimeAlertSource::PeriodicIncremental =>
        {
            return Ok(prev);
        }
        Some(_) => {
            let mut fresh = alert.clone();
            if alert_id_exists(conn, &fresh.id)? {
                fresh.id = next_unique_id("rta");
            }
            fresh.acknowledged = false;
            fresh.quarantined = false;
            fresh
        }
        None => alert.clone(),
    };

    let file_path_norm = normalize_reconcile_path(&stored.threat.file_path);
    let sha_lower = stored.threat.sha256_hex.to_ascii_lowercase();
    let json = serde_json::to_string(&stored)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    conn.execute(
        "INSERT INTO malware_realtime_alerts
            (id, alert_json, detected_at_epoch_secs, acknowledged, quarantined, file_path_norm, sha256_hex)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            alert_json = excluded.alert_json,
            detected_at_epoch_secs = excluded.detected_at_epoch_secs,
            acknowledged = excluded.acknowledged,
            quarantined = excluded.quarantined,
            file_path_norm = excluded.file_path_norm,
            sha256_hex = excluded.sha256_hex",
        params![
            stored.id,
            json,
            stored.detected_at_epoch_secs,
            i64::from(stored.acknowledged),
            i64::from(stored.quarantined),
            file_path_norm,
            sha_lower,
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

/// 按索引快速将匹配指定规范路径或 SHA-256 摘要的未处置实时告警标记为已隔离或已加白确认。
pub fn mark_realtime_alerts_resolved_for_target(
    conn: &Connection,
    file_path: &str,
    sha256_hex: &str,
    quarantined: bool,
) -> Result<u32, DomainError> {
    let target_norm = normalize_reconcile_path(file_path);
    let sha_lower = sha256_hex.trim().to_ascii_lowercase();
    if target_norm.is_empty() && file_path.is_empty() && sha_lower.is_empty() {
        return Ok(0);
    }
    let candidates = query_candidate_alerts_by_target(conn, &target_norm, &sha_lower)?;
    let mut updated = 0u32;
    for mut alert in candidates {
        let alert_norm = normalize_reconcile_path(&alert.threat.file_path);
        let path_match = (!target_norm.is_empty() && alert_norm == target_norm)
            || (!file_path.is_empty() && alert.threat.file_path == file_path);
        let hash_match =
            !sha_lower.is_empty() && alert.threat.sha256_hex.eq_ignore_ascii_case(&sha_lower);
        if !(path_match || hash_match) {
            continue;
        }
        let next_quarantined = alert.quarantined || quarantined;
        if alert.acknowledged && alert.quarantined == next_quarantined {
            continue;
        }
        alert.acknowledged = true;
        alert.quarantined = next_quarantined;
        update_resolved_alert_row(conn, &alert, &alert_norm)?;
        updated = updated.saturating_add(1);
    }
    Ok(updated)
}

/// 在单事务内批量消解多条已移除规范路径对应的未处置实时恶意软件告警，避免逐路径全表扫描。
pub fn mark_realtime_alerts_resolved_for_targets(
    conn: &Connection,
    normalized_paths: &[String],
    quarantined: bool,
) -> Result<u32, DomainError> {
    if normalized_paths.is_empty() {
        return Ok(0);
    }
    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    let mut updated = 0u32;
    for path in normalized_paths {
        let norm = normalize_reconcile_path(path);
        if norm.is_empty() {
            continue;
        }
        let candidates = query_candidate_alerts_by_target(&tx, &norm, "")?;
        for mut alert in candidates {
            let alert_norm = normalize_reconcile_path(&alert.threat.file_path);
            if alert_norm != norm {
                continue;
            }
            let next_quarantined = alert.quarantined || quarantined;
            if alert.acknowledged && alert.quarantined == next_quarantined {
                continue;
            }
            alert.acknowledged = true;
            alert.quarantined = next_quarantined;
            update_resolved_alert_row(&tx, &alert, &alert_norm)?;
            updated = updated.saturating_add(1);
        }
    }
    tx.commit().map_err(map_sqlite_err)?;
    Ok(updated)
}

/// 按规范路径或哈希索引查询可能命中的实时告警行（兼容尚未回填索引列的旧记录）。
fn query_candidate_alerts_by_target(
    conn: &Connection,
    target_norm: &str,
    sha_lower: &str,
) -> Result<Vec<RealtimeMalwareAlert>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT alert_json FROM malware_realtime_alerts
             WHERE ((?1 != '' AND file_path_norm = ?1)
                 OR (?2 != '' AND sha256_hex = ?2)
                 OR file_path_norm = '')
             ORDER BY detected_at_epoch_secs DESC, id DESC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![target_norm, sha_lower], |row| {
            row.get::<_, String>(0)
        })
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for raw in rows.flatten() {
        if let Ok(parsed) = serde_json::from_str::<RealtimeMalwareAlert>(&raw) {
            out.push(parsed);
        }
    }
    Ok(out)
}

/// 更新单条已解决实时告警的 JSON 快照、状态标志位与规范路径/哈希索引列。
fn update_resolved_alert_row(
    conn: &Connection,
    alert: &RealtimeMalwareAlert,
    alert_norm: &str,
) -> Result<(), DomainError> {
    let json = serde_json::to_string(alert)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    let sha_lower = alert.threat.sha256_hex.to_ascii_lowercase();
    conn.execute(
        "UPDATE malware_realtime_alerts
         SET alert_json = ?1, acknowledged = 1, quarantined = ?2,
             file_path_norm = ?3, sha256_hex = ?4
         WHERE id = ?5",
        params![
            json,
            i64::from(alert.quarantined),
            alert_norm,
            sha_lower,
            alert.id
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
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

/// 按索引查找同规范目标路径与哈希的最新持久化告警记录（按检出时间倒序）。
fn find_latest_alert_by_target(
    conn: &Connection,
    file_path: &str,
    sha256_hex: &str,
) -> Result<Option<RealtimeMalwareAlert>, DomainError> {
    let target_norm = normalize_reconcile_path(file_path);
    let sha_lower = sha256_hex.trim().to_ascii_lowercase();
    let candidates = query_candidate_alerts_by_target(conn, &target_norm, &sha_lower)?;
    Ok(candidates.into_iter().find(|item| {
        let item_norm = normalize_reconcile_path(&item.threat.file_path);
        let path_match = (!target_norm.is_empty() && item_norm == target_norm)
            || item.threat.file_path == file_path;
        path_match && item.threat.sha256_hex.eq_ignore_ascii_case(&sha_lower)
    }))
}

/// 判断给定告警唯一标识符是否已存在于持久化告警表中。
fn alert_id_exists(conn: &Connection, id: &str) -> Result<bool, DomainError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM malware_realtime_alerts WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    Ok(exists.is_some())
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
#[path = "realtime_protection_store_tests.rs"]
mod tests;
