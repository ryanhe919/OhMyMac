//! 实现扫描结果快照缓存与智能养护偏好设置的持久化读写。

use omm_domain::{DomainError, ScanSnapshotRecord, SmartCarePreferences};
use rusqlite::{Connection, OptionalExtension, params};

use crate::now_epoch_secs;
use crate::schema::map_sqlite_err;

const MAX_SNAPSHOT_KEY_LEN: usize = 128; // 快照缓存键名的最大允许长度

/// 写入或覆写指定键名对应的扫描结果快照。
pub fn save_scan_snapshot(
    conn: &Connection,
    key: &str,
    payload_json: &str,
) -> Result<ScanSnapshotRecord, DomainError> {
    let normalized_key = validate_snapshot_key(key)?;
    let updated_at = now_epoch_secs();
    conn.execute(
        "INSERT INTO scan_snapshots (snapshot_key, payload_json, updated_at_epoch_secs)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(snapshot_key) DO UPDATE SET
            payload_json = excluded.payload_json,
            updated_at_epoch_secs = excluded.updated_at_epoch_secs",
        params![normalized_key, payload_json, updated_at],
    )
    .map_err(map_sqlite_err)?;

    Ok(ScanSnapshotRecord {
        key: normalized_key,
        payload_json: payload_json.to_string(),
        updated_at_epoch_secs: updated_at,
    })
}

/// 按键名读取最近保存的扫描快照记录。
pub fn load_scan_snapshot(
    conn: &Connection,
    key: &str,
) -> Result<Option<ScanSnapshotRecord>, DomainError> {
    let normalized_key = validate_snapshot_key(key)?;
    conn.query_row(
        "SELECT snapshot_key, payload_json, updated_at_epoch_secs
         FROM scan_snapshots
         WHERE snapshot_key = ?1",
        params![normalized_key],
        |row| {
            Ok(ScanSnapshotRecord {
                key: row.get(0)?,
                payload_json: row.get(1)?,
                updated_at_epoch_secs: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(map_sqlite_err)
}

/// 删除指定键名对应的扫描快照并返回是否存在该记录。
pub fn delete_scan_snapshot(conn: &Connection, key: &str) -> Result<bool, DomainError> {
    let normalized_key = validate_snapshot_key(key)?;
    let removed = conn
        .execute(
            "DELETE FROM scan_snapshots WHERE snapshot_key = ?1",
            params![normalized_key],
        )
        .map_err(map_sqlite_err)?;
    Ok(removed > 0)
}

/// 读取当前持久化的智能养护偏好设置，未配置时返回默认值。
pub fn load_smart_care_preferences(conn: &Connection) -> Result<SmartCarePreferences, DomainError> {
    let row = conn
        .query_row(
            "SELECT include_cleanup, include_protection, include_performance,
                    include_updates, include_clutter, deep_scan_enabled
             FROM smart_care_preferences
             WHERE id = 1",
            [],
            |row| {
                Ok(SmartCarePreferences {
                    include_cleanup: row.get::<_, i64>(0)? != 0,
                    include_protection: row.get::<_, i64>(1)? != 0,
                    include_performance: row.get::<_, i64>(2)? != 0,
                    include_updates: row.get::<_, i64>(3)? != 0,
                    include_clutter: row.get::<_, i64>(4)? != 0,
                    deep_scan_enabled: row.get::<_, i64>(5)? != 0,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)?;

    Ok(row.unwrap_or_default())
}

/// 持久化保存智能养护偏好设置并返回保存结果。
pub fn save_smart_care_preferences(
    conn: &Connection,
    prefs: SmartCarePreferences,
) -> Result<SmartCarePreferences, DomainError> {
    let updated_at = now_epoch_secs();
    conn.execute(
        "INSERT INTO smart_care_preferences (
            id, include_cleanup, include_protection, include_performance,
            include_updates, include_clutter, deep_scan_enabled, updated_at_epoch_secs
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            include_cleanup = excluded.include_cleanup,
            include_protection = excluded.include_protection,
            include_performance = excluded.include_performance,
            include_updates = excluded.include_updates,
            include_clutter = excluded.include_clutter,
            deep_scan_enabled = excluded.deep_scan_enabled,
            updated_at_epoch_secs = excluded.updated_at_epoch_secs",
        params![
            i64::from(prefs.include_cleanup),
            i64::from(prefs.include_protection),
            i64::from(prefs.include_performance),
            i64::from(prefs.include_updates),
            i64::from(prefs.include_clutter),
            i64::from(prefs.deep_scan_enabled),
            updated_at,
        ],
    )
    .map_err(map_sqlite_err)?;

    Ok(prefs)
}

/// 校验并规范化扫描快照缓存键名。
fn validate_snapshot_key(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SNAPSHOT_KEY_LEN || trimmed.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "invalid snapshot key".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}
