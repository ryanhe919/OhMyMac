//! 实现废纸篓 `.app` 卸载残留提议的 SQLite 持久化读写、受保护与管理员路径过滤及防复活忽略逻辑。

use omm_domain::{AssociatedArtifact, DomainError, TrashAppLeftoverOffer};
use rusqlite::{Connection, OptionalExtension, params};

use crate::next_unique_id;
use crate::schema::map_sqlite_err;

/// 幂等写入废纸篓应用卸载残留提议，剔除受保护及需管理员权限残留；同次忽略不复活，新删应用事件重置为活跃。
pub(crate) fn upsert_trash_app_leftover_offer_in(
    conn: &Connection,
    offer: &TrashAppLeftoverOffer,
    max_rows: usize,
) -> Result<TrashAppLeftoverOffer, DomainError> {
    let mut sanitized = sanitize_trash_offer(offer);
    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    let existing: Option<(String, i64, i64)> = tx
        .query_row(
            "SELECT id, detected_at_epoch_secs, dismissed
             FROM trash_app_leftover_offers
             WHERE trashed_app_path = ?1",
            params![sanitized.trashed_app_path],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;

    if let Some((existing_id, existing_detected_at, existing_dismissed)) = existing
        && existing_dismissed != 0
        && sanitized.id == existing_id
        && sanitized.detected_at_epoch_secs <= existing_detected_at
    {
        sanitized.id = existing_id;
        sanitized.dismissed = true;
    }

    let payload = serde_json::to_string(&sanitized)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    let dismissed_int = i64::from(sanitized.dismissed);

    tx.execute(
        "INSERT INTO trash_app_leftover_offers
            (id, trashed_app_path, offer_json, detected_at_epoch_secs, dismissed)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(trashed_app_path) DO UPDATE SET
             id = excluded.id,
             offer_json = excluded.offer_json,
             detected_at_epoch_secs = excluded.detected_at_epoch_secs,
             dismissed = excluded.dismissed",
        params![
            sanitized.id,
            sanitized.trashed_app_path,
            payload,
            sanitized.detected_at_epoch_secs,
            dismissed_int
        ],
    )
    .map_err(map_sqlite_err)?;
    tx.execute(
        "DELETE FROM trash_app_leftover_offers
         WHERE id NOT IN (
             SELECT id FROM trash_app_leftover_offers
             ORDER BY detected_at_epoch_secs DESC, id DESC
             LIMIT ?1
         )",
        params![max_rows as i64],
    )
    .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(sanitized)
}

/// 按发现时间倒序查询持久化保存的废纸篓应用卸载残留提议列表并重新计算安全字节总量。
pub(crate) fn list_trash_app_leftover_offers_in(
    conn: &Connection,
    active_only: bool,
) -> Result<Vec<TrashAppLeftoverOffer>, DomainError> {
    let sql = if active_only {
        "SELECT offer_json, dismissed FROM trash_app_leftover_offers
         WHERE dismissed = 0
         ORDER BY detected_at_epoch_secs DESC, id DESC"
    } else {
        "SELECT offer_json, dismissed FROM trash_app_leftover_offers
         ORDER BY detected_at_epoch_secs DESC, id DESC"
    };
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (json, dismissed_flag) = row.map_err(map_sqlite_err)?;
        if let Ok(mut offer) = serde_json::from_str::<TrashAppLeftoverOffer>(&json) {
            offer.dismissed = dismissed_flag != 0;
            offer
                .leftover_paths
                .retain(|item| !item.is_protected && !item.requires_admin);
            offer.total_leftover_bytes = sum_leftover_bytes(&offer);
            out.push(offer);
        }
    }
    Ok(out)
}

/// 查询指定废纸篓残留提议编号对应的废纸篓 `.app` 路径，供关联健康告警同步确认使用。
pub(crate) fn trash_offer_app_path_in(
    conn: &Connection,
    offer_id: &str,
) -> Result<Option<String>, DomainError> {
    let trimmed = offer_id.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    conn.query_row(
        "SELECT trashed_app_path FROM trash_app_leftover_offers WHERE id = ?1",
        params![trimmed],
        |row| row.get(0),
    )
    .optional()
    .map_err(map_sqlite_err)
}

/// 原地更新指定废纸篓应用残留提议的存活残留条目列表并重算安全字节总量。
pub(crate) fn update_trash_app_leftover_offer_paths_in(
    conn: &Connection,
    offer_id: &str,
    remaining_paths: &[AssociatedArtifact],
) -> Result<bool, DomainError> {
    let trimmed = offer_id.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let existing: Option<String> = conn
        .query_row(
            "SELECT offer_json FROM trash_app_leftover_offers WHERE id = ?1 AND dismissed = 0",
            params![trimmed],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some(raw_json) = existing else {
        return Ok(false);
    };
    let Ok(mut offer) = serde_json::from_str::<TrashAppLeftoverOffer>(&raw_json) else {
        return Ok(false);
    };
    offer.leftover_paths = remaining_paths
        .iter()
        .filter(|item| !item.is_protected && !item.requires_admin)
        .cloned()
        .collect();
    offer.total_leftover_bytes = sum_leftover_bytes(&offer);
    let next_json = serde_json::to_string(&offer)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    let changed = conn
        .execute(
            "UPDATE trash_app_leftover_offers SET offer_json = ?2 WHERE id = ?1 AND dismissed = 0",
            params![trimmed, next_json],
        )
        .map_err(map_sqlite_err)?;
    Ok(changed > 0)
}

/// 将指定废纸篓应用卸载残留提议标记为已处理或已忽略。
pub(crate) fn dismiss_trash_app_leftover_offer_in(
    conn: &Connection,
    offer_id: &str,
) -> Result<bool, DomainError> {
    let trimmed = offer_id.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let existing: Option<String> = conn
        .query_row(
            "SELECT offer_json FROM trash_app_leftover_offers WHERE id = ?1",
            params![trimmed],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some(raw_json) = existing else {
        return Ok(false);
    };
    let next_json = match serde_json::from_str::<TrashAppLeftoverOffer>(&raw_json) {
        Ok(mut offer) => {
            offer.dismissed = true;
            serde_json::to_string(&offer).unwrap_or(raw_json)
        }
        Err(_) => raw_json,
    };
    let changed = conn
        .execute(
            "UPDATE trash_app_leftover_offers SET dismissed = 1, offer_json = ?2 WHERE id = ?1",
            params![trimmed, next_json],
        )
        .map_err(map_sqlite_err)?;
    Ok(changed > 0)
}

/// 规整残留提议编号、剔除受保护及需管理员权限的残留条目并重新汇总可清理字节数。
fn sanitize_trash_offer(offer: &TrashAppLeftoverOffer) -> TrashAppLeftoverOffer {
    let mut sanitized = offer.clone();
    if sanitized.id.trim().is_empty() {
        sanitized.id = next_unique_id("trashoffer");
    }
    sanitized
        .leftover_paths
        .retain(|item| !item.is_protected && !item.requires_admin);
    sanitized.total_leftover_bytes = sum_leftover_bytes(&sanitized);
    sanitized
}

/// 以饱和加法重新汇总提议内所有可安全移至废纸篓的残留条目字节大小。
fn sum_leftover_bytes(offer: &TrashAppLeftoverOffer) -> u64 {
    offer.leftover_paths.iter().fold(0u64, |acc, item| {
        acc.saturating_add(item.size_bytes.unwrap_or(0))
    })
}
