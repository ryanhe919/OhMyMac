//! 实现用户操作历史记录的持久化写入、按模块分页查询与统计汇总。

use omm_domain::{
    ActivityEvent, ActivityModule, ActivityStatus, ActivitySummary, DomainError,
    ModuleActivityTotal, NewActivityEvent, validate_new_activity,
};
use rusqlite::{Connection, Row, params};

use crate::schema::map_sqlite_err;
use crate::{next_unique_id, now_epoch_secs};

const DEFAULT_ACTIVITY_LIMIT: u32 = 50; // 默认单次查询返回的历史记录条数上限
const MAX_ACTIVITY_LIMIT: u32 = 1_000; // 单次历史查询允许的最大条数上限

/// 将单条校验通过的活动事件写入数据库并返回完整记录。
pub fn record_activity(
    conn: &Connection,
    input: NewActivityEvent,
) -> Result<ActivityEvent, DomainError> {
    validate_new_activity(&input)?;
    let created_at = now_epoch_secs();
    let event = ActivityEvent {
        id: next_unique_id("act"),
        module: input.module,
        action: input.action.trim().to_string(),
        title: input.title.trim().to_string(),
        detail: input
            .detail
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        reclaimed_bytes: input.reclaimed_bytes,
        item_count: input.item_count,
        status: input.status,
        created_at_epoch_secs: created_at,
    };

    conn.execute(
        "INSERT INTO activity_events (
            id, module, action, title, detail,
            reclaimed_bytes, item_count, status, created_at_epoch_secs
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            event.id,
            event.module.id(),
            event.action,
            event.title,
            event.detail,
            i64::try_from(event.reclaimed_bytes).unwrap_or(i64::MAX),
            i64::from(event.item_count),
            event.status.id(),
            event.created_at_epoch_secs,
        ],
    )
    .map_err(map_sqlite_err)?;

    Ok(event)
}

/// 按时间倒序分页读取操作历史记录并支持按功能模块过滤。
pub fn list_activities(
    conn: &Connection,
    limit: u32,
    module: Option<ActivityModule>,
) -> Result<Vec<ActivityEvent>, DomainError> {
    let bounded_limit = if limit == 0 {
        DEFAULT_ACTIVITY_LIMIT
    } else {
        limit.min(MAX_ACTIVITY_LIMIT)
    };

    if let Some(filter_module) = module {
        let mut stmt = conn
            .prepare(
                "SELECT id, module, action, title, detail,
                        reclaimed_bytes, item_count, status, created_at_epoch_secs
                 FROM activity_events
                 WHERE module = ?1
                 ORDER BY created_at_epoch_secs DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                params![filter_module.id(), i64::from(bounded_limit)],
                map_activity_row,
            )
            .map_err(map_sqlite_err)?;
        collect_activity_rows(rows)
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT id, module, action, title, detail,
                        reclaimed_bytes, item_count, status, created_at_epoch_secs
                 FROM activity_events
                 ORDER BY created_at_epoch_secs DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![i64::from(bounded_limit)], map_activity_row)
            .map_err(map_sqlite_err)?;
        collect_activity_rows(rows)
    }
}

/// 聚合计算全部历史活动次数、累计释放字节数及按模块拆分统计。
pub fn activity_summary(conn: &Connection) -> Result<ActivitySummary, DomainError> {
    let (total_events, total_reclaimed, total_items, last_activity): (i64, i64, i64, Option<i64>) =
        conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(reclaimed_bytes), 0),
                    COALESCE(SUM(item_count), 0),
                    MAX(created_at_epoch_secs)
             FROM activity_events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(map_sqlite_err)?;

    let mut stmt = conn
        .prepare(
            "SELECT module, COUNT(*), COALESCE(SUM(reclaimed_bytes), 0)
             FROM activity_events
             GROUP BY module
             ORDER BY COALESCE(SUM(reclaimed_bytes), 0) DESC, module ASC",
        )
        .map_err(map_sqlite_err)?;

    let mut module_totals = Vec::new();
    let rows = stmt
        .query_map([], |row| {
            let module_raw: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            let reclaimed: i64 = row.get(2)?;
            Ok((module_raw, count, reclaimed))
        })
        .map_err(map_sqlite_err)?;

    for item in rows {
        let (module_raw, count, reclaimed) = item.map_err(map_sqlite_err)?;
        if let Some(module) = ActivityModule::from_id(&module_raw) {
            module_totals.push(ModuleActivityTotal {
                module,
                event_count: u32::try_from(count).unwrap_or(u32::MAX),
                reclaimed_bytes: u64::try_from(reclaimed.max(0)).unwrap_or(0),
            });
        }
    }

    Ok(ActivitySummary {
        total_events: u32::try_from(total_events.max(0)).unwrap_or(u32::MAX),
        total_reclaimed_bytes: u64::try_from(total_reclaimed.max(0)).unwrap_or(0),
        total_items_processed: u64::try_from(total_items.max(0)).unwrap_or(0),
        last_activity_epoch_secs: last_activity,
        module_totals,
    })
}

/// 清空全部持久化操作历史记录并返回删除条数。
pub fn clear_activities(conn: &Connection) -> Result<u64, DomainError> {
    let removed = conn
        .execute("DELETE FROM activity_events", [])
        .map_err(map_sqlite_err)?;
    Ok(u64::try_from(removed).unwrap_or(0))
}

/// 将查询结果行集合解码为活动记录列表。
fn collect_activity_rows<F>(
    rows: rusqlite::MappedRows<'_, F>,
) -> Result<Vec<ActivityEvent>, DomainError>
where
    F: FnMut(&Row<'_>) -> rusqlite::Result<ActivityEvent>,
{
    let mut events = Vec::new();
    for row in rows {
        events.push(row.map_err(map_sqlite_err)?);
    }
    Ok(events)
}

/// 将单行数据库记录映射为领域活动事件结构体。
fn map_activity_row(row: &Row<'_>) -> rusqlite::Result<ActivityEvent> {
    let module_raw: String = row.get(1)?;
    let status_raw: String = row.get(7)?;
    let reclaimed_raw: i64 = row.get(5)?;
    let count_raw: i64 = row.get(6)?;

    Ok(ActivityEvent {
        id: row.get(0)?,
        module: ActivityModule::from_id(&module_raw).unwrap_or(ActivityModule::System),
        action: row.get(2)?,
        title: row.get(3)?,
        detail: row.get(4)?,
        reclaimed_bytes: u64::try_from(reclaimed_raw.max(0)).unwrap_or(0),
        item_count: u32::try_from(count_raw.max(0)).unwrap_or(0),
        status: ActivityStatus::from_id(&status_raw).unwrap_or(ActivityStatus::Succeeded),
        created_at_epoch_secs: row.get(8)?,
    })
}
