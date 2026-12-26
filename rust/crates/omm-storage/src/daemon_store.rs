//! 实现后台健康告警配置、告警记录、防骚扰冷却、只读定时任务规则及废纸篓残留提议的 SQLite 持久化读写。

use omm_domain::{
    AssociatedArtifact, DomainError, HealthAlertConfig, HealthAlertEvent, HealthAlertKind,
    ScheduledTaskKind, ScheduledTaskRule, ScheduledTaskRunResult, TrashAppLeftoverOffer,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::daemon_trash_store::{
    dismiss_trash_app_leftover_offer_in, list_trash_app_leftover_offers_in,
    trash_offer_app_path_in, update_trash_app_leftover_offer_paths_in,
    upsert_trash_app_leftover_offer_in,
};
use crate::schema::map_sqlite_err;
use crate::{SqliteStorage, next_unique_id, now_epoch_secs};

pub const MAX_HEALTH_ALERTS: usize = 200; // 后台健康告警历史表允许保留的最大记录条数
pub const MAX_SCHEDULED_TASK_RUNS: usize = 100; // 定时计划任务执行历史表允许保留的最大记录条数
pub const MAX_TRASH_LEFTOVER_OFFERS: usize = 50; // 废纸篓应用卸载残留提议表允许保留的最大条数
const DEFAULT_QUERY_LIMIT: u32 = 100; // 持久化列表查询缺省条数上限

impl SqliteStorage {
    /// 读取持久化保存的后台健康告警配置并执行上下界安全规整。
    pub fn load_health_alert_config(&self) -> Result<HealthAlertConfig, DomainError> {
        self.with_conn(load_health_alert_config_in)
    }

    /// 规整并持久化保存后台健康告警配置。
    pub fn save_health_alert_config(
        &self,
        config: HealthAlertConfig,
    ) -> Result<HealthAlertConfig, DomainError> {
        self.with_conn(|conn| save_health_alert_config_in(conn, &config))
    }

    /// 按创建时间倒序读取持久化的后台健康告警列表。
    pub fn list_health_alerts(
        &self,
        limit: u32,
        active_only: bool,
    ) -> Result<Vec<HealthAlertEvent>, DomainError> {
        self.with_conn(|conn| list_health_alerts_in(conn, limit, active_only))
    }

    /// 幂等写入单条后台健康告警并按 200 条上限裁剪最旧记录。
    pub fn upsert_health_alert(
        &self,
        alert: &HealthAlertEvent,
    ) -> Result<HealthAlertEvent, DomainError> {
        self.with_conn(|conn| upsert_health_alert_in(conn, alert, MAX_HEALTH_ALERTS))
    }

    /// 按事件编号读取单条持久化后台健康告警记录。
    pub fn get_health_alert_by_id(
        &self,
        alert_id: &str,
    ) -> Result<Option<HealthAlertEvent>, DomainError> {
        self.with_conn(|conn| get_health_alert_by_id_in(conn, alert_id))
    }

    /// 将指定后台健康告警标记为已确认忽略。
    pub fn acknowledge_health_alert(&self, alert_id: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| acknowledge_health_alert_in(conn, alert_id))
    }

    /// 批量将匹配指定告警类别与主题键的全部未确认后台健康告警标记为已确认。
    pub fn acknowledge_health_alerts_by_subject(
        &self,
        kind: HealthAlertKind,
        subject_key: &str,
    ) -> Result<u32, DomainError> {
        self.with_conn(|conn| acknowledge_health_alerts_by_subject_in(conn, kind, subject_key))
    }

    /// 查询指定告警类别与主题键最近一次触发通知的 Unix 秒级时间戳。
    pub fn get_alert_cooldown(
        &self,
        kind: HealthAlertKind,
        subject_key: &str,
    ) -> Result<Option<i64>, DomainError> {
        self.with_conn(|conn| get_alert_cooldown_in(conn, kind, subject_key))
    }

    /// 记录指定告警类别与主题键的最新通知触发时间戳。
    pub fn set_alert_cooldown(
        &self,
        kind: HealthAlertKind,
        subject_key: &str,
        epoch_secs: i64,
    ) -> Result<(), DomainError> {
        self.with_conn(|conn| set_alert_cooldown_in(conn, kind, subject_key, epoch_secs))
    }

    /// 查询全部只读定时计划任务规则，首次访问时自动补齐两条默认关闭规则。
    pub fn list_scheduled_task_rules(&self) -> Result<Vec<ScheduledTaskRule>, DomainError> {
        self.with_conn(list_scheduled_task_rules_in)
    }

    /// 强制固化只读标志并持久化保存单条定时计划任务规则。
    pub fn save_scheduled_task_rule(
        &self,
        rule: ScheduledTaskRule,
    ) -> Result<ScheduledTaskRule, DomainError> {
        self.with_conn(|conn| save_scheduled_task_rule_in(conn, &rule))
    }

    /// 写入单条定时计划任务执行记录并按 100 条上限裁剪最旧记录。
    pub fn record_scheduled_task_run(
        &self,
        result: &ScheduledTaskRunResult,
    ) -> Result<ScheduledTaskRunResult, DomainError> {
        self.with_conn(|conn| record_scheduled_task_run_in(conn, result, MAX_SCHEDULED_TASK_RUNS))
    }

    /// 按执行开始时间倒序查询定时计划任务历史执行记录。
    pub fn list_scheduled_task_runs(
        &self,
        limit: u32,
    ) -> Result<Vec<ScheduledTaskRunResult>, DomainError> {
        self.with_conn(|conn| list_scheduled_task_runs_in(conn, limit))
    }

    /// 幂等写入废纸篓应用残留提议（过滤受保护路径）并按 50 条上限裁剪最旧记录。
    pub fn upsert_trash_app_leftover_offer(
        &self,
        offer: &TrashAppLeftoverOffer,
    ) -> Result<TrashAppLeftoverOffer, DomainError> {
        self.with_conn(|conn| {
            upsert_trash_app_leftover_offer_in(conn, offer, MAX_TRASH_LEFTOVER_OFFERS)
        })
    }

    /// 按发现时间倒序查询废纸篓应用卸载残留提议列表。
    pub fn list_trash_app_leftover_offers(
        &self,
        active_only: bool,
    ) -> Result<Vec<TrashAppLeftoverOffer>, DomainError> {
        self.with_conn(|conn| list_trash_app_leftover_offers_in(conn, active_only))
    }

    /// 查询指定废纸篓应用残留提议编号对应的废纸篓 `.app` 路径。
    pub fn trash_offer_app_path(&self, offer_id: &str) -> Result<Option<String>, DomainError> {
        self.with_conn(|conn| trash_offer_app_path_in(conn, offer_id))
    }

    /// 更新指定废纸篓应用残留提议的存活残留路径集合并重算可清理字节总量。
    pub fn update_trash_app_leftover_offer_paths(
        &self,
        offer_id: &str,
        remaining_paths: &[AssociatedArtifact],
    ) -> Result<bool, DomainError> {
        self.with_conn(|conn| {
            update_trash_app_leftover_offer_paths_in(conn, offer_id, remaining_paths)
        })
    }

    /// 将指定废纸篓应用残留提议标记为已忽略或已处理。
    pub fn dismiss_trash_app_leftover_offer(&self, offer_id: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| dismiss_trash_app_leftover_offer_in(conn, offer_id))
    }
}

/// 从连接读取后台健康告警配置并在缺失时返回安全默认配置。
fn load_health_alert_config_in(conn: &Connection) -> Result<HealthAlertConfig, DomainError> {
    let raw_json: Option<String> = conn
        .query_row(
            "SELECT config_json FROM daemon_health_alert_config WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some(json) = raw_json else {
        return Ok(HealthAlertConfig::default());
    };
    let parsed = serde_json::from_str::<HealthAlertConfig>(&json).unwrap_or_default();
    Ok(parsed.sanitized())
}

/// 规整并持久化保存后台健康告警配置单行记录。
fn save_health_alert_config_in(
    conn: &Connection,
    config: &HealthAlertConfig,
) -> Result<HealthAlertConfig, DomainError> {
    let sanitized = config.sanitized();
    let payload = serde_json::to_string(&sanitized)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    conn.execute(
        "INSERT INTO daemon_health_alert_config (id, config_json, updated_at_epoch_secs)
         VALUES (1, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET
             config_json = excluded.config_json,
             updated_at_epoch_secs = excluded.updated_at_epoch_secs",
        params![payload, now_epoch_secs()],
    )
    .map_err(map_sqlite_err)?;
    Ok(sanitized)
}

/// 按时间倒序读取后台健康告警事件并按需仅返回未确认告警。
fn list_health_alerts_in(
    conn: &Connection,
    limit: u32,
    active_only: bool,
) -> Result<Vec<HealthAlertEvent>, DomainError> {
    let resolved_limit = if limit == 0 {
        DEFAULT_QUERY_LIMIT
    } else {
        limit.min(MAX_HEALTH_ALERTS as u32)
    };
    let sql = if active_only {
        "SELECT alert_json, acknowledged FROM daemon_health_alerts
         WHERE acknowledged = 0
         ORDER BY created_at_epoch_secs DESC, id DESC
         LIMIT ?1"
    } else {
        "SELECT alert_json, acknowledged FROM daemon_health_alerts
         ORDER BY created_at_epoch_secs DESC, id DESC
         LIMIT ?1"
    };
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![i64::from(resolved_limit)], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (json, ack_flag) = row.map_err(map_sqlite_err)?;
        if let Ok(mut event) = serde_json::from_str::<HealthAlertEvent>(&json) {
            event.acknowledged = ack_flag != 0;
            out.push(event);
        }
    }
    Ok(out)
}

/// 幂等插入或更新单条后台健康告警并按指定最大条数裁剪最旧行。
pub(crate) fn upsert_health_alert_in(
    conn: &Connection,
    alert: &HealthAlertEvent,
    max_rows: usize,
) -> Result<HealthAlertEvent, DomainError> {
    let mut stored = alert.clone();
    if stored.id.trim().is_empty() {
        stored.id = next_unique_id("halert");
    }
    let payload = serde_json::to_string(&stored)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    let ack_int = i64::from(stored.acknowledged);
    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    tx.execute(
        "INSERT INTO daemon_health_alerts (id, alert_json, created_at_epoch_secs, acknowledged)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
             alert_json = excluded.alert_json,
             created_at_epoch_secs = excluded.created_at_epoch_secs,
             acknowledged = excluded.acknowledged",
        params![stored.id, payload, stored.created_at_epoch_secs, ack_int],
    )
    .map_err(map_sqlite_err)?;
    tx.execute(
        "DELETE FROM daemon_health_alerts
         WHERE id NOT IN (
             SELECT id FROM daemon_health_alerts
             ORDER BY created_at_epoch_secs DESC, id DESC
             LIMIT ?1
         )",
        params![max_rows as i64],
    )
    .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(stored)
}

/// 按事件编号查询单条后台健康告警并同步其已确认标志位。
fn get_health_alert_by_id_in(
    conn: &Connection,
    alert_id: &str,
) -> Result<Option<HealthAlertEvent>, DomainError> {
    let trimmed = alert_id.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT alert_json, acknowledged FROM daemon_health_alerts WHERE id = ?1",
            params![trimmed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some((raw_json, ack_flag)) = row else {
        return Ok(None);
    };
    let Ok(mut event) = serde_json::from_str::<HealthAlertEvent>(&raw_json) else {
        return Ok(None);
    };
    event.acknowledged = ack_flag != 0;
    Ok(Some(event))
}

/// 标记指定后台健康告警为已确认并同步更新其 JSON 载荷。
fn acknowledge_health_alert_in(conn: &Connection, alert_id: &str) -> Result<bool, DomainError> {
    let trimmed = alert_id.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let existing: Option<String> = conn
        .query_row(
            "SELECT alert_json FROM daemon_health_alerts WHERE id = ?1",
            params![trimmed],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some(raw_json) = existing else {
        return Ok(false);
    };
    let next_json = match serde_json::from_str::<HealthAlertEvent>(&raw_json) {
        Ok(mut event) => {
            event.acknowledged = true;
            serde_json::to_string(&event).unwrap_or(raw_json)
        }
        Err(_) => raw_json,
    };
    let changed = conn
        .execute(
            "UPDATE daemon_health_alerts SET acknowledged = 1, alert_json = ?2 WHERE id = ?1",
            params![trimmed, next_json],
        )
        .map_err(map_sqlite_err)?;
    Ok(changed > 0)
}

/// 批量确认匹配指定告警类别与主题键的全部活跃后台健康告警。
fn acknowledge_health_alerts_by_subject_in(
    conn: &Connection,
    kind: HealthAlertKind,
    subject_key: &str,
) -> Result<u32, DomainError> {
    let trimmed = subject_key.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let mut stmt = conn
        .prepare("SELECT id, alert_json FROM daemon_health_alerts WHERE acknowledged = 0")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(map_sqlite_err)?;

    let mut matched = Vec::new();
    for row in rows {
        let (id, raw_json) = row.map_err(map_sqlite_err)?;
        if let Ok(mut event) = serde_json::from_str::<HealthAlertEvent>(&raw_json)
            && event.kind == kind
            && event.subject_key == trimmed
        {
            event.acknowledged = true;
            let next_json = serde_json::to_string(&event).unwrap_or(raw_json);
            matched.push((id, next_json));
        }
    }
    drop(stmt);

    let mut updated = 0u32;
    for (id, next_json) in matched {
        let changed = conn
            .execute(
                "UPDATE daemon_health_alerts SET acknowledged = 1, alert_json = ?2 WHERE id = ?1",
                params![id, next_json],
            )
            .map_err(map_sqlite_err)?;
        if changed > 0 {
            updated = updated.saturating_add(1);
        }
    }
    Ok(updated)
}

/// 查询指定告警类别与主题键最近一次触发通知的时间戳。
fn get_alert_cooldown_in(
    conn: &Connection,
    kind: HealthAlertKind,
    subject_key: &str,
) -> Result<Option<i64>, DomainError> {
    conn.query_row(
        "SELECT last_notified_epoch_secs FROM daemon_alert_cooldowns
         WHERE alert_kind = ?1 AND subject_key = ?2",
        params![kind.as_str(), subject_key],
        |row| row.get(0),
    )
    .optional()
    .map_err(map_sqlite_err)
}

/// 幂等更新指定告警类别与主题键的最新通知触发时间戳。
fn set_alert_cooldown_in(
    conn: &Connection,
    kind: HealthAlertKind,
    subject_key: &str,
    epoch_secs: i64,
) -> Result<(), DomainError> {
    conn.execute(
        "INSERT INTO daemon_alert_cooldowns (alert_kind, subject_key, last_notified_epoch_secs)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(alert_kind, subject_key) DO UPDATE SET
             last_notified_epoch_secs = excluded.last_notified_epoch_secs",
        params![kind.as_str(), subject_key, epoch_secs],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

/// 读取全部定时计划任务规则并在缺失任一内置任务时自动补齐默认规则。
fn list_scheduled_task_rules_in(conn: &Connection) -> Result<Vec<ScheduledTaskRule>, DomainError> {
    ensure_default_scheduled_rules_in(conn)?;
    let mut stmt = conn
        .prepare("SELECT rule_json FROM scheduled_task_rules ORDER BY kind ASC")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_sqlite_err)?;

    let mut rules = Vec::new();
    for row in rows {
        let json = row.map_err(map_sqlite_err)?;
        if let Ok(parsed) = serde_json::from_str::<ScheduledTaskRule>(&json) {
            rules.push(parsed.sanitized());
        }
    }
    rules.sort_by_key(|r| match r.kind {
        ScheduledTaskKind::SmartCareSilentScan => 0u8,
        ScheduledTaskKind::MalwareRuleDbCheck => 1u8,
    });
    Ok(rules)
}

/// 确保两条默认关闭的只读计划任务规则在表中均已初始化。
fn ensure_default_scheduled_rules_in(conn: &Connection) -> Result<(), DomainError> {
    let defaults = [
        ScheduledTaskRule::default_smart_care(),
        ScheduledTaskRule::default_malware_rule_check(),
    ];
    for rule in defaults {
        let payload = serde_json::to_string(&rule)
            .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO scheduled_task_rules (id, kind, rule_json, updated_at_epoch_secs)
             VALUES (?1, ?2, ?3, ?4)",
            params![rule.id, rule.kind.as_str(), payload, now_epoch_secs()],
        )
        .map_err(map_sqlite_err)?;
    }
    Ok(())
}

/// 强制固化只读标志后按任务类别幂等保存单条计划任务规则。
fn save_scheduled_task_rule_in(
    conn: &Connection,
    rule: &ScheduledTaskRule,
) -> Result<ScheduledTaskRule, DomainError> {
    let sanitized = rule.sanitized();
    let payload = serde_json::to_string(&sanitized)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    conn.execute(
        "INSERT INTO scheduled_task_rules (id, kind, rule_json, updated_at_epoch_secs)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(kind) DO UPDATE SET
             id = excluded.id,
             rule_json = excluded.rule_json,
             updated_at_epoch_secs = excluded.updated_at_epoch_secs",
        params![
            sanitized.id,
            sanitized.kind.as_str(),
            payload,
            now_epoch_secs()
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(sanitized)
}

/// 写入单条定时计划任务执行结果（强制零删除计数）并按容量上限裁剪最旧行。
pub(crate) fn record_scheduled_task_run_in(
    conn: &Connection,
    result: &ScheduledTaskRunResult,
    max_rows: usize,
) -> Result<ScheduledTaskRunResult, DomainError> {
    if result.files_deleted_count != 0 {
        return Err(DomainError::InvalidArgument(
            "scheduled task runs are strictly read-only and must never delete files".to_string(),
        ));
    }
    let row_id = next_unique_id("srun");
    let payload = serde_json::to_string(result)
        .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
    let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
    tx.execute(
        "INSERT INTO scheduled_task_runs (id, rule_id, run_json, started_at_epoch_secs)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            row_id,
            result.rule_id,
            payload,
            result.started_at_epoch_secs
        ],
    )
    .map_err(map_sqlite_err)?;
    tx.execute(
        "DELETE FROM scheduled_task_runs
         WHERE id NOT IN (
             SELECT id FROM scheduled_task_runs
             ORDER BY started_at_epoch_secs DESC, id DESC
             LIMIT ?1
         )",
        params![max_rows as i64],
    )
    .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(result.clone())
}

/// 按开始时间倒序查询持久化保存的定时计划任务执行记录。
fn list_scheduled_task_runs_in(
    conn: &Connection,
    limit: u32,
) -> Result<Vec<ScheduledTaskRunResult>, DomainError> {
    let resolved_limit = if limit == 0 {
        DEFAULT_QUERY_LIMIT
    } else {
        limit.min(MAX_SCHEDULED_TASK_RUNS as u32)
    };
    let mut stmt = conn
        .prepare(
            "SELECT run_json FROM scheduled_task_runs
             ORDER BY started_at_epoch_secs DESC, id DESC
             LIMIT ?1",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![i64::from(resolved_limit)], |row| {
            row.get::<_, String>(0)
        })
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let json = row.map_err(map_sqlite_err)?;
        if let Ok(mut parsed) = serde_json::from_str::<ScheduledTaskRunResult>(&json) {
            parsed.files_deleted_count = 0;
            out.push(parsed);
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "daemon_store_tests.rs"]
mod tests;
