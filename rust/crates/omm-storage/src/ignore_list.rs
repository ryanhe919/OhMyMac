//! 实现跨模块全局忽略清单的持久化增删查、命中判断与旧版清理规则迁移。

use omm_domain::{
    DomainError, IgnoreMatchKind, IgnoreRule, IgnoreScope, NewIgnoreRule, infer_ignore_match_kind,
    normalize_ignore_target,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::schema::map_sqlite_err;
use crate::{next_unique_id, now_epoch_secs};

const MAX_NOTE_LEN: usize = 512; // 忽略规则备注文本的最大允许长度

/// 按作用域查询当前持久化的忽略规则列表，未指定作用域时返回全量规则。
pub fn list_ignore_rules(
    conn: &Connection,
    scope: Option<IgnoreScope>,
) -> Result<Vec<IgnoreRule>, DomainError> {
    if let Some(filter_scope) = scope {
        let mut stmt = conn
            .prepare(
                "SELECT id, scope, match_kind, target, note, created_at_epoch_secs
                 FROM ignore_rules
                 WHERE scope = ?1
                 ORDER BY created_at_epoch_secs DESC, id DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![filter_scope.id()], map_ignore_row)
            .map_err(map_sqlite_err)?;
        collect_ignore_rows(rows)
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT id, scope, match_kind, target, note, created_at_epoch_secs
                 FROM ignore_rules
                 ORDER BY created_at_epoch_secs DESC, id DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt.query_map([], map_ignore_row).map_err(map_sqlite_err)?;
        collect_ignore_rows(rows)
    }
}

/// 幂等写入或更新单条忽略规则并返回持久化后的完整规则记录。
pub fn add_ignore_rule(conn: &Connection, input: NewIgnoreRule) -> Result<IgnoreRule, DomainError> {
    let normalized_target = normalize_ignore_target(input.match_kind, &input.target)?;
    let sanitized_note = sanitize_note(input.note)?;

    if let Some(existing) =
        find_rule_by_key(conn, input.scope, input.match_kind, &normalized_target)?
    {
        if sanitized_note.is_some() && sanitized_note != existing.note {
            conn.execute(
                "UPDATE ignore_rules SET note = ?1 WHERE id = ?2",
                params![sanitized_note, existing.id],
            )
            .map_err(map_sqlite_err)?;
            return Ok(IgnoreRule {
                note: sanitized_note,
                ..existing
            });
        }
        return Ok(existing);
    }

    let rule = IgnoreRule {
        id: next_unique_id("ign"),
        scope: input.scope,
        match_kind: input.match_kind,
        target: normalized_target,
        note: sanitized_note,
        created_at_epoch_secs: now_epoch_secs(),
    };

    conn.execute(
        "INSERT INTO ignore_rules (
            id, scope, match_kind, target, note, created_at_epoch_secs
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            rule.id,
            rule.scope.id(),
            rule.match_kind.id(),
            rule.target,
            rule.note,
            rule.created_at_epoch_secs,
        ],
    )
    .map_err(map_sqlite_err)?;

    Ok(rule)
}

/// 按唯一标识删除指定忽略规则并返回是否实际移除了记录。
pub fn remove_ignore_rule(conn: &Connection, id: &str) -> Result<bool, DomainError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidArgument(
            "ignore rule id cannot be empty".to_string(),
        ));
    }
    let removed = conn
        .execute("DELETE FROM ignore_rules WHERE id = ?1", params![trimmed])
        .map_err(map_sqlite_err)?;
    Ok(removed > 0)
}

/// 按作用域与规范化目标移除匹配的忽略规则。
pub fn remove_ignore_rule_by_target(
    conn: &Connection,
    scope: IgnoreScope,
    raw_target: &str,
) -> Result<bool, DomainError> {
    let trimmed = raw_target.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(false);
    }
    let removed = conn
        .execute(
            "DELETE FROM ignore_rules WHERE scope = ?1 AND target = ?2",
            params![scope.id(), trimmed],
        )
        .map_err(map_sqlite_err)?;
    Ok(removed > 0)
}

/// 判断给定作用域下的候选路径或标识是否被任意全局或对应作用域规则命中。
pub fn is_ignored(
    conn: &Connection,
    scope: IgnoreScope,
    candidate: &str,
) -> Result<bool, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, scope, match_kind, target, note, created_at_epoch_secs
             FROM ignore_rules
             WHERE scope = ?1 OR scope = ?2",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(
            params![IgnoreScope::Global.id(), scope.id()],
            map_ignore_row,
        )
        .map_err(map_sqlite_err)?;
    for row in rows {
        let rule = row.map_err(map_sqlite_err)?;
        if rule.matches(scope, candidate) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 将旧版深度清理配置文件中的忽略路径幂等迁移至数据库清理作用域。
pub fn migrate_legacy_cleanup_ignored_paths(
    conn: &Connection,
    legacy_paths: &[String],
) -> Result<u32, DomainError> {
    let mut inserted = 0u32;
    for raw in legacy_paths {
        let match_kind = infer_ignore_match_kind(raw);
        let Ok(normalized) = normalize_ignore_target(match_kind, raw) else {
            continue;
        };
        if find_rule_by_key(conn, IgnoreScope::Cleanup, match_kind, &normalized)?.is_some() {
            continue;
        }
        add_ignore_rule(
            conn,
            NewIgnoreRule {
                scope: IgnoreScope::Cleanup,
                match_kind,
                target: normalized,
                note: None,
            },
        )?;
        inserted = inserted.saturating_add(1);
    }
    Ok(inserted)
}

/// 按唯一组合键查询是否已存在完全一致的忽略规则。
fn find_rule_by_key(
    conn: &Connection,
    scope: IgnoreScope,
    match_kind: IgnoreMatchKind,
    normalized_target: &str,
) -> Result<Option<IgnoreRule>, DomainError> {
    conn.query_row(
        "SELECT id, scope, match_kind, target, note, created_at_epoch_secs
         FROM ignore_rules
         WHERE scope = ?1 AND match_kind = ?2 AND target = ?3",
        params![scope.id(), match_kind.id(), normalized_target],
        map_ignore_row,
    )
    .optional()
    .map_err(map_sqlite_err)
}

/// 校验并清理可选备注字段，过滤空白及空字节字符。
fn sanitize_note(note: Option<String>) -> Result<Option<String>, DomainError> {
    let Some(raw) = note else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "ignore rule note cannot contain NUL byte".to_string(),
        ));
    }
    if trimmed.len() > MAX_NOTE_LEN {
        return Err(DomainError::InvalidArgument(
            "ignore rule note exceeds maximum length".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// 将查询结果行集合解码为忽略规则列表。
fn collect_ignore_rows<F>(rows: rusqlite::MappedRows<'_, F>) -> Result<Vec<IgnoreRule>, DomainError>
where
    F: FnMut(&Row<'_>) -> rusqlite::Result<IgnoreRule>,
{
    let mut rules = Vec::new();
    for row in rows {
        rules.push(row.map_err(map_sqlite_err)?);
    }
    Ok(rules)
}

/// 将单行数据库记录映射为领域忽略规则结构体。
fn map_ignore_row(row: &Row<'_>) -> rusqlite::Result<IgnoreRule> {
    let scope_raw: String = row.get(1)?;
    let match_kind_raw: String = row.get(2)?;

    Ok(IgnoreRule {
        id: row.get(0)?,
        scope: IgnoreScope::from_id(&scope_raw).unwrap_or(IgnoreScope::Global),
        match_kind: IgnoreMatchKind::from_id(&match_kind_raw).unwrap_or(IgnoreMatchKind::ExactId),
        target: row.get(3)?,
        note: row.get(4)?,
        created_at_epoch_secs: row.get(5)?,
    })
}
