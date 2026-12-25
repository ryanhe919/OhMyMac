//! 提供 Chromium、Firefox 与 Safari 浏览器 SQLite 数据库的只读统计与事务化选择性清理能力。

use std::fs;
use std::path::Path;
use std::time::Duration;

use omm_domain::{DomainError, cookie_host_matches_whitelist};
use rusqlite::{Connection, OpenFlags, params};

use crate::path_safety::{AtomicFileBackup, ensure_safe_regular_file};

const READ_BUSY_TIMEOUT_MS: u64 = 150; // 扫描阶段打开只读 SQLite 数据库的锁等待超时毫秒数
const WRITE_BUSY_TIMEOUT_MS: u64 = 3_000; // 清理阶段打开可写 SQLite 数据库的锁等待超时毫秒数

/// 标识受支持的浏览器 Cookie SQLite 表结构类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieTableKind {
    /// Chromium 内核浏览器的 `cookies (host_key)` 表。
    Chromium,
    /// Firefox 浏览器的 `moz_cookies (host)` 表。
    Firefox,
}

/// 标识受支持的非 Cookie 类浏览器 SQLite 清理目标类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteTraceKind {
    /// Chromium 浏览历史表集合。
    ChromiumHistory,
    /// Chromium 下载历史表集合。
    ChromiumDownloads,
    /// Chromium 搜索历史表集合。
    ChromiumSearchHistory,
    /// Chromium 自动填充与地址表集合。
    ChromiumAutofill,
    /// Firefox 浏览历史表集合（保留书签关联记录）。
    FirefoxHistory,
    /// Firefox 下载记录注解表。
    FirefoxDownloads,
    /// Firefox 搜索栏历史记录。
    FirefoxSearchHistory,
    /// Firefox 表单自动填充记录。
    FirefoxAutofill,
    /// Safari 浏览历史数据库表集合。
    SafariHistory,
}

/// 保存单库 Cookie 扫描统计结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CookieStats {
    /// 数据库中 Cookie 总行数。
    pub total_count: u64,
    /// 命中白名单域名集合的受保护 Cookie 行数。
    pub whitelisted_count: u64,
}

/// 保存单库选择性清理完成后的统计结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SqliteCleanStats {
    /// 实际删除的数据库记录行数。
    pub items_removed: u64,
    /// 受白名单保护而完整保留的 Cookie 行数。
    pub preserved_whitelisted: u64,
    /// 清理及整理后实际释放的磁盘字节数。
    pub bytes_reclaimed: u64,
}

/// 只读统计浏览器 Cookie 数据库中的总数及命中白名单的受保护数量。
pub fn inspect_sqlite_cookies(
    db_path: &Path,
    kind: CookieTableKind,
    whitelist: &[String],
) -> Result<CookieStats, DomainError> {
    let conn = open_readonly(db_path)?;
    let (table_name, select_sql) = match kind {
        CookieTableKind::Chromium => ("cookies", "SELECT host_key FROM cookies"),
        CookieTableKind::Firefox => ("moz_cookies", "SELECT host FROM moz_cookies"),
    };
    if !table_exists(&conn, table_name)? {
        return Ok(CookieStats::default());
    }
    let mut stmt = conn.prepare(select_sql).map_err(map_db_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_db_err)?;
    let mut stats = CookieStats::default();
    for host_res in rows {
        let host = host_res.map_err(map_db_err)?;
        stats.total_count = stats.total_count.saturating_add(1);
        if cookie_host_matches_whitelist(&host, whitelist) {
            stats.whitelisted_count = stats.whitelisted_count.saturating_add(1);
        }
    }
    Ok(stats)
}

/// 在同目录 0700 备份与事务保护下选择性清理未命中白名单的浏览器 Cookie 记录。
pub fn clean_sqlite_cookies(
    db_path: &Path,
    expected_root: &Path,
    kind: CookieTableKind,
    whitelist: &[String],
) -> Result<SqliteCleanStats, DomainError> {
    let canonical = ensure_safe_regular_file(db_path, expected_root)?;
    let size_before = file_size_bytes(&canonical);
    let backup = AtomicFileBackup::create(&canonical, true)?;

    let exec_result = execute_cookie_deletion(&canonical, kind, whitelist);
    match exec_result {
        Ok((removed, preserved)) => {
            let size_after = file_size_bytes(&canonical);
            backup.cleanup();
            Ok(SqliteCleanStats {
                items_removed: removed,
                preserved_whitelisted: preserved,
                bytes_reclaimed: size_before.saturating_sub(size_after),
            })
        }
        Err(err) => {
            let _ = backup.restore();
            backup.cleanup();
            Err(err)
        }
    }
}

/// 只读统计指定非 Cookie 浏览器隐私类别在 SQLite 数据库中的记录条数。
pub fn inspect_sqlite_trace_count(
    db_path: &Path,
    kind: SqliteTraceKind,
) -> Result<u64, DomainError> {
    let conn = open_readonly(db_path)?;
    match kind {
        SqliteTraceKind::ChromiumHistory => {
            count_if_exists(&conn, "urls", "SELECT COUNT(*) FROM urls")
        }
        SqliteTraceKind::ChromiumDownloads => {
            count_if_exists(&conn, "downloads", "SELECT COUNT(*) FROM downloads")
        }
        SqliteTraceKind::ChromiumSearchHistory => count_if_exists(
            &conn,
            "keyword_search_terms",
            "SELECT COUNT(*) FROM keyword_search_terms",
        ),
        SqliteTraceKind::ChromiumAutofill => {
            let autofill = count_if_exists(&conn, "autofill", "SELECT COUNT(*) FROM autofill")?;
            let profiles = count_if_exists(
                &conn,
                "autofill_profiles",
                "SELECT COUNT(*) FROM autofill_profiles",
            )?;
            let local = count_if_exists(
                &conn,
                "local_addresses",
                "SELECT COUNT(*) FROM local_addresses",
            )?;
            Ok(autofill.saturating_add(profiles).saturating_add(local))
        }
        SqliteTraceKind::FirefoxHistory => count_if_exists(
            &conn,
            "moz_historyvisits",
            "SELECT COUNT(*) FROM moz_historyvisits",
        ),
        SqliteTraceKind::FirefoxDownloads => count_firefox_downloads(&conn),
        SqliteTraceKind::FirefoxSearchHistory => count_if_exists(
            &conn,
            "moz_formhistory",
            "SELECT COUNT(*) FROM moz_formhistory WHERE fieldname = 'searchbar-history'",
        ),
        SqliteTraceKind::FirefoxAutofill => count_if_exists(
            &conn,
            "moz_formhistory",
            "SELECT COUNT(*) FROM moz_formhistory WHERE fieldname != 'searchbar-history'",
        ),
        SqliteTraceKind::SafariHistory => {
            count_if_exists(&conn, "history_items", "SELECT COUNT(*) FROM history_items")
        }
    }
}

/// 在同目录 0700 备份与事务保护下清理指定非 Cookie 浏览器 SQLite 隐私表。
pub fn clean_sqlite_trace(
    db_path: &Path,
    expected_root: &Path,
    kind: SqliteTraceKind,
) -> Result<SqliteCleanStats, DomainError> {
    let canonical = ensure_safe_regular_file(db_path, expected_root)?;
    let size_before = file_size_bytes(&canonical);
    let backup = AtomicFileBackup::create(&canonical, true)?;

    let exec_result = execute_trace_deletion(&canonical, kind);
    match exec_result {
        Ok(removed) => {
            let size_after = file_size_bytes(&canonical);
            backup.cleanup();
            Ok(SqliteCleanStats {
                items_removed: removed,
                preserved_whitelisted: 0,
                bytes_reclaimed: size_before.saturating_sub(size_after),
            })
        }
        Err(err) => {
            let _ = backup.restore();
            backup.cleanup();
            Err(err)
        }
    }
}

/// 在单个 SQLite 事务内按 Rust 端白名单过滤结果逐行删除非白名单 Cookie。
fn execute_cookie_deletion(
    db_path: &Path,
    kind: CookieTableKind,
    whitelist: &[String],
) -> Result<(u64, u64), DomainError> {
    let mut conn = open_readwrite(db_path)?;
    let (table_name, select_sql, delete_sql) = match kind {
        CookieTableKind::Chromium => (
            "cookies",
            "SELECT rowid, host_key FROM cookies",
            "DELETE FROM cookies WHERE rowid = ?1",
        ),
        CookieTableKind::Firefox => (
            "moz_cookies",
            "SELECT rowid, host FROM moz_cookies",
            "DELETE FROM moz_cookies WHERE rowid = ?1",
        ),
    };
    if !table_exists(&conn, table_name)? {
        return Ok((0, 0));
    }
    let tx = conn.transaction().map_err(map_db_err)?;
    let mut rowids_to_delete: Vec<i64> = Vec::new();
    let mut preserved = 0u64;
    {
        let mut stmt = tx.prepare(select_sql).map_err(map_db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(map_db_err)?;
        for item in rows {
            let (rowid, host) = item.map_err(map_db_err)?;
            if cookie_host_matches_whitelist(&host, whitelist) {
                preserved = preserved.saturating_add(1);
            } else {
                rowids_to_delete.push(rowid);
            }
        }
    }
    let mut removed = 0u64;
    {
        let mut del_stmt = tx.prepare(delete_sql).map_err(map_db_err)?;
        for rowid in rowids_to_delete {
            let affected = del_stmt.execute(params![rowid]).map_err(map_db_err)?;
            removed = removed.saturating_add(affected as u64);
        }
    }
    tx.commit().map_err(map_db_err)?;
    let _ = conn.execute_batch("VACUUM;");
    Ok((removed, preserved))
}

/// 在单个 SQLite 事务内清理非 Cookie 类别对应的已存在数据表并返回移除行数。
fn execute_trace_deletion(db_path: &Path, kind: SqliteTraceKind) -> Result<u64, DomainError> {
    let mut conn = open_readwrite(db_path)?;
    let tx = conn.transaction().map_err(map_db_err)?;
    let removed = match kind {
        SqliteTraceKind::ChromiumHistory => delete_existing_tables(
            &tx,
            &[
                ("visit_source", "DELETE FROM visit_source"),
                ("visits", "DELETE FROM visits"),
                ("context_annotations", "DELETE FROM context_annotations"),
                ("content_annotations", "DELETE FROM content_annotations"),
                ("segment_usage", "DELETE FROM segment_usage"),
                ("segments", "DELETE FROM segments"),
                ("urls", "DELETE FROM urls"),
            ],
        )?,
        SqliteTraceKind::ChromiumDownloads => delete_existing_tables(
            &tx,
            &[
                ("downloads_url_chains", "DELETE FROM downloads_url_chains"),
                ("downloads_slices", "DELETE FROM downloads_slices"),
                ("downloads", "DELETE FROM downloads"),
            ],
        )?,
        SqliteTraceKind::ChromiumSearchHistory => delete_existing_tables(
            &tx,
            &[("keyword_search_terms", "DELETE FROM keyword_search_terms")],
        )?,
        SqliteTraceKind::ChromiumAutofill => delete_existing_tables(
            &tx,
            &[
                ("autofill", "DELETE FROM autofill"),
                (
                    "autofill_profile_names",
                    "DELETE FROM autofill_profile_names",
                ),
                ("autofill_profiles", "DELETE FROM autofill_profiles"),
                ("local_addresses", "DELETE FROM local_addresses"),
            ],
        )?,
        SqliteTraceKind::FirefoxHistory => delete_firefox_history(&tx)?,
        SqliteTraceKind::FirefoxDownloads => delete_firefox_downloads(&tx)?,
        SqliteTraceKind::FirefoxSearchHistory => delete_existing_tables(
            &tx,
            &[(
                "moz_formhistory",
                "DELETE FROM moz_formhistory WHERE fieldname = 'searchbar-history'",
            )],
        )?,
        SqliteTraceKind::FirefoxAutofill => delete_existing_tables(
            &tx,
            &[(
                "moz_formhistory",
                "DELETE FROM moz_formhistory WHERE fieldname != 'searchbar-history'",
            )],
        )?,
        SqliteTraceKind::SafariHistory => delete_existing_tables(
            &tx,
            &[
                ("history_visits", "DELETE FROM history_visits"),
                ("history_tombstones", "DELETE FROM history_tombstones"),
                ("history_items", "DELETE FROM history_items"),
            ],
        )?,
    };
    tx.commit().map_err(map_db_err)?;
    let _ = conn.execute_batch("VACUUM;");
    Ok(removed)
}

/// 清理 Firefox 访问历史表且仅移除无书签引用的地点记录。
fn delete_firefox_history(tx: &rusqlite::Transaction<'_>) -> Result<u64, DomainError> {
    let visits = delete_existing_tables(
        tx,
        &[("moz_historyvisits", "DELETE FROM moz_historyvisits")],
    )?;
    if table_exists(tx, "moz_places")? {
        let _ = tx
            .execute("DELETE FROM moz_places WHERE foreign_count = 0", [])
            .map_err(map_db_err)?;
    }
    Ok(visits)
}

/// 统计 Firefox 数据库中归属于下载历史注解的记录行数。
fn count_firefox_downloads(conn: &Connection) -> Result<u64, DomainError> {
    if !table_exists(conn, "moz_annos")? || !table_exists(conn, "moz_anno_attributes")? {
        return Ok(0);
    }
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM moz_annos
             WHERE anno_attribute_id IN (
                 SELECT id FROM moz_anno_attributes WHERE name LIKE 'downloads/%'
             )",
            [],
            |row| row.get(0),
        )
        .map_err(map_db_err)?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// 清理 Firefox 数据库中归属于下载历史注解的记录行数。
fn delete_firefox_downloads(tx: &rusqlite::Transaction<'_>) -> Result<u64, DomainError> {
    if !table_exists(tx, "moz_annos")? || !table_exists(tx, "moz_anno_attributes")? {
        return Ok(0);
    }
    let affected = tx
        .execute(
            "DELETE FROM moz_annos
             WHERE anno_attribute_id IN (
                 SELECT id FROM moz_anno_attributes WHERE name LIKE 'downloads/%'
             )",
            [],
        )
        .map_err(map_db_err)?;
    Ok(affected as u64)
}

/// 对事务内存在的数据表逐一执行静态清理语句并累计受影响行数。
fn delete_existing_tables(
    tx: &rusqlite::Transaction<'_>,
    statements: &[(&str, &str)],
) -> Result<u64, DomainError> {
    let mut total = 0u64;
    for &(table_name, sql) in statements {
        if table_exists(tx, table_name)? {
            let affected = tx.execute(sql, []).map_err(map_db_err)?;
            total = total.saturating_add(affected as u64);
        }
    }
    Ok(total)
}

/// 在目标数据表存在时执行静态计数查询并返回无符号行数。
fn count_if_exists(
    conn: &Connection,
    table_name: &str,
    count_sql: &str,
) -> Result<u64, DomainError> {
    if !table_exists(conn, table_name)? {
        return Ok(0);
    }
    let count: i64 = conn
        .query_row(count_sql, [], |row| row.get(0))
        .map_err(map_db_err)?;
    Ok(u64::try_from(count).unwrap_or(0))
}

/// 判断指定表名是否存在于当前 SQLite 数据库元数据中。
fn table_exists(conn: &Connection, table_name: &str) -> Result<bool, DomainError> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table_name],
            |row| row.get(0),
        )
        .map_err(map_db_err)?;
    Ok(exists > 0)
}

/// 以只读且短锁超时模式打开 SQLite 数据库用于扫描统计。
fn open_readonly(path: &Path) -> Result<Connection, DomainError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(map_db_err)?;
    let _ = conn.busy_timeout(Duration::from_millis(READ_BUSY_TIMEOUT_MS));
    Ok(conn)
}

/// 以可写模式打开 SQLite 数据库并设置合理锁超时。
fn open_readwrite(path: &Path) -> Result<Connection, DomainError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
    let conn = Connection::open_with_flags(path, flags).map_err(map_db_err)?;
    conn.busy_timeout(Duration::from_millis(WRITE_BUSY_TIMEOUT_MS))
        .map_err(map_db_err)?;
    Ok(conn)
}

/// 获取指定文件的当前磁盘逻辑字节大小。
fn file_size_bytes(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// 将底层 SQLite 错误映射为隐私保护模块领域错误。
fn map_db_err(err: rusqlite::Error) -> DomainError {
    DomainError::ProviderFailure {
        provider: "protection".to_string(),
        message: err.to_string(),
    }
}
