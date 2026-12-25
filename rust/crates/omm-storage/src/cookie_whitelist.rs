//! 实现浏览器 Cookie 站点白名单的 SQLite 持久化增删查与规范化域名校验。

use omm_domain::{DomainError, normalize_cookie_domain};
use rusqlite::{Connection, params};

use crate::now_epoch_secs;
use crate::schema::map_sqlite_err;

/// 按字母顺序返回当前持久化保存的全部 Cookie 白名单域名列表。
pub fn list_cookie_whitelist(conn: &Connection) -> Result<Vec<String>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT domain
             FROM privacy_cookie_whitelist
             ORDER BY domain ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_sqlite_err)?;
    let mut domains = Vec::new();
    for row in rows {
        domains.push(row.map_err(map_sqlite_err)?);
    }
    Ok(domains)
}

/// 严格校验并幂等写入一条 Cookie 白名单域名，返回规范化后的域名。
pub fn add_cookie_whitelist_domain(
    conn: &Connection,
    raw_domain: &str,
) -> Result<String, DomainError> {
    let normalized = normalize_cookie_domain(raw_domain)?;
    let now = now_epoch_secs();
    conn.execute(
        "INSERT OR IGNORE INTO privacy_cookie_whitelist (domain, created_at_epoch_secs)
         VALUES (?1, ?2)",
        params![normalized, now],
    )
    .map_err(map_sqlite_err)?;
    Ok(normalized)
}

/// 规范化并从持久化白名单中移除指定域名，返回是否实际删除了记录。
pub fn remove_cookie_whitelist_domain(
    conn: &Connection,
    raw_domain: &str,
) -> Result<bool, DomainError> {
    let normalized = normalize_cookie_domain(raw_domain)?;
    let removed = conn
        .execute(
            "DELETE FROM privacy_cookie_whitelist WHERE domain = ?1",
            params![normalized],
        )
        .map_err(map_sqlite_err)?;
    Ok(removed > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteStorage;

    /// 验证 Cookie 白名单的幂等新增、规范化查询、移除及非法输入拦截。
    #[test]
    fn cookie_whitelist_crud_and_validation() -> Result<(), DomainError> {
        let storage = SqliteStorage::open_in_memory()?;
        assert!(storage.list_cookie_whitelist()?.is_empty());

        let added_github = storage.add_cookie_whitelist_domain("  .GitHub.COM ")?;
        assert_eq!(added_github, "github.com");
        let added_google = storage.add_cookie_whitelist_domain("google.com")?;
        assert_eq!(added_google, "google.com");
        let dup_github = storage.add_cookie_whitelist_domain("github.com")?;
        assert_eq!(dup_github, "github.com");

        assert_eq!(
            storage.list_cookie_whitelist()?,
            vec!["github.com".to_string(), "google.com".to_string()]
        );

        assert!(storage.add_cookie_whitelist_domain("").is_err());
        assert!(storage.add_cookie_whitelist_domain("%.com").is_err());
        assert!(storage.add_cookie_whitelist_domain("bad;sql").is_err());

        assert!(storage.remove_cookie_whitelist_domain(".GITHUB.com")?);
        assert!(!storage.remove_cookie_whitelist_domain("github.com")?);
        assert_eq!(
            storage.list_cookie_whitelist()?,
            vec!["google.com".to_string()]
        );
        Ok(())
    }

    /// 验证旧版 `user_version = 1` 磁盘数据库可幂等迁移至 v2、保留既有记录并跨重开持久化白名单。
    #[test]
    fn v1_file_database_migrates_idempotently_to_v2_and_persists_whitelist()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(tmp.path())?;
        let db_path = root.join("ohmymac_v1.db");

        {
            let conn = Connection::open(&db_path)?;
            conn.execute_batch(
                "
                CREATE TABLE activity_events (
                    id TEXT PRIMARY KEY NOT NULL,
                    module TEXT NOT NULL,
                    action TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT,
                    reclaimed_bytes INTEGER NOT NULL DEFAULT 0,
                    item_count INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    created_at_epoch_secs INTEGER NOT NULL
                );
                CREATE TABLE ignore_rules (
                    id TEXT PRIMARY KEY NOT NULL,
                    scope TEXT NOT NULL,
                    match_kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    note TEXT,
                    created_at_epoch_secs INTEGER NOT NULL,
                    UNIQUE(scope, match_kind, target)
                );
                CREATE TABLE smart_care_preferences (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    include_cleanup INTEGER NOT NULL DEFAULT 1,
                    include_protection INTEGER NOT NULL DEFAULT 1,
                    include_performance INTEGER NOT NULL DEFAULT 1,
                    include_updates INTEGER NOT NULL DEFAULT 1,
                    include_clutter INTEGER NOT NULL DEFAULT 1,
                    deep_scan_enabled INTEGER NOT NULL DEFAULT 0,
                    updated_at_epoch_secs INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE scan_snapshots (
                    snapshot_key TEXT PRIMARY KEY NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at_epoch_secs INTEGER NOT NULL
                );
                INSERT INTO activity_events VALUES (
                    'act:v1:1', 'cleanup', 'trash', 'v1 activity', NULL, 4096, 1, 'succeeded', 1700000000
                );
                PRAGMA user_version = 1;
                ",
            )?;
        }

        {
            let migrated = SqliteStorage::open(&db_path)?;
            let existing = migrated.list_activities(10, None)?;
            assert_eq!(existing.len(), 1);
            assert_eq!(existing[0].id, "act:v1:1");
            let _ = migrated.add_cookie_whitelist_domain("github.com")?;
            let _ = migrated.add_cookie_whitelist_domain("apple.com")?;
            let wl = migrated.add_malware_whitelist(
                omm_domain::MalwareWhitelistMatchKind::Sha256,
                &"b".repeat(64),
                Some("v1-to-v3 migrated".to_string()),
            )?;
            assert_eq!(migrated.list_malware_whitelist()?.len(), 1);
            assert!(!wl.id.is_empty());
        }

        {
            let reopened = SqliteStorage::open(&db_path)?;
            let existing = reopened.list_activities(10, None)?;
            assert_eq!(existing.len(), 1);
            assert_eq!(
                reopened.list_cookie_whitelist()?,
                vec!["apple.com".to_string(), "github.com".to_string()]
            );
            let persisted_mwl = reopened.list_malware_whitelist()?;
            assert_eq!(persisted_mwl.len(), 1);
            assert_eq!(persisted_mwl[0].value, "b".repeat(64));
            assert!(reopened.remove_malware_whitelist(&persisted_mwl[0].id)?);
            assert!(reopened.list_malware_whitelist()?.is_empty());
            let raw = Connection::open(&db_path)?;
            let version: i32 = raw.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            assert_eq!(version, crate::schema::SCHEMA_VERSION);
        }
        Ok(())
    }
}
