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
}
