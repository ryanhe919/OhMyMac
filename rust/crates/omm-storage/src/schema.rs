//! 管理 SQLite 数据库路径解析、权限加固、连接参数配置与版本化表结构迁移。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use omm_domain::DomainError;
use rusqlite::Connection;

pub(crate) const SCHEMA_VERSION: i32 = 7; // 当前 SQLite 数据库结构版本号
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000; // 数据库锁等待超时毫秒数
const DB_DIR_MODE: u32 = 0o700; // 数据库父目录权限位
const DB_FILE_MODE: u32 = 0o600; // 数据库文件权限位
const DEFAULT_DB_RELATIVE_PATH: &str = "Library/Application Support/OhMyMac/ohmymac.db"; // 默认数据库相对主目录路径

const MIGRATION_V1_SQL: &str = // 版本 1 数据库初始化建表与索引语句
    "
CREATE TABLE IF NOT EXISTS activity_events (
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

CREATE INDEX IF NOT EXISTS idx_activity_events_created_at
    ON activity_events (created_at_epoch_secs DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_activity_events_module
    ON activity_events (module, created_at_epoch_secs DESC);

CREATE TABLE IF NOT EXISTS ignore_rules (
    id TEXT PRIMARY KEY NOT NULL,
    scope TEXT NOT NULL,
    match_kind TEXT NOT NULL,
    target TEXT NOT NULL,
    note TEXT,
    created_at_epoch_secs INTEGER NOT NULL,
    UNIQUE(scope, match_kind, target)
);

CREATE INDEX IF NOT EXISTS idx_ignore_rules_scope
    ON ignore_rules (scope, created_at_epoch_secs DESC);

CREATE TABLE IF NOT EXISTS smart_care_preferences (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    include_cleanup INTEGER NOT NULL DEFAULT 1,
    include_protection INTEGER NOT NULL DEFAULT 1,
    include_performance INTEGER NOT NULL DEFAULT 1,
    include_updates INTEGER NOT NULL DEFAULT 1,
    include_clutter INTEGER NOT NULL DEFAULT 1,
    deep_scan_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at_epoch_secs INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scan_snapshots (
    snapshot_key TEXT PRIMARY KEY NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at_epoch_secs INTEGER NOT NULL
);
";

const MIGRATION_V2_SQL: &str = // 版本 2 隐私 Cookie 白名单持久化建表与索引语句
    "
CREATE TABLE IF NOT EXISTS privacy_cookie_whitelist (
    domain TEXT PRIMARY KEY NOT NULL,
    created_at_epoch_secs INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_privacy_cookie_whitelist_created
    ON privacy_cookie_whitelist (created_at_epoch_secs DESC, domain ASC);
";

const MIGRATION_V3_SQL: &str = // 版本 3 恶意软件误报白名单持久化建表与索引语句
    "
CREATE TABLE IF NOT EXISTS malware_whitelist (
    id TEXT PRIMARY KEY NOT NULL,
    match_kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT,
    created_at_epoch_secs INTEGER NOT NULL,
    UNIQUE(match_kind, value)
);

CREATE INDEX IF NOT EXISTS idx_malware_whitelist_created
    ON malware_whitelist (created_at_epoch_secs DESC, id ASC);
";

const MIGRATION_V4_SQL: &str =
    // 版本 4 实时恶意软件监控配置、增量扫描缓存与实时告警持久化建表与索引语句
    "
CREATE TABLE IF NOT EXISTS realtime_protection_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    config_json TEXT NOT NULL,
    updated_at_epoch_secs INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS malware_incremental_cache (
    canonical_path TEXT PRIMARY KEY NOT NULL,
    mtime_secs INTEGER NOT NULL,
    file_size INTEGER NOT NULL,
    rule_version INTEGER NOT NULL,
    last_scanned_epoch_secs INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_malware_incremental_cache_last_scanned
    ON malware_incremental_cache (last_scanned_epoch_secs ASC, canonical_path ASC);

CREATE TABLE IF NOT EXISTS malware_realtime_alerts (
    id TEXT PRIMARY KEY NOT NULL,
    alert_json TEXT NOT NULL,
    detected_at_epoch_secs INTEGER NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    quarantined INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_malware_realtime_alerts_detected
    ON malware_realtime_alerts (detected_at_epoch_secs DESC, id DESC);
";

const MIGRATION_V5_SQL: &str = // 版本 5 增量扫描缓存补充亚秒纳秒修改时间戳列消除同秒覆盖盲区
    "
ALTER TABLE malware_incremental_cache
    ADD COLUMN mtime_nanos INTEGER NOT NULL DEFAULT 0;
";

const MIGRATION_V6_SQL: &str =
    // 版本 6 后台健康告警配置、告警历史、冷却状态、定时计划任务与废纸篓残留提议建表语句
    "
CREATE TABLE IF NOT EXISTS daemon_health_alert_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    config_json TEXT NOT NULL,
    updated_at_epoch_secs INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS daemon_health_alerts (
    id TEXT PRIMARY KEY NOT NULL,
    alert_json TEXT NOT NULL,
    created_at_epoch_secs INTEGER NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_daemon_health_alerts_created
    ON daemon_health_alerts (created_at_epoch_secs DESC, id DESC);

CREATE TABLE IF NOT EXISTS daemon_alert_cooldowns (
    alert_kind TEXT NOT NULL,
    subject_key TEXT NOT NULL,
    last_notified_epoch_secs INTEGER NOT NULL,
    PRIMARY KEY (alert_kind, subject_key)
);

CREATE TABLE IF NOT EXISTS scheduled_task_rules (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL UNIQUE,
    rule_json TEXT NOT NULL,
    updated_at_epoch_secs INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scheduled_task_runs (
    id TEXT PRIMARY KEY NOT NULL,
    rule_id TEXT NOT NULL,
    run_json TEXT NOT NULL,
    started_at_epoch_secs INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scheduled_task_runs_started
    ON scheduled_task_runs (started_at_epoch_secs DESC, id DESC);

CREATE TABLE IF NOT EXISTS trash_app_leftover_offers (
    id TEXT PRIMARY KEY NOT NULL,
    trashed_app_path TEXT NOT NULL UNIQUE,
    offer_json TEXT NOT NULL,
    detected_at_epoch_secs INTEGER NOT NULL,
    dismissed INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_trash_app_leftover_offers_detected
    ON trash_app_leftover_offers (detected_at_epoch_secs DESC, id DESC);
";

const MIGRATION_V7_INDEX_SQL: &str =
    // 版本 7 实时恶意软件告警规范路径与 SHA-256 联合索引建表语句
    "
CREATE TABLE IF NOT EXISTS malware_realtime_alerts (
    id TEXT PRIMARY KEY NOT NULL,
    alert_json TEXT NOT NULL,
    detected_at_epoch_secs INTEGER NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    quarantined INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_malware_realtime_alerts_detected
    ON malware_realtime_alerts (detected_at_epoch_secs DESC, id DESC);
";

/// 返回默认持久化数据库文件路径。
pub fn default_db_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(DEFAULT_DB_RELATIVE_PATH))
}

/// 确保数据库父目录存在并在类 Unix 系统上收敛为仅当前用户可访问。
pub fn prepare_db_directory(path: &Path) -> Result<(), DomainError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| DomainError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        set_unix_mode(parent, DB_DIR_MODE);
    }
    Ok(())
}

/// 在类 Unix 系统上将数据库主文件及配套日志文件的权限收敛为仅当前用户可读写。
pub fn harden_db_file_permissions(path: &Path) {
    set_unix_mode(path, DB_FILE_MODE);
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    set_unix_mode(Path::new(&wal_os), DB_FILE_MODE);
    let mut shm_os = path.as_os_str().to_os_string();
    shm_os.push("-shm");
    set_unix_mode(Path::new(&shm_os), DB_FILE_MODE);
}

/// 配置 SQLite 连接并发安全参数并按需执行版本化迁移。
pub fn configure_and_migrate(
    conn: &mut Connection,
    is_file_backed: bool,
) -> Result<(), DomainError> {
    conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))
        .map_err(map_sqlite_err)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(map_sqlite_err)?;
    if is_file_backed {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
            .map_err(map_sqlite_err)?;
    }

    let current_version: i32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_sqlite_err)?;

    if current_version < SCHEMA_VERSION {
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        if current_version < 1 {
            tx.execute_batch(MIGRATION_V1_SQL).map_err(map_sqlite_err)?;
        }
        if current_version < 2 {
            tx.execute_batch(MIGRATION_V2_SQL).map_err(map_sqlite_err)?;
        }
        if current_version < 3 {
            tx.execute_batch(MIGRATION_V3_SQL).map_err(map_sqlite_err)?;
        }
        if current_version < 4 {
            tx.execute_batch(MIGRATION_V4_SQL).map_err(map_sqlite_err)?;
        }
        if current_version < 5 {
            tx.execute_batch(MIGRATION_V5_SQL).map_err(map_sqlite_err)?;
        }
        if current_version < 6 {
            tx.execute_batch(MIGRATION_V6_SQL).map_err(map_sqlite_err)?;
        }
        if current_version < 7 {
            migrate_v7_realtime_alert_columns(&tx)?;
        }
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
    }

    Ok(())
}

/// 幂等执行版本 7 迁移：补齐 `malware_realtime_alerts` 规范路径与 SHA-256 索引列并建索引。
fn migrate_v7_realtime_alert_columns(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(MIGRATION_V7_INDEX_SQL)
        .map_err(map_sqlite_err)?;
    let mut stmt = conn
        .prepare("PRAGMA table_info(malware_realtime_alerts)")
        .map_err(map_sqlite_err)?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(map_sqlite_err)?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "file_path_norm") {
        conn.execute(
            "ALTER TABLE malware_realtime_alerts ADD COLUMN file_path_norm TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(map_sqlite_err)?;
    }
    if !cols.iter().any(|c| c == "sha256_hex") {
        conn.execute(
            "ALTER TABLE malware_realtime_alerts ADD COLUMN sha256_hex TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(map_sqlite_err)?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_malware_realtime_alerts_target ON malware_realtime_alerts (file_path_norm, sha256_hex)",
        [],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

/// 将底层 SQLite 错误统一转换为存储提供方领域错误。
pub fn map_sqlite_err(err: rusqlite::Error) -> DomainError {
    DomainError::ProviderFailure {
        provider: "storage".to_string(),
        message: err.to_string(),
    }
}

/// 在类 Unix 平台上对存在的文件或目录设置指定八进制权限位。
#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;

    if !path.exists() {
        return;
    }
    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to apply restrictive permissions to storage path"
        );
    }
}

/// 在非类 Unix 平台上忽略文件权限位设置。
#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}
