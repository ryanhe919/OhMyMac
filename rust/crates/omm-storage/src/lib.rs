//! 提供内存态软件快照仓库以及基于 SQLite 的操作历史、忽略清单与扫描缓存持久化存储。

mod activity;
mod cookie_whitelist;
mod daemon_store;
mod daemon_trash_store;
mod ignore_list;
mod malware_store;
mod realtime_protection_store;
mod schema;
mod snapshots;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    ActivityEvent, ActivityModule, ActivitySummary, DomainError, IgnoreRule, IgnoreScope,
    IncrementalCacheEntry, MalwareWhitelistEntry, MalwareWhitelistMatchKind, NewActivityEvent,
    NewIgnoreRule, RealtimeMalwareAlert, RealtimeProtectionConfig, ScanSnapshotRecord,
    SmartCarePreferences, SoftwareItem,
};
use rusqlite::Connection;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use daemon_store::{MAX_HEALTH_ALERTS, MAX_SCHEDULED_TASK_RUNS, MAX_TRASH_LEFTOVER_OFFERS};
pub use realtime_protection_store::{MAX_INCREMENTAL_CACHE_ENTRIES, MAX_REALTIME_ALERTS};
pub use schema::default_db_path;

static ID_SEQUENCE: AtomicU64 = AtomicU64::new(1); // 进程内单调递增记录编号计数器

/// 管理本地已发现软件条目快照的内存存储仓库。
#[derive(Debug, Default)]
pub struct InMemorySoftwareStore {
    items: RwLock<Vec<SoftwareItem>>,
}

impl InMemorySoftwareStore {
    /// 用新的软件条目列表替换当前保存的全部记录。
    pub fn replace_all(&self, next_items: Vec<SoftwareItem>) {
        if let Ok(mut guard) = self.items.write() {
            *guard = next_items;
        }
    }

    /// 读取当前保存的全部软件条目列表。
    pub fn list_all(&self) -> Vec<SoftwareItem> {
        self.items
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

/// 封装线程安全的本地 SQLite 持久化数据库实例。
pub struct SqliteStorage {
    conn: Option<Mutex<Connection>>,
    db_path: Option<PathBuf>,
}

impl SqliteStorage {
    /// 在指定路径打开或初始化持久化 SQLite 数据库并执行迁移与权限加固。
    pub fn open(path: &Path) -> Result<Self, DomainError> {
        schema::prepare_db_directory(path)?;
        let mut conn = Connection::open(path).map_err(schema::map_sqlite_err)?;
        schema::configure_and_migrate(&mut conn, true)?;
        schema::harden_db_file_permissions(path);
        Ok(Self {
            conn: Some(Mutex::new(conn)),
            db_path: Some(path.to_path_buf()),
        })
    }

    /// 打开默认的 macOS 应用支持目录数据库，失败时记录告警并回退至内存数据库。
    pub fn open_default_or_memory() -> Self {
        if let Some(path) = default_db_path() {
            match Self::open(&path) {
                Ok(store) => return store,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to open persistent SQLite database; falling back to in-memory storage"
                    );
                }
            }
        }
        match Self::open_in_memory() {
            Ok(store) => store,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "failed to open fallback in-memory SQLite storage"
                );
                Self {
                    conn: None,
                    db_path: None,
                }
            }
        }
    }

    /// 打开仅供单进程隔离使用的内存态 SQLite 数据库并初始化表结构。
    pub fn open_in_memory() -> Result<Self, DomainError> {
        let mut conn = Connection::open_in_memory().map_err(schema::map_sqlite_err)?;
        schema::configure_and_migrate(&mut conn, false)?;
        Ok(Self {
            conn: Some(Mutex::new(conn)),
            db_path: None,
        })
    }

    /// 返回当前数据库文件路径，内存数据库返回空值。
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// 写入一条新的用户操作历史记录。
    pub fn record_activity(&self, input: NewActivityEvent) -> Result<ActivityEvent, DomainError> {
        self.with_conn(|conn| activity::record_activity(conn, input))
    }

    /// 按时间倒序分页读取历史活动记录。
    pub fn list_activities(
        &self,
        limit: u32,
        module: Option<ActivityModule>,
    ) -> Result<Vec<ActivityEvent>, DomainError> {
        self.with_conn(|conn| activity::list_activities(conn, limit, module))
    }

    /// 聚合统计全部历史活动次数与累计释放空间。
    pub fn activity_summary(&self) -> Result<ActivitySummary, DomainError> {
        self.with_conn(activity::activity_summary)
    }

    /// 清空全部持久化操作历史记录并返回移除条数。
    pub fn clear_activities(&self) -> Result<u64, DomainError> {
        self.with_conn(activity::clear_activities)
    }

    /// 查询全部或指定作用域的全局忽略规则。
    pub fn list_ignore_rules(
        &self,
        scope: Option<IgnoreScope>,
    ) -> Result<Vec<IgnoreRule>, DomainError> {
        self.with_conn(|conn| ignore_list::list_ignore_rules(conn, scope))
    }

    /// 幂等新增或更新一条跨模块忽略规则。
    pub fn add_ignore_rule(&self, input: NewIgnoreRule) -> Result<IgnoreRule, DomainError> {
        self.with_conn(|conn| ignore_list::add_ignore_rule(conn, input))
    }

    /// 按唯一标识移除一条忽略规则。
    pub fn remove_ignore_rule(&self, id: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| ignore_list::remove_ignore_rule(conn, id))
    }

    /// 按作用域和规范化目标移除匹配的忽略规则。
    pub fn remove_ignore_rule_by_target(
        &self,
        scope: IgnoreScope,
        raw_target: &str,
    ) -> Result<bool, DomainError> {
        self.with_conn(|conn| ignore_list::remove_ignore_rule_by_target(conn, scope, raw_target))
    }

    /// 判断候选路径或标识在指定作用域下是否命中忽略规则。
    pub fn is_ignored(&self, scope: IgnoreScope, candidate: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| ignore_list::is_ignored(conn, scope, candidate))
    }

    /// 将旧版深度清理配置中的忽略路径幂等迁移至数据库。
    pub fn migrate_legacy_cleanup_ignored_paths(
        &self,
        legacy_paths: &[String],
    ) -> Result<u32, DomainError> {
        self.with_conn(|conn| ignore_list::migrate_legacy_cleanup_ignored_paths(conn, legacy_paths))
    }

    /// 保存原始字符串形式的扫描快照缓存。
    pub fn save_scan_snapshot(
        &self,
        key: &str,
        payload_json: &str,
    ) -> Result<ScanSnapshotRecord, DomainError> {
        self.with_conn(|conn| snapshots::save_scan_snapshot(conn, key, payload_json))
    }

    /// 读取原始字符串形式的扫描快照缓存。
    pub fn load_scan_snapshot(&self, key: &str) -> Result<Option<ScanSnapshotRecord>, DomainError> {
        self.with_conn(|conn| snapshots::load_scan_snapshot(conn, key))
    }

    /// 删除指定键名对应的扫描快照缓存。
    pub fn delete_scan_snapshot(&self, key: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| snapshots::delete_scan_snapshot(conn, key))
    }

    /// 将任意可序列化结构保存为扫描快照缓存。
    pub fn save_snapshot_value<T: Serialize>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<ScanSnapshotRecord, DomainError> {
        let payload = serde_json::to_string(value)
            .map_err(|err| DomainError::InvalidArgument(err.to_string()))?;
        self.save_scan_snapshot(key, &payload)
    }

    /// 读取并反序列化指定键名对应的扫描快照结构。
    pub fn load_snapshot_value<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, DomainError> {
        let Some(record) = self.load_scan_snapshot(key)? else {
            return Ok(None);
        };
        let parsed = serde_json::from_str::<T>(&record.payload_json).map_err(|err| {
            DomainError::ProviderFailure {
                provider: "storage".to_string(),
                message: format!("failed to decode snapshot '{key}': {err}"),
            }
        })?;
        Ok(Some(parsed))
    }

    /// 读取持久化的智能养护偏好配置。
    pub fn load_smart_care_preferences(&self) -> Result<SmartCarePreferences, DomainError> {
        self.with_conn(snapshots::load_smart_care_preferences)
    }

    /// 保存智能养护偏好配置。
    pub fn save_smart_care_preferences(
        &self,
        prefs: SmartCarePreferences,
    ) -> Result<SmartCarePreferences, DomainError> {
        self.with_conn(|conn| snapshots::save_smart_care_preferences(conn, prefs))
    }

    /// 按字母顺序查询持久化的 Cookie 站点白名单域名列表。
    pub fn list_cookie_whitelist(&self) -> Result<Vec<String>, DomainError> {
        self.with_conn(cookie_whitelist::list_cookie_whitelist)
    }

    /// 规范化校验并幂等新增一条 Cookie 站点白名单域名。
    pub fn add_cookie_whitelist_domain(&self, domain: &str) -> Result<String, DomainError> {
        self.with_conn(|conn| cookie_whitelist::add_cookie_whitelist_domain(conn, domain))
    }

    /// 按规范化域名从持久化白名单中移除对应站点。
    pub fn remove_cookie_whitelist_domain(&self, domain: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| cookie_whitelist::remove_cookie_whitelist_domain(conn, domain))
    }

    /// 按创建时间倒序查询持久化保存的全部恶意软件误报白名单记录。
    pub fn list_malware_whitelist(&self) -> Result<Vec<MalwareWhitelistEntry>, DomainError> {
        self.with_conn(malware_store::list_malware_whitelist)
    }

    /// 规范化校验并幂等新增一条恶意软件误报白名单记录。
    pub fn add_malware_whitelist(
        &self,
        match_kind: MalwareWhitelistMatchKind,
        raw_value: &str,
        note: Option<String>,
    ) -> Result<MalwareWhitelistEntry, DomainError> {
        self.with_conn(|conn| {
            malware_store::add_malware_whitelist(conn, match_kind, raw_value, note)
        })
    }

    /// 按唯一标识从持久化白名单中移除对应恶意软件白名单记录。
    pub fn remove_malware_whitelist(&self, id: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| malware_store::remove_malware_whitelist(conn, id))
    }

    /// 读取持久化的实时恶意软件监控与后台定期增量查杀配置。
    pub fn load_realtime_protection_config(&self) -> Result<RealtimeProtectionConfig, DomainError> {
        self.with_conn(realtime_protection_store::load_realtime_protection_config)
    }

    /// 校验并持久化保存实时恶意软件监控与后台定期增量查杀配置。
    pub fn save_realtime_protection_config(
        &self,
        config: RealtimeProtectionConfig,
    ) -> Result<RealtimeProtectionConfig, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::save_realtime_protection_config(conn, &config)
        })
    }

    /// 读取全部持久化的增量扫描洁净文件缓存映射表。
    pub fn load_incremental_cache(
        &self,
    ) -> Result<std::collections::HashMap<String, IncrementalCacheEntry>, DomainError> {
        self.with_conn(realtime_protection_store::load_incremental_cache)
    }

    /// 批量幂等更新增量扫描洁净文件缓存并按 50,000 上限裁剪最旧记录。
    pub fn upsert_incremental_cache_batch(
        &self,
        entries: &[IncrementalCacheEntry],
    ) -> Result<u64, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::upsert_incremental_cache_batch(
                conn,
                entries,
                MAX_INCREMENTAL_CACHE_ENTRIES,
            )
        })
    }

    /// 批量从增量扫描洁净缓存中剔除已检出威胁的过时路径记录。
    pub fn remove_incremental_cache_paths(&self, paths: &[String]) -> Result<u64, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::remove_incremental_cache_paths(conn, paths)
        })
    }

    /// 清空增量扫描洁净文件缓存并返回清除条目数。
    pub fn clear_incremental_cache(&self) -> Result<u64, DomainError> {
        self.with_conn(realtime_protection_store::clear_incremental_cache)
    }

    /// 查询持久化保存的增量扫描洁净文件缓存总条数。
    pub fn count_incremental_cache(&self) -> Result<u64, DomainError> {
        self.with_conn(realtime_protection_store::count_incremental_cache)
    }

    /// 按检出时间倒序查询持久化实时恶意软件告警列表。
    pub fn list_realtime_alerts(
        &self,
        limit: u32,
        active_only: bool,
    ) -> Result<Vec<RealtimeMalwareAlert>, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::list_realtime_alerts(conn, limit, active_only)
        })
    }

    /// 幂等写入或刷新单条实时恶意软件告警并按 500 条上限裁剪最旧记录。
    pub fn upsert_realtime_alert(
        &self,
        alert: &RealtimeMalwareAlert,
    ) -> Result<RealtimeMalwareAlert, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::upsert_realtime_alert(conn, alert, MAX_REALTIME_ALERTS)
        })
    }

    /// 将指定实时恶意软件告警标记为已确认忽略。
    pub fn acknowledge_realtime_alert(&self, alert_id: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| realtime_protection_store::acknowledge_realtime_alert(conn, alert_id))
    }

    /// 将指定实时恶意软件告警标记为已隔离并确认。
    pub fn mark_realtime_alert_quarantined(&self, alert_id: &str) -> Result<bool, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::mark_realtime_alert_quarantined(conn, alert_id)
        })
    }

    /// 将匹配指定文件路径或 SHA-256 摘要的未处置实时告警标记为已解决。
    pub fn mark_realtime_alerts_resolved_for_target(
        &self,
        file_path: &str,
        sha256_hex: &str,
        quarantined: bool,
    ) -> Result<u32, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::mark_realtime_alerts_resolved_for_target(
                conn,
                file_path,
                sha256_hex,
                quarantined,
            )
        })
    }

    /// 在单事务内批量消解多条已移除规范路径对应的未处置实时告警。
    pub fn mark_realtime_alerts_resolved_for_targets(
        &self,
        normalized_paths: &[String],
        quarantined: bool,
    ) -> Result<u32, DomainError> {
        self.with_conn(|conn| {
            realtime_protection_store::mark_realtime_alerts_resolved_for_targets(
                conn,
                normalized_paths,
                quarantined,
            )
        })
    }

    /// 统计当前未确认且未隔离的活跃实时恶意软件告警条数。
    pub fn count_active_realtime_alerts(&self) -> Result<u32, DomainError> {
        self.with_conn(realtime_protection_store::count_active_realtime_alerts)
    }

    /// 获取底层数据库连接锁并执行闭包操作。
    fn with_conn<T, F>(&self, op: F) -> Result<T, DomainError>
    where
        F: FnOnce(&Connection) -> Result<T, DomainError>,
    {
        let Some(ref mutex) = self.conn else {
            return Err(DomainError::ProviderFailure {
                provider: "storage".to_string(),
                message: "sqlite storage backend is unavailable".to_string(),
            });
        };
        let guard = mutex.lock().map_err(|_| DomainError::ProviderFailure {
            provider: "storage".to_string(),
            message: "storage mutex poisoned".to_string(),
        })?;
        op(&guard)
    }
}

/// 获取当前系统 Unix 秒级时间戳。
pub(crate) fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// 生成带前缀且进程内单调唯一的记录标识符。
pub(crate) fn next_unique_id(prefix: &str) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let seq = ID_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}:{millis:016x}:{seq:06x}")
}
