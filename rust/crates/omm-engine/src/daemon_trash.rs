//! 编排废纸篓 `.app` 卸载残留 FSEvents 监听会话、实时软件清单去重、冷却防骚扰与告警联动。

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use omm_domain::{
    AssociatedArtifact, DomainError, HealthAlertEvent, HealthAlertKind, HealthAlertSeverity,
    SoftwareItem, TrashAppLeftoverOffer, TrashAppWatcherStatus,
};
use omm_storage::{InMemorySoftwareStore, MAX_HEALTH_ALERTS, SqliteStorage};
use omm_uninstaller::{
    InstalledPeersProvider, TrashAppWatcherConfig, TrashAppWatcherHandle,
    inspect_trashed_app_leftovers, inspect_trashed_app_leftovers_in_trash,
    scan_live_installed_apps_in_dir,
};

use crate::OhMyMacEngine;
use crate::daemon_alerts::next_health_alert_id;
use crate::persistence::SNAPSHOT_KEY_SOFTWARE;

/// 持有引擎当前活跃的废纸篓 `.app` 残留监听句柄，在停止或引擎析构时确保安全关闭。
pub(crate) struct TrashAppWatcherSession {
    handle: TrashAppWatcherHandle,
}

impl TrashAppWatcherSession {
    /// 优雅停止底层 FSEvents 流与去抖检测工作线程。
    pub(crate) fn stop(&mut self) {
        self.handle.stop();
    }
}

impl OhMyMacEngine {
    /// 启动废纸篓 `.app` 卸载残留监听会话（沙盒引擎自动隔离宿主机 `~/.Trash` 以满足无头 CI 安全约束）。
    pub fn start_trash_app_watcher(
        &self,
        custom_trash_dir: Option<PathBuf>,
        custom_home_dir: Option<PathBuf>,
    ) -> Result<TrashAppWatcherStatus, DomainError> {
        {
            let _lifecycle = self
                .trash_watcher_lifecycle_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.start_trash_app_watcher_locked(custom_trash_dir, custom_home_dir)?;
        }
        self.trash_app_watcher_status()
    }

    /// 优雅停止当前活跃的废纸篓 `.app` 卸载残留监听会话并返回最新状态快照。
    pub fn stop_trash_app_watcher(&self) -> Result<TrashAppWatcherStatus, DomainError> {
        {
            let _lifecycle = self
                .trash_watcher_lifecycle_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let taken = self
                .trash_watcher
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(mut session) = taken {
                session.stop();
            }
        }
        self.trash_app_watcher_status()
    }

    /// 返回当前废纸篓 `.app` 监听器的运行状态、累计检测数与对账后的活跃未处理提议数。
    pub fn trash_app_watcher_status(&self) -> Result<TrashAppWatcherStatus, DomainError> {
        self.reconcile_active_trash_offers()?;
        let active_offer_count = self
            .persistent_store
            .list_trash_app_leftover_offers(true)?
            .len() as u32;
        let mut status = if let Ok(guard) = self.trash_watcher.lock()
            && let Some(ref session) = *guard
        {
            session.handle.status()
        } else {
            TrashAppWatcherStatus {
                is_running: false,
                backend_name: default_trash_backend_name().to_string(),
                watched_trash_path: None,
                offers_detected_count: 0,
                active_offer_count: 0,
            }
        };
        status.active_offer_count = active_offer_count;
        Ok(status)
    }

    /// 按需立即分析指定废纸篓 `.app` 的非受保护关联残留，命中时落盘提议与联动告警。
    pub fn inspect_trashed_app_now(
        &self,
        trashed_app_path: &Path,
        home_dir_override: Option<&Path>,
    ) -> Result<Option<TrashAppLeftoverOffer>, DomainError> {
        let is_sandboxed = self.malware_sandbox.is_some() || home_dir_override.is_some();
        let resolved_home = match home_dir_override {
            Some(path) => path.to_path_buf(),
            None => default_home_dir()?,
        };
        let peers = collect_live_installed_peers(
            &self.storage,
            &self.persistent_store,
            &resolved_home,
            !is_sandboxed,
        );
        let maybe_offer = inspect_trashed_app_leftovers(trashed_app_path, &peers, &resolved_home)?;
        let Some(offer) = maybe_offer else {
            return Ok(None);
        };
        let saved = persist_offer_and_alert(&self.persistent_store, &offer)?;
        if saved.dismissed {
            return Ok(None);
        }
        Ok(Some(saved))
    }

    /// 校验自定义废纸篓目录中的单个 `.app` 并在发现非受保护残留时落盘提议。
    pub fn inspect_trashed_app_in_trash_now(
        &self,
        trashed_app_path: &Path,
        trash_dir: &Path,
        home_dir: &Path,
    ) -> Result<Option<TrashAppLeftoverOffer>, DomainError> {
        let peers =
            collect_live_installed_peers(&self.storage, &self.persistent_store, home_dir, false);
        let maybe_offer =
            inspect_trashed_app_leftovers_in_trash(trashed_app_path, trash_dir, &peers, home_dir)?;
        let Some(offer) = maybe_offer else {
            return Ok(None);
        };
        let saved = persist_offer_and_alert(&self.persistent_store, &offer)?;
        if saved.dismissed {
            return Ok(None);
        }
        Ok(Some(saved))
    }

    /// 按发现时间倒序查询持久化保存的废纸篓 `.app` 卸载残留提议列表，活跃查询时先对账磁盘存活残留。
    pub fn list_trash_app_leftover_offers(
        &self,
        active_only: bool,
    ) -> Result<Vec<TrashAppLeftoverOffer>, DomainError> {
        if active_only {
            self.reconcile_active_trash_offers()?;
        }
        self.persistent_store
            .list_trash_app_leftover_offers(active_only)
    }

    /// 对账全部活跃废纸篓应用残留提议与配对告警：将已装应用盘点提到循环外并按目录 mtime 缓存避免周期性 plist 风暴。
    fn reconcile_active_trash_offers(&self) -> Result<(), DomainError> {
        let offers = self.persistent_store.list_trash_app_leftover_offers(true)?;
        if offers.is_empty() {
            return self.sync_trash_leftover_health_alerts(&HashSet::new(), &HashMap::new());
        }
        let live_peers = self.collect_cached_reinstall_peers(&offers);
        let mut live_subjects: HashSet<String> = HashSet::with_capacity(offers.len());
        let mut updated_alerts: HashMap<String, (String, usize, u64)> = HashMap::new();

        for offer in offers {
            if let Some(ref peers) = live_peers
                && has_reinstalled_peer(&offer, peers)
            {
                let _ = self.dismiss_trash_app_leftover_offer(&offer.id)?;
                continue;
            }
            let remaining: Vec<AssociatedArtifact> = offer
                .leftover_paths
                .iter()
                .filter(|artifact| is_leftover_artifact_still_present(&artifact.path))
                .cloned()
                .collect();
            if remaining.is_empty() {
                let _ = self.dismiss_trash_app_leftover_offer(&offer.id)?;
                continue;
            }
            let subject = format!("trash_app:{}", offer.trashed_app_path);
            if remaining.len() < offer.leftover_paths.len() {
                let _ = self
                    .persistent_store
                    .update_trash_app_leftover_offer_paths(&offer.id, &remaining)?;
                let remaining_bytes = remaining
                    .iter()
                    .filter(|item| !item.is_protected && !item.requires_admin)
                    .fold(0u64, |acc, item| {
                        acc.saturating_add(item.size_bytes.unwrap_or(0))
                    });
                updated_alerts.insert(
                    subject.clone(),
                    (offer.app_name.clone(), remaining.len(), remaining_bytes),
                );
            }
            live_subjects.insert(subject);
        }

        self.sync_trash_leftover_health_alerts(&live_subjects, &updated_alerts)
    }

    /// 同步活跃废纸篓残留健康告警：确认已消解主题告警并原地更新部分清理后的条目数与可回收字节。
    fn sync_trash_leftover_health_alerts(
        &self,
        live_subjects: &HashSet<String>,
        updated_alerts: &HashMap<String, (String, usize, u64)>,
    ) -> Result<(), DomainError> {
        let active_alerts = self
            .persistent_store
            .list_health_alerts(MAX_HEALTH_ALERTS as u32, true)?;
        for mut alert in active_alerts {
            if alert.kind != HealthAlertKind::TrashAppLeftovers {
                continue;
            }
            if !live_subjects.contains(&alert.subject_key) {
                let _ = self.persistent_store.acknowledge_health_alert(&alert.id)?;
                continue;
            }
            if let Some((app_name, count, bytes)) = updated_alerts.get(&alert.subject_key) {
                let next_detail = format_trash_leftover_alert_detail(*count, app_name);
                if alert.detail != next_detail || alert.reclaimable_bytes != *bytes {
                    alert.detail = next_detail;
                    alert.reclaimable_bytes = *bytes;
                    let _ = self.persistent_store.upsert_health_alert(&alert)?;
                }
            }
        }
        Ok(())
    }

    /// 针对整批活跃提议仅执行一次（并带目录 mtime 缓存）宿主机存活应用清单收集，将 O(K*A) 降为 O(1) 缓存命中。
    fn collect_cached_reinstall_peers(
        &self,
        offers: &[TrashAppLeftoverOffer],
    ) -> Option<Vec<SoftwareItem>> {
        if self.malware_sandbox.is_some() || offers.iter().all(|o| o.bundle_id.is_none()) {
            return None;
        }
        let home_dir = default_home_dir().ok()?;
        Some(collect_live_installed_peers(
            &self.storage,
            &self.persistent_store,
            &home_dir,
            true,
        ))
    }

    /// 在指定用户主目录与宿主机应用目录扫描策略下检测废纸篓应用是否已重装至另一存活路径。
    #[cfg(test)]
    pub(crate) fn is_trashed_offer_reinstalled_in_home(
        &self,
        offer: &TrashAppLeftoverOffer,
        home_dir: &Path,
        include_host_apps: bool,
    ) -> bool {
        let peers = collect_live_installed_peers(
            &self.storage,
            &self.persistent_store,
            home_dir,
            include_host_apps,
        );
        has_reinstalled_peer(offer, &peers)
    }

    /// 将指定废纸篓 `.app` 卸载残留提议标记为已处理或已忽略，并同步确认对应健康告警避免重影。
    pub fn dismiss_trash_app_leftover_offer(&self, offer_id: &str) -> Result<bool, DomainError> {
        let app_path = self.persistent_store.trash_offer_app_path(offer_id)?;
        let dismissed = self
            .persistent_store
            .dismiss_trash_app_leftover_offer(offer_id)?;
        if dismissed && let Some(path) = app_path {
            let subject = format!("trash_app:{path}");
            let _ = self
                .persistent_store
                .acknowledge_health_alerts_by_subject(HealthAlertKind::TrashAppLeftovers, &subject);
        }
        Ok(dismissed)
    }

    /// 向当前活跃废纸篓监听会话注入确定性合成路径事件（供集成测试与跨平台验证）。
    pub fn submit_synthetic_trash_events(&self, paths: &[PathBuf]) -> Result<bool, DomainError> {
        let guard = self
            .trash_watcher
            .lock()
            .map_err(|_| DomainError::ProviderFailure {
                provider: "uninstaller".to_string(),
                message: "trash watcher mutex poisoned".to_string(),
            })?;
        let Some(ref session) = *guard else {
            return Ok(false);
        };
        session.handle.submit_synthetic_events(paths);
        Ok(true)
    }

    /// 阻塞等待当前活跃废纸篓监听去抖线程处理完所有排队事件。
    pub fn wait_trash_watcher_idle(&self, timeout: Duration) -> bool {
        let Ok(guard) = self.trash_watcher.lock() else {
            return false;
        };
        match *guard {
            Some(ref session) => session.handle.wait_until_idle(timeout),
            None => true,
        }
    }

    /// 在持有生命周期互斥锁前提下解析目标废纸篓路径、绑定实时软件清单提供器并启动监听会话。
    fn start_trash_app_watcher_locked(
        &self,
        custom_trash_dir: Option<PathBuf>,
        custom_home_dir: Option<PathBuf>,
    ) -> Result<(), DomainError> {
        let already_running = self
            .trash_watcher
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        if already_running {
            return Ok(());
        }

        let is_sandboxed = self.malware_sandbox.is_some()
            || custom_trash_dir.is_some()
            || custom_home_dir.is_some();
        let (trash_dir, home_dir, enable_os_watcher) =
            self.resolve_trash_watch_targets(custom_trash_dir, custom_home_dir)?;

        let peers_provider = self.build_live_peers_provider(home_dir.clone(), !is_sandboxed);
        let config = TrashAppWatcherConfig::new(trash_dir, home_dir, enable_os_watcher)
            .with_peers_provider(peers_provider);

        let store_ref = Arc::clone(&self.persistent_store);
        let handle = TrashAppWatcherHandle::start(
            config,
            Arc::new(move |offer| {
                if let Err(err) = persist_offer_and_alert(&store_ref, &offer) {
                    tracing::warn!(error = %err, "failed to persist trash app leftover offer");
                }
            }),
        )?;

        let mut guard = self
            .trash_watcher
            .lock()
            .map_err(|_| DomainError::ProviderFailure {
                provider: "uninstaller".to_string(),
                message: "trash watcher mutex poisoned".to_string(),
            })?;
        *guard = Some(TrashAppWatcherSession { handle });
        Ok(())
    }

    /// 构造在每次检测时动态拉取内存缓存、持久化快照与非沙盒宿主机应用目录的实时提供器。
    fn build_live_peers_provider(
        &self,
        home_dir: PathBuf,
        include_host_apps: bool,
    ) -> InstalledPeersProvider {
        let memory_store = Arc::clone(&self.storage);
        let persistent_store = Arc::clone(&self.persistent_store);
        Arc::new(move || {
            collect_live_installed_peers(
                &memory_store,
                &persistent_store,
                &home_dir,
                include_host_apps,
            )
        })
    }

    /// 根据显式覆盖参数与沙盒标记安全解析废纸篓监听目录、主目录与系统监听开关。
    fn resolve_trash_watch_targets(
        &self,
        custom_trash_dir: Option<PathBuf>,
        custom_home_dir: Option<PathBuf>,
    ) -> Result<(PathBuf, PathBuf, bool), DomainError> {
        if let Some(trash_dir) = custom_trash_dir {
            let home_dir = match custom_home_dir {
                Some(h) => h,
                None => trash_dir
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("/tmp")),
            };
            return Ok((trash_dir, home_dir, true));
        }
        if let Some(ref sandbox) = self.malware_sandbox {
            let home_dir = sandbox.root_dir().to_path_buf();
            let trash_dir = home_dir.join(".Trash");
            let _ = std::fs::create_dir_all(&trash_dir);
            return Ok((trash_dir, home_dir, false));
        }
        let home_dir = match custom_home_dir {
            Some(h) => h,
            None => default_home_dir()?,
        };
        let trash_dir = home_dir.join(".Trash");
        Ok((trash_dir, home_dir, true))
    }
}

/// 按目录最近修改时间缓存单个应用目录下的已安装应用元数据列表，避免 3 秒轮询重复解析 plist。
fn cached_host_apps_for_dir(dir: &Path) -> Vec<SoftwareItem> {
    type DirCacheEntry = (Option<i64>, Vec<SoftwareItem>);
    static HOST_APP_DIR_CACHE: std::sync::OnceLock<
        std::sync::Mutex<HashMap<PathBuf, DirCacheEntry>>,
    > = std::sync::OnceLock::new();

    let current_mtime = omm_scanner::mtime_epoch_secs(dir);
    let cache = HOST_APP_DIR_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((cached_mtime, items)) = guard.get(dir)
        && *cached_mtime == current_mtime
    {
        return items.clone();
    }
    let fresh = scan_live_installed_apps_in_dir(dir);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(dir.to_path_buf(), (current_mtime, fresh.clone()));
    }
    fresh
}

/// 聚合内存缓存、SQLite 持久化快照及按目录 mtime 缓存的 `/Applications` 与 `~/Applications` 存活应用清单。
fn collect_live_installed_peers(
    memory_store: &InMemorySoftwareStore,
    persistent_store: &SqliteStorage,
    home_dir: &Path,
    include_host_apps: bool,
) -> Vec<SoftwareItem> {
    let mut peers = memory_store.list_all();
    if peers.is_empty()
        && let Ok(Some(persisted)) =
            persistent_store.load_snapshot_value::<Vec<SoftwareItem>>(SNAPSHOT_KEY_SOFTWARE)
    {
        peers = persisted;
    }
    if include_host_apps {
        peers.extend(cached_host_apps_for_dir(Path::new("/Applications")));
        peers.extend(cached_host_apps_for_dir(&home_dir.join("Applications")));
    }
    peers
}

/// 持久化保存废纸篓应用卸载残留提议并在未忽略且未处于冷却窗口时写入配对健康告警。
fn persist_offer_and_alert(
    store: &SqliteStorage,
    offer: &TrashAppLeftoverOffer,
) -> Result<TrashAppLeftoverOffer, DomainError> {
    let saved = store.upsert_trash_app_leftover_offer(offer)?;
    if saved.dismissed {
        return Ok(saved);
    }
    let cfg = store.load_health_alert_config().unwrap_or_default();
    if cfg.enabled && cfg.trash_app_watcher_enabled {
        let subject_key = format!("trash_app:{}", saved.trashed_app_path);
        let now = saved.detected_at_epoch_secs;
        let cooldown_secs = cfg.cooldown_secs();
        let in_cooldown = store
            .get_alert_cooldown(HealthAlertKind::TrashAppLeftovers, &subject_key)
            .ok()
            .flatten()
            .is_some_and(|last| now >= last && now.saturating_sub(last) < cooldown_secs);
        if !in_cooldown {
            let _ = store.set_alert_cooldown(HealthAlertKind::TrashAppLeftovers, &subject_key, now);
            let _ = store.acknowledge_health_alerts_by_subject(
                HealthAlertKind::TrashAppLeftovers,
                &subject_key,
            );
            let alert = HealthAlertEvent {
                id: next_health_alert_id("trashapp", now),
                kind: HealthAlertKind::TrashAppLeftovers,
                severity: HealthAlertSeverity::Info,
                title: format!("{} Leftovers Found", saved.app_name),
                detail: format_trash_leftover_alert_detail(
                    saved.leftover_paths.len(),
                    &saved.app_name,
                ),
                subject_key,
                reclaimable_bytes: saved.total_leftover_bytes,
                action_label: "Clean Leftovers".to_string(),
                target_section: "applications".to_string(),
                created_at_epoch_secs: now,
                acknowledged: false,
            };
            let _ = store.upsert_health_alert(&alert);
        }
    }
    Ok(saved)
}

/// 判断给定存活应用清单中是否存在与废纸篓提议同 Bundle ID 且位于另一真实安装路径的重装副本。
fn has_reinstalled_peer(offer: &TrashAppLeftoverOffer, peers: &[SoftwareItem]) -> bool {
    let Some(ref bundle_id) = offer.bundle_id else {
        return false;
    };
    let trashed_path = Path::new(&offer.trashed_app_path);
    peers.iter().any(|peer| {
        peer.bundle_id
            .as_deref()
            .is_some_and(|bid| bid.eq_ignore_ascii_case(bundle_id))
            && Path::new(&peer.install_path) != trashed_path
            && std::fs::symlink_metadata(&peer.install_path).is_ok()
    })
}

/// 生成废纸篓应用残留健康告警的标准详情说明文案。
fn format_trash_leftover_alert_detail(item_count: usize, app_name: &str) -> String {
    format!("{item_count} removable leftover item(s) found after moving {app_name} to Trash.")
}

/// 判断单条关联残留路径是否仍在磁盘存活且未被替换为符号链接（权限受限时保守保留）。
fn is_leftover_artifact_still_present(path: &str) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink(),
        Err(err) => err.kind() != ErrorKind::NotFound,
    }
}

/// 解析当前环境变量 `$HOME` 对应的宿主机用户主目录路径。
fn default_home_dir() -> Result<PathBuf, DomainError> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| DomainError::InvalidArgument("HOME environment variable is not set".into()))
}

/// 返回当前目标平台对应的废纸篓监听默认后端名称。
fn default_trash_backend_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macOS FSEvents"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "Sandbox Feeder"
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// 验证即使旧版 `.app` 仍留在废纸篓内，只要在活跃应用目录检测到同 Bundle ID 重装副本即判定已重装。
    #[test]
    fn reinstalled_app_detected_even_while_old_bundle_remains_in_trash()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let trash_app = home.join(".Trash/ReinstallDemo.app");
        let live_app = home.join("Applications/ReinstallDemo.app");
        let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.reinstalldemo</string>
<key>CFBundleName</key><string>ReinstallDemo</string>
</dict></plist>"#;
        fs::create_dir_all(trash_app.join("Contents"))?;
        fs::write(trash_app.join("Contents/Info.plist"), plist_xml)?;

        let offer = TrashAppLeftoverOffer {
            id: format!("trashoffer:{}", trash_app.display()),
            app_name: "ReinstallDemo".to_string(),
            bundle_id: Some("com.example.reinstalldemo".to_string()),
            trashed_app_path: trash_app.to_string_lossy().to_string(),
            leftover_paths: Vec::new(),
            total_leftover_bytes: 0,
            detected_at_epoch_secs: 1_780_000_000,
            dismissed: false,
        };

        let engine = OhMyMacEngine::new_in_memory()?;
        assert!(!engine.is_trashed_offer_reinstalled_in_home(&offer, &home, true));

        fs::create_dir_all(live_app.join("Contents"))?;
        fs::write(live_app.join("Contents/Info.plist"), plist_xml)?;
        assert!(trash_app.exists());
        assert!(engine.is_trashed_offer_reinstalled_in_home(&offer, &home, true));
        Ok(())
    }
}
