//! 引擎核心门面，统一编排软件扫描、卸载清理与包管理任务。

mod askpass;
mod brew_outdated;
mod brew_progress;
mod brew_upgrade;
mod browser_care;
mod browser_care_host;
mod browser_care_manifest;
mod browser_care_process;
mod browser_care_protocol;
mod browser_care_store;
mod cancellation;
mod cloud;
mod clutter;
mod daemon_alerts;
mod daemon_scheduler;
mod daemon_trash;
mod extensions;
mod launch_processes;
mod launchctl;
mod mail;
mod maintenance;
mod malware;
mod mas;
mod metrics;
mod persistence;
mod privacy;
mod process_exec;
mod realtime_protection;
mod reconcile;
mod remote_cloud;
mod shredder;
mod similar_images;
mod smart_care;
mod smart_care_cards;
mod smart_care_protect;
mod smart_care_prune;
mod smart_care_score;
mod smart_care_update_cache;
mod software_security;
mod space_lens;
#[cfg(test)]
mod tests;

pub use askpass::SudoAskpassCallback;
pub use brew_upgrade::{BrewAdoptCaskRequest, BrewInstallRequest};
pub use browser_care_host::{
    run_native_messaging_host, socket_path_for_browser, verify_unix_peer_uid,
};
pub use browser_care_manifest::{
    default_app_support_root, inspect_host_installations_in, manifest_path_for_browser,
    register_browser_care_host_in, resolve_host_executable_from, unregister_browser_care_host_in,
    validate_chromium_extension_id, validate_host_executable_path,
};
pub use browser_care_process::{detect_browser_from_process_path, detect_parent_chromium_browser};
pub use browser_care_protocol::{
    MAX_NATIVE_DOMAINS_PER_SNAPSHOT, MAX_NATIVE_MESSAGE_BYTES, MAX_NATIVE_TABS_PER_SNAPSHOT,
    NativeActionResultPayload, NativeInboundMessage, NativeOutboundMessage, NativeProtocolError,
    NativeTelemetryDomain, NativeTelemetryPayload, parse_native_inbound_bytes,
    read_async_native_frame, read_native_message, read_raw_native_frame, sanitize_display_text,
    validate_action_result_payload, validate_domain_label, validate_telemetry_payload,
    write_async_native_frame, write_native_message, write_raw_native_frame,
};
pub use browser_care_store::{
    BROWSER_CARE_DIR_ENV, ensure_secure_bridge_dir, read_browser_snapshots, resolve_bridge_dir,
    write_snapshot_atomic,
};
pub use launchctl::LaunchItemToggleRequest;
pub use malware::QuarantineFileRequest;
pub use omm_space::MAX_LEVEL_LIMIT as SPACE_LENS_MAX_LEVEL_LIMIT;
pub use smart_care::SmartCareOrchestrator;

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

const MAX_EARLY_CANCELLATIONS: usize = 128; // 预先取消操作编号墓碑集合的最大保留上限

use cancellation::CancellationSignal;
use omm_cleanup::DeepCleanupService;
use omm_domain::{
    AppStorageBreakdown, CleanupActionOutcome, CleanupActionRequest, CleanupConfig,
    CleanupScanReport, CoreHealthInfo, DomainError, GlobalSpaceReport, InstallSource,
    LaunchItemRecord, MalwareScanReport, PrivacyScanReport, ScanProgressEvent, SmartCareReport,
    SoftwareItem, SoftwareProvider,
};
use omm_extensions::ExtensionsService;
use omm_maintenance::{MaintenanceService, SystemMetricsSampler};
use omm_providers::{AppBundleProvider, HomebrewProvider, merge_software_items};
use omm_space::SpaceTreeIndex;
use omm_storage::{InMemorySoftwareStore, SqliteStorage};
use omm_uninstaller::UninstallerService;

/// 统筹软件源扫描、卸载分析、深度清理与包管理任务的核心引擎门面。
pub struct OhMyMacEngine {
    providers: Vec<Arc<dyn SoftwareProvider>>,
    uninstaller: UninstallerService,
    cleanup: DeepCleanupService,
    extensions: ExtensionsService,
    maintenance: MaintenanceService,
    metrics_sampler: Arc<Mutex<SystemMetricsSampler>>,
    storage: Arc<InMemorySoftwareStore>,
    persistent_store: Arc<SqliteStorage>,
    last_smart_care: RwLock<Option<SmartCareReport>>,
    last_privacy_scan: RwLock<Option<PrivacyScanReport>>,
    last_malware_scan: RwLock<Option<MalwareScanReport>>,
    privacy_clean_lock: Arc<tokio::sync::Mutex<()>>,
    space_lens_session: RwLock<Option<SpaceTreeIndex>>,
    started_at: Instant,
    cancellations: Mutex<HashMap<String, Arc<CancellationSignal>>>,
    early_cancellations: Mutex<VecDeque<String>>,
    inventory_write_lock: Mutex<()>,
    inventory_generation: AtomicU64,
    browser_care_dirs: Option<(std::path::PathBuf, std::path::PathBuf)>,
    malware_sandbox: Option<malware::EphemeralMalwareSandbox>,
    realtime_lifecycle_lock: Mutex<()>,
    realtime_monitor: Mutex<Option<realtime_protection::RealtimeMonitorSession>>,
    consecutive_memory_pressure: Mutex<u32>,
    trash_watcher_lifecycle_lock: Mutex<()>,
    trash_watcher: Mutex<Option<daemon_trash::TrashAppWatcherSession>>,
}

impl OhMyMacEngine {
    /// 创建搭载默认 macOS 软件源与深度清理服务的引擎实例。
    pub fn new_default() -> Self {
        let providers: Vec<Arc<dyn SoftwareProvider>> = vec![
            Arc::new(AppBundleProvider::default_macos()),
            Arc::new(HomebrewProvider::default_apple_silicon()),
        ];

        let engine = Self {
            providers,
            uninstaller: UninstallerService::default(),
            cleanup: DeepCleanupService::default(),
            extensions: ExtensionsService,
            maintenance: MaintenanceService,
            metrics_sampler: Arc::new(Mutex::new(SystemMetricsSampler::new())),
            storage: Arc::new(InMemorySoftwareStore::default()),
            persistent_store: Arc::new(SqliteStorage::open_default_or_memory()),
            last_smart_care: RwLock::new(None),
            last_privacy_scan: RwLock::new(None),
            last_malware_scan: RwLock::new(None),
            privacy_clean_lock: Arc::new(tokio::sync::Mutex::new(())),
            space_lens_session: RwLock::new(None),
            started_at: Instant::now(),
            cancellations: Mutex::new(HashMap::new()),
            early_cancellations: Mutex::new(VecDeque::new()),
            inventory_write_lock: Mutex::new(()),
            inventory_generation: AtomicU64::new(0),
            browser_care_dirs: None,
            malware_sandbox: None,
            realtime_lifecycle_lock: Mutex::new(()),
            realtime_monitor: Mutex::new(None),
            consecutive_memory_pressure: Mutex::new(0),
            trash_watcher_lifecycle_lock: Mutex::new(()),
            trash_watcher: Mutex::new(None),
        };
        engine.migrate_legacy_cleanup_ignores();
        engine
    }

    /// 创建搭载默认软件源与隔离内存持久化数据库的引擎实例。
    pub fn new_in_memory() -> Result<Self, DomainError> {
        let providers: Vec<Arc<dyn SoftwareProvider>> = vec![
            Arc::new(AppBundleProvider::default_macos()),
            Arc::new(HomebrewProvider::default_apple_silicon()),
        ];
        let persistent_store = Arc::new(SqliteStorage::open_in_memory()?);
        Ok(Self::with_storage(providers, persistent_store))
    }

    /// 使用自定义软件提供者列表创建引擎实例。
    pub fn with_providers(providers: Vec<Arc<dyn SoftwareProvider>>) -> Self {
        let persistent_store = match SqliteStorage::open_in_memory() {
            Ok(store) => Arc::new(store),
            Err(_) => Arc::new(SqliteStorage::open_default_or_memory()),
        };
        Self::with_storage(providers, persistent_store)
    }

    /// 使用自定义软件提供者列表与持久化存储实例创建引擎。
    pub fn with_storage(
        providers: Vec<Arc<dyn SoftwareProvider>>,
        persistent_store: Arc<SqliteStorage>,
    ) -> Self {
        Self {
            providers,
            uninstaller: UninstallerService::default(),
            cleanup: DeepCleanupService::new_in_memory(),
            extensions: ExtensionsService,
            maintenance: MaintenanceService,
            metrics_sampler: Arc::new(Mutex::new(SystemMetricsSampler::new())),
            storage: Arc::new(InMemorySoftwareStore::default()),
            persistent_store,
            last_smart_care: RwLock::new(None),
            last_privacy_scan: RwLock::new(None),
            last_malware_scan: RwLock::new(None),
            privacy_clean_lock: Arc::new(tokio::sync::Mutex::new(())),
            space_lens_session: RwLock::new(None),
            started_at: Instant::now(),
            cancellations: Mutex::new(HashMap::new()),
            early_cancellations: Mutex::new(VecDeque::new()),
            inventory_write_lock: Mutex::new(()),
            inventory_generation: AtomicU64::new(0),
            browser_care_dirs: None,
            malware_sandbox: Some(malware::EphemeralMalwareSandbox::create()),
            realtime_lifecycle_lock: Mutex::new(()),
            realtime_monitor: Mutex::new(None),
            consecutive_memory_pressure: Mutex::new(0),
            trash_watcher_lifecycle_lock: Mutex::new(()),
            trash_watcher: Mutex::new(None),
        }
    }

    /// 创建隔离内存数据库并绑定自定义浏览器管家桥接与应用支持目录的引擎实例。
    pub fn new_in_memory_with_browser_care_dirs(
        bridge_dir: std::path::PathBuf,
        app_support_dir: std::path::PathBuf,
    ) -> Result<Self, DomainError> {
        let mut engine = Self::new_in_memory()?;
        engine.browser_care_dirs = Some((bridge_dir, app_support_dir));
        Ok(engine)
    }

    /// 返回当前引擎版本、运行架构、已注册软件源及运行时长信息。
    pub fn health(&self) -> CoreHealthInfo {
        let engine_version = option_env!("OHMYMAC_RELEASE_VERSION")
            .filter(|v| !v.is_empty())
            .unwrap_or(env!("CARGO_PKG_VERSION"));
        CoreHealthInfo {
            engine_version: engine_version.to_string(),
            rust_target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            host_arch: std::env::consts::ARCH.to_string(),
            registered_providers: self
                .providers
                .iter()
                .map(|provider| provider.id().to_string())
                .collect(),
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }

    /// 检测本机是否已安装 Homebrew 命令行工具。
    pub fn is_homebrew_installed(&self) -> bool {
        HomebrewProvider::find_brew_binary().is_some()
    }

    /// 检测本机是否已安装 Mac App Store 命令行工具。
    pub fn is_mas_installed(&self) -> bool {
        HomebrewProvider::find_mas_binary().is_some()
    }

    /// 返回最近一次扫描缓存的全部软件条目列表。
    pub fn cached_software(&self) -> Vec<SoftwareItem> {
        self.storage.list_all()
    }

    /// 校验目标路径是否符合安全卸载可删除边界约束。
    pub fn validate_removable_path(&self, path: &Path) -> Result<(), DomainError> {
        self.uninstaller.validate_path(path)
    }

    /// 异步并发执行全部软件源扫描、合并去重并流式上报扫描进度。
    pub async fn scan_all<F>(&self, on_progress: F) -> Result<Vec<SoftwareItem>, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let total_steps = self.providers.len() as u32;
        let mut all_items = Vec::new();

        on_progress(ScanProgressEvent {
            stage: "starting".to_string(),
            message: format!("开始扫描，共 {} 个软件源...", total_steps),
            completed_steps: 0,
            total_steps,
            discovered_count: 0,
        });

        let mut join_set = tokio::task::JoinSet::new();
        for provider in &self.providers {
            let prov = Arc::clone(provider);
            join_set.spawn(async move {
                let id = prov.id().to_string();
                let display_name = prov.display_name().to_string();
                let result = prov.scan().await;
                (id, display_name, result)
            });
        }

        let mut completed: u32 = 0;
        while let Some(joined) = join_set.join_next().await {
            let (prov_id, display_name, scan_res) =
                joined.map_err(|err| DomainError::ProviderFailure {
                    provider: "scan_all".to_string(),
                    message: format!("software provider task join error: {err}"),
                })?;
            let mut discovered = scan_res?;
            all_items.append(&mut discovered);
            completed = completed.saturating_add(1);

            on_progress(ScanProgressEvent {
                stage: prov_id,
                message: format!("已完成 {display_name} 扫描"),
                completed_steps: completed,
                total_steps,
                discovered_count: all_items.len() as u32,
            });
        }

        let mut merged = merge_software_items(all_items);
        enrich_mas_app_ids(&mut merged).await;
        merged.sort_by_key(|a| a.name.to_lowercase());
        let fingerprints = software_security::compute_inventory_fingerprints_async(&merged).await;
        {
            let _guard = self
                .inventory_write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.preserve_cached_security_metadata(&mut merged, &fingerprints);
            self.inventory_generation.fetch_add(1, Ordering::SeqCst);
            self.storage.replace_all(merged.clone());
            self.persist_software_snapshot(&merged);
        }

        on_progress(ScanProgressEvent {
            stage: "completed".to_string(),
            message: format!("扫描完成，共发现 {} 项软件", merged.len()),
            completed_steps: total_steps,
            total_steps,
            discovered_count: merged.len() as u32,
        });

        Ok(merged)
    }

    /// 深度分析指定已缓存应用的关联数据目录与磁盘占用明细。
    pub async fn inspect_app_storage(
        &self,
        app_id: &str,
    ) -> Result<AppStorageBreakdown, DomainError> {
        let items = self.storage.list_all();
        let target = items
            .iter()
            .find(|i| i.id == app_id)
            .cloned()
            .ok_or_else(|| {
                DomainError::InvalidArgument(format!("unknown software id: {app_id}"))
            })?;

        tokio::task::spawn_blocking(move || {
            let svc = UninstallerService::default();
            svc.inspect_app_storage_with_peers(&target, &items)
        })
        .await
        .map_err(|e| DomainError::ProviderFailure {
            provider: "uninstaller".to_string(),
            message: e.to_string(),
        })
    }

    /// 发现归属于指定应用的后台代理、守护进程与登录启动项。
    pub async fn inspect_app_launch_items(
        &self,
        app_id: &str,
    ) -> Result<Vec<LaunchItemRecord>, DomainError> {
        let items = self.storage.list_all();
        let target = items.into_iter().find(|i| i.id == app_id).ok_or_else(|| {
            DomainError::InvalidArgument(format!("unknown software id: {app_id}"))
        })?;

        tokio::task::spawn_blocking(move || {
            let svc = UninstallerService::default();
            svc.inspect_app_launch_items(&target)
        })
        .await
        .map_err(|e| DomainError::ProviderFailure {
            provider: "uninstaller".to_string(),
            message: e.to_string(),
        })
    }

    /// 扫描全机可回收缓存与已卸载软件的孤立残留空间。
    pub async fn scan_global_space(&self) -> Result<GlobalSpaceReport, DomainError> {
        let mut installed = self.storage.list_all();
        if installed.is_empty() {
            installed = self.scan_all(|_| {}).await?;
        }
        tokio::task::spawn_blocking(move || {
            let svc = UninstallerService::default();
            svc.scan_global_space(&installed)
        })
        .await
        .map_err(|e| DomainError::ProviderFailure {
            provider: "uninstaller".to_string(),
            message: e.to_string(),
        })
    }

    /// 取消指定操作标识对应的运行中异步任务，并对尚未注册的编号写入有界预取消墓碑。
    pub fn cancel_operation(&self, operation_id: &str) -> bool {
        if let Ok(map) = self.cancellations.lock()
            && let Some(signal) = map.get(operation_id)
        {
            signal.trigger();
            return true;
        }
        let trimmed = operation_id.trim();
        if !trimmed.is_empty()
            && let Ok(mut early) = self.early_cancellations.lock()
            && !early.iter().any(|existing| existing == trimmed)
        {
            if early.len() >= MAX_EARLY_CANCELLATIONS {
                let _ = early.pop_front();
            }
            early.push_back(trimmed.to_string());
        }
        false
    }

    /// 获取当前生效的深度清理配置。
    pub fn cleanup_config(&self) -> CleanupConfig {
        let mut config = self.cleanup.config();
        self.merge_persistent_ignores_into_cleanup(&mut config);
        config
    }

    /// 更新并持久化保存深度清理配置，避免将全局忽略规则复制进清理作用域，并为新增项同步裁剪缓存。
    pub fn save_cleanup_config(&self, config: CleanupConfig) -> Result<CleanupConfig, DomainError> {
        let previous = self.cleanup_config().ignored_paths;
        let next_raw_ignores = config.ignored_paths.clone();
        let cleanup_owned = self.strip_global_only_ignores_from_config(config);
        let saved = self.cleanup.update_config(cleanup_owned, true)?;
        let added = self.sync_cleanup_ignores_to_storage(&previous, &next_raw_ignores);
        if !added.is_empty() {
            self.prune_cleanup_and_smart_care_for_ignored_targets(&added);
        }
        let mut merged = saved;
        self.merge_persistent_ignores_into_cleanup(&mut merged);
        Ok(merged)
    }

    /// 将指定路径或标识加入深度清理忽略名单并持久化，同时仅裁剪清理与智能养护缓存。
    pub fn add_cleanup_ignored_path(
        &self,
        path_or_id: String,
    ) -> Result<CleanupConfig, DomainError> {
        let trimmed = path_or_id.trim().to_string();
        let saved = self.cleanup.add_ignored_path(trimmed.clone(), true)?;
        if !trimmed.is_empty() {
            self.persist_single_cleanup_ignore(&trimmed);
            self.prune_cleanup_and_smart_care_for_ignored_target(&trimmed);
        }
        let mut merged = saved;
        self.merge_persistent_ignores_into_cleanup(&mut merged);
        Ok(merged)
    }

    /// 获取最近一次缓存的深度清理扫描报告。
    pub fn cached_cleanup_report(&self) -> Option<CleanupScanReport> {
        self.cleanup.cached_report()
    }

    /// 执行全机深度清理扫描并流式上报扫描进度。
    pub async fn scan_deep_cleanup<F>(
        &self,
        override_config: Option<CleanupConfig>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_deep_cleanup_with_cancel(override_config, None, on_progress)
            .await
    }

    /// 执行支持协作取消标志的全机深度清理扫描并持久化最新快照。
    pub(crate) async fn scan_deep_cleanup_with_cancel<F>(
        &self,
        override_config: Option<CleanupConfig>,
        cancel_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
        on_progress: F,
    ) -> Result<CleanupScanReport, DomainError>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let mut effective = override_config.unwrap_or_else(|| self.cleanup.config());
        self.merge_persistent_ignores_into_cleanup(&mut effective);
        let report = self
            .cleanup
            .scan_with_cancel(Some(effective), cancel_flag, on_progress)
            .await?;
        self.persist_cleanup_snapshot(&report);
        Ok(report)
    }

    /// 执行指定的深度清理动作并在成功后按动作语义精确同步剪枝或失效相关引擎缓存。
    pub async fn execute_cleanup_action(
        &self,
        request: &CleanupActionRequest,
    ) -> CleanupActionOutcome {
        let outcome = self.cleanup.execute_cli_action(request).await;
        if outcome.succeeded {
            self.reconcile_cleanup_action_outcome(request);
        }
        outcome
    }

    /// 为新启动的操作注册并返回可触发取消的信号对象，若命中预取消墓碑则立即标记取消。
    pub(crate) fn register_cancellation(&self, operation_id: &str) -> Arc<CancellationSignal> {
        let cancel_signal = Arc::new(CancellationSignal::new());
        let pre_cancelled = if let Ok(mut early) = self.early_cancellations.lock() {
            if let Some(pos) = early.iter().position(|id| id == operation_id) {
                let _ = early.remove(pos);
                true
            } else {
                false
            }
        } else {
            false
        };
        if pre_cancelled {
            cancel_signal.trigger();
        }
        if let Ok(mut map) = self.cancellations.lock() {
            map.insert(operation_id.to_string(), Arc::clone(&cancel_signal));
        }
        cancel_signal
    }

    /// 移除已结束操作对应的取消信号登记记录。
    pub(crate) fn cleanup_cancellation(&self, operation_id: &str) {
        if let Ok(mut map) = self.cancellations.lock() {
            map.remove(operation_id);
        }
    }
}

impl Drop for OhMyMacEngine {
    /// 引擎销毁时安全停止活跃的实时恶意软件与废纸篓监听流，防止后台线程或原生句柄泄漏。
    fn drop(&mut self) {
        let taken = self
            .realtime_monitor
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(mut session) = taken {
            session.stop();
        }
        let taken_trash = self
            .trash_watcher
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(mut session) = taken_trash {
            session.stop();
        }
    }
}

/// 为缺少商店数字标识的商店来源应用补充精确编号。
async fn enrich_mas_app_ids(merged: &mut [SoftwareItem]) {
    let needs_enrichment = merged
        .iter()
        .any(|item| item.source == InstallSource::AppStore && item.mas_app_id.is_none());
    if !needs_enrichment || HomebrewProvider::find_mas_binary().is_none() {
        return;
    }
    let Ok(mas_map) = tokio::task::spawn_blocking(HomebrewProvider::list_mas_installed_map).await
    else {
        return;
    };
    if mas_map.is_empty() {
        return;
    }
    for item in merged {
        if item.source != InstallSource::AppStore || item.mas_app_id.is_some() {
            continue;
        }
        if let Some(&id) = mas_map.get(&item.name.to_ascii_lowercase()) {
            item.mas_app_id = Some(id);
        } else if let Some(stem) = Path::new(&item.install_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            && let Some(&id) = mas_map.get(&stem)
        {
            item.mas_app_id = Some(id);
        }
    }
}
