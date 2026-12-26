//! 面向 Swift 宿主暴露的核心引擎句柄及其异步桥接方法实现。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use omm_domain::{CleanupActionRequest, MaintenanceLogEvent, OperationLogEvent, ScanProgressEvent};
use omm_engine::{OhMyMacEngine, SudoAskpassCallback};

use crate::models_cleanup::{
    FfiCleanupActionOutcome, FfiCleanupActionRequest, FfiCleanupConfig, FfiCleanupScanReport,
};
use crate::models_maintenance::{
    FfiMaintenanceOverview, FfiMaintenanceRunReport, FfiMaintenanceRunRequest,
    MaintenanceLogListener,
};
use crate::models_smart_care::{FfiMacHealthScore, FfiSmartCareReport};
use crate::models_software::{
    FfiAppStorageBreakdown, FfiBrewAdoptCaskRequest, FfiBrewInstallRequest, FfiBrewOutdatedEntry,
    FfiCoreHealthInfo, FfiError, FfiGlobalSpaceReport, FfiLaunchItemRecord,
    FfiLaunchItemToggleRequest, FfiMasOutdatedEntry, FfiSoftwareItem, OperationLogListener,
    ScanProgressListener, SudoAskpassProvider,
};
use crate::models_storage::{
    FfiActivityEvent, FfiActivityModule, FfiActivitySummary, FfiIgnoreRule, FfiIgnoreScope,
    FfiNewActivityEvent, FfiNewIgnoreRule, FfiSmartCarePreferences,
};

/// 供 Swift 宿主长期持有的核心引擎桥接句柄。
#[derive(uniffi::Object)]
pub struct OhMyMacCoreHandle {
    pub(crate) engine: Arc<OhMyMacEngine>,
}

/// 构造转发给宿主日志监听器的事件回调。
fn build_log_callback(
    listener: Option<Box<dyn OperationLogListener>>,
) -> impl Fn(OperationLogEvent) + Send + Sync + 'static {
    let listener: Option<Arc<dyn OperationLogListener>> = listener.map(Arc::from);
    move |event| {
        if let Some(ref callback) = listener {
            callback.on_log(event.into());
        }
    }
}

/// 构造转发给宿主系统维护日志监听器的实时日志回调。
fn build_maintenance_log_callback(
    listener: Option<Box<dyn MaintenanceLogListener>>,
) -> impl Fn(MaintenanceLogEvent) + Send + Sync {
    move |event| {
        if let Some(ref callback) = listener {
            callback.on_log(event.into());
        }
    }
}

/// 构造转发给宿主进度监听器的扫描进度回调。
fn build_progress_callback(
    listener: Option<Box<dyn ScanProgressListener>>,
) -> impl Fn(ScanProgressEvent) + Send + Sync {
    move |event| {
        if let Some(ref callback) = listener {
            callback.on_progress(event.into());
        }
    }
}

/// 构造转发给宿主凭证提供者的提权回调。
fn build_askpass_callback(
    askpass: Option<Box<dyn SudoAskpassProvider>>,
) -> Option<SudoAskpassCallback> {
    askpass.map(|provider| {
        let shared: Arc<dyn SudoAskpassProvider> = Arc::from(provider);
        let callback: SudoAskpassCallback =
            Arc::new(move |request| shared.request_password(request.into()));
        callback
    })
}

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 创建默认配置的核心引擎桥接句柄实例。
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            engine: Arc::new(OhMyMacEngine::new_default()),
        })
    }

    /// 创建搭载隔离内存持久化数据库的核心引擎桥接句柄实例。
    #[uniffi::constructor]
    pub fn new_in_memory() -> Result<Arc<Self>, FfiError> {
        let engine = OhMyMacEngine::new_in_memory()?;
        Ok(Arc::new(Self {
            engine: Arc::new(engine),
        }))
    }

    /// 创建绑定至指定 SQLite 文件路径的核心引擎桥接句柄实例。
    #[uniffi::constructor]
    pub fn new_with_db_path(db_path: String) -> Result<Arc<Self>, FfiError> {
        let engine = OhMyMacEngine::new_with_db_path(Path::new(&db_path))?;
        Ok(Arc::new(Self {
            engine: Arc::new(engine),
        }))
    }

    /// 获取核心引擎当前健康状态与运行时元信息。
    pub fn health(&self) -> FfiCoreHealthInfo {
        self.engine.health().into()
    }

    /// 检测本机是否已安装 Homebrew 环境。
    pub fn is_homebrew_installed(&self) -> bool {
        self.engine.is_homebrew_installed()
    }

    /// 检测本机是否已安装 Mac App Store 命令行工具。
    pub fn is_mas_installed(&self) -> bool {
        self.engine.is_mas_installed()
    }

    /// 返回当前缓存的已安装软件清单。
    pub fn cached_software(&self) -> Vec<FfiSoftwareItem> {
        self.engine
            .cached_software()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// 扫描本机全部已安装软件并实时回调扫描进度。
    pub async fn scan_software(
        &self,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<Vec<FfiSoftwareItem>, FfiError> {
        let items = self
            .engine
            .scan_all(build_progress_callback(listener))
            .await?;
        Ok(items.into_iter().map(Into::into).collect())
    }

    /// 异步采集应用包的静态代码签名、Team ID 与公证状态并更新缓存。
    pub async fn enrich_software_security_metadata(
        &self,
        app_ids: Option<Vec<String>>,
        operation_id: Option<String>,
    ) -> Result<Vec<FfiSoftwareItem>, FfiError> {
        let items = self
            .engine
            .enrich_software_security_metadata(app_ids, operation_id)
            .await?;
        Ok(items.into_iter().map(Into::into).collect())
    }

    /// 校验目标路径是否允许被安全移除。
    pub fn validate_removable_path(&self, path: String) -> Result<bool, FfiError> {
        self.engine.validate_removable_path(Path::new(&path))?;
        Ok(true)
    }

    /// 读取当前持久化的深度清理配置。
    pub fn cleanup_config(&self) -> FfiCleanupConfig {
        self.engine.cleanup_config().into()
    }

    /// 保存并校验更新后的深度清理配置。
    pub fn save_cleanup_config(
        &self,
        config: FfiCleanupConfig,
    ) -> Result<FfiCleanupConfig, FfiError> {
        let saved = self.engine.save_cleanup_config(config.into())?;
        Ok(saved.into())
    }

    /// 将路径或资源标识加入深度清理永久忽略列表。
    pub fn add_cleanup_ignored_path(
        &self,
        path_or_id: String,
    ) -> Result<FfiCleanupConfig, FfiError> {
        let saved = self.engine.add_cleanup_ignored_path(path_or_id)?;
        Ok(saved.into())
    }

    /// 返回最近一次缓存的深度清理扫描报告。
    pub fn cached_cleanup_report(&self) -> Option<FfiCleanupScanReport> {
        self.engine.cached_cleanup_report().map(Into::into)
    }

    /// 执行只读深度清理扫描并实时回调扫描进度。
    pub async fn scan_deep_cleanup(
        &self,
        config: Option<FfiCleanupConfig>,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiCleanupScanReport, FfiError> {
        let report = self
            .engine
            .scan_deep_cleanup(config.map(Into::into), build_progress_callback(listener))
            .await?;
        Ok(report.into())
    }

    /// 执行单条深度清理操作并返回回收结果。
    pub async fn execute_cleanup_action(
        &self,
        request: FfiCleanupActionRequest,
    ) -> FfiCleanupActionOutcome {
        let domain_request: CleanupActionRequest = request.into();
        self.engine
            .execute_cleanup_action(&domain_request)
            .await
            .into()
    }

    /// 检查指定应用的磁盘占用明细及关联产物。
    pub async fn inspect_app_storage(
        &self,
        app_id: String,
    ) -> Result<FfiAppStorageBreakdown, FfiError> {
        let breakdown = self.engine.inspect_app_storage(&app_id).await?;
        Ok(breakdown.into())
    }

    /// 检查指定应用关联的后台启动项记录。
    pub async fn inspect_app_launch_items(
        &self,
        app_id: String,
    ) -> Result<Vec<FfiLaunchItemRecord>, FfiError> {
        let items = self.engine.inspect_app_launch_items(&app_id).await?;
        Ok(items.into_iter().map(Into::into).collect())
    }

    /// 启用或停用指定后台启动项并回传执行日志。
    pub async fn set_launch_item_enabled(
        &self,
        request: FfiLaunchItemToggleRequest,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .set_launch_item_enabled_with_askpass(
                request.into(),
                build_log_callback(listener),
                build_askpass_callback(askpass),
            )
            .await?;
        Ok(ok)
    }

    /// 重置指定应用的隐私权限授权记录。
    pub async fn reset_app_tcc_permission(
        &self,
        service: String,
        bundle_id: String,
    ) -> Result<bool, FfiError> {
        self.engine
            .reset_app_tcc_permission(&service, &bundle_id)
            .await?;
        Ok(true)
    }

    /// 清除指定应用的系统偏好设置缓存。
    pub async fn clear_app_defaults_cache(&self, bundle_id: String) -> Result<bool, FfiError> {
        self.engine.clear_app_defaults_cache(&bundle_id).await?;
        Ok(true)
    }

    /// 扫描全局应用缓存、快捷清理项与孤立残留文件。
    pub async fn scan_global_space(&self) -> Result<FfiGlobalSpaceReport, FfiError> {
        let report = self.engine.scan_global_space().await?;
        Ok(report.into())
    }

    /// 检查可更新的 Homebrew 软件包列表。
    pub async fn check_brew_outdated(
        &self,
        greedy: bool,
    ) -> Result<Vec<FfiBrewOutdatedEntry>, FfiError> {
        let entries = self.engine.check_brew_outdated(greedy).await?;
        Ok(entries.into_iter().map(Into::into).collect())
    }

    /// 检查可更新的 Mac App Store 应用列表。
    pub async fn check_mas_outdated(&self) -> Result<Vec<FfiMasOutdatedEntry>, FfiError> {
        let entries = self.engine.check_mas_outdated().await?;
        Ok(entries.into_iter().map(Into::into).collect())
    }

    /// 锁定或解除指定 Homebrew 软件包的版本更新状态。
    pub async fn run_brew_pin(
        &self,
        token: String,
        is_cask: bool,
        pin: bool,
    ) -> Result<bool, FfiError> {
        self.engine.run_brew_pin(&token, is_cask, pin).await?;
        Ok(true)
    }

    /// 清理指定 Homebrew 软件包的历史版本与缓存。
    pub async fn run_brew_cleanup_tokens(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        listener: Option<Box<dyn OperationLogListener>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_brew_cleanup_tokens(operation_id, tokens, build_log_callback(listener))
            .await?;
        Ok(ok)
    }

    /// 升级指定的 Mac App Store 应用并流式回传日志。
    pub async fn run_mas_upgrade(
        &self,
        operation_id: String,
        app_ids: Vec<u64>,
        listener: Option<Box<dyn OperationLogListener>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_mas_command(
                operation_id,
                "upgrade",
                app_ids,
                build_log_callback(listener),
            )
            .await?;
        Ok(ok)
    }

    /// 安装指定的 Mac App Store 应用并流式回传日志。
    pub async fn run_mas_install(
        &self,
        operation_id: String,
        app_id: u64,
        listener: Option<Box<dyn OperationLogListener>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_mas_command(
                operation_id,
                "install",
                vec![app_id],
                build_log_callback(listener),
            )
            .await?;
        Ok(ok)
    }

    /// 升级指定的 Homebrew 软件包并按需请求管理员提权。
    pub async fn run_brew_upgrade(
        &self,
        operation_id: String,
        tokens: Vec<String>,
        is_cask: bool,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_brew_upgrade_with_askpass(
                operation_id,
                tokens,
                is_cask,
                build_log_callback(listener),
                build_askpass_callback(askpass),
            )
            .await?;
        Ok(ok)
    }

    /// 接管或强制覆写指定独立应用的 Homebrew Cask 安装状态。
    pub async fn run_brew_adopt_cask(
        &self,
        request: FfiBrewAdoptCaskRequest,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_brew_adopt_cask_with_askpass(
                request.into(),
                build_log_callback(listener),
                build_askpass_callback(askpass),
            )
            .await?;
        Ok(ok)
    }

    /// 通过 Homebrew 安装指定软件包并按需请求管理员提权。
    pub async fn run_brew_install(
        &self,
        request: FfiBrewInstallRequest,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_brew_install_with_askpass(
                request.into(),
                build_log_callback(listener),
                build_askpass_callback(askpass),
            )
            .await?;
        Ok(ok)
    }

    /// 执行本地 PKG 安装包安装流程并回传实时日志。
    pub async fn run_pkg_installer(
        &self,
        operation_id: String,
        pkg_path: String,
        listener: Option<Box<dyn OperationLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<bool, FfiError> {
        let ok = self
            .engine
            .run_pkg_installer_with_askpass(
                operation_id,
                PathBuf::from(pkg_path),
                build_log_callback(listener),
                build_askpass_callback(askpass),
            )
            .await?;
        Ok(ok)
    }

    /// 取消正在执行中的指定任务。
    pub fn cancel_operation(&self, operation_id: String) -> bool {
        self.engine.cancel_operation(&operation_id)
    }

    /// 持久化记录一条用户操作历史事件。
    pub fn record_activity(
        &self,
        event: FfiNewActivityEvent,
    ) -> Result<FfiActivityEvent, FfiError> {
        let saved = self.engine.record_activity(event.into())?;
        Ok(saved.into())
    }

    /// 按时间倒序分页读取操作历史记录。
    pub fn list_activities(
        &self,
        limit: u32,
        module: Option<FfiActivityModule>,
    ) -> Result<Vec<FfiActivityEvent>, FfiError> {
        let events = self.engine.list_activities(limit, module.map(Into::into))?;
        Ok(events.into_iter().map(Into::into).collect())
    }

    /// 获取全部历史活动的累计释放空间与分模块汇总统计。
    pub fn activity_summary(&self) -> Result<FfiActivitySummary, FfiError> {
        let summary = self.engine.activity_summary()?;
        Ok(summary.into())
    }

    /// 清空全部持久化历史活动记录并返回移除数量。
    pub fn clear_activities(&self) -> Result<u64, FfiError> {
        Ok(self.engine.clear_activities()?)
    }

    /// 查询全部或指定作用域的全局忽略规则列表。
    pub fn list_ignore_rules(
        &self,
        scope: Option<FfiIgnoreScope>,
    ) -> Result<Vec<FfiIgnoreRule>, FfiError> {
        let rules = self.engine.list_ignore_rules(scope.map(Into::into))?;
        Ok(rules.into_iter().map(Into::into).collect())
    }

    /// 新增或更新一条跨模块全局忽略规则。
    pub fn add_ignore_rule(&self, rule: FfiNewIgnoreRule) -> Result<FfiIgnoreRule, FfiError> {
        let saved = self.engine.add_ignore_rule(rule.into())?;
        Ok(saved.into())
    }

    /// 按唯一标识移除一条全局忽略规则。
    pub fn remove_ignore_rule(&self, id: String) -> Result<bool, FfiError> {
        Ok(self.engine.remove_ignore_rule(&id)?)
    }

    /// 读取当前持久化的智能养护扫描偏好配置。
    pub fn smart_care_preferences(&self) -> Result<FfiSmartCarePreferences, FfiError> {
        Ok(self.engine.smart_care_preferences()?.into())
    }

    /// 保存更新后的智能养护扫描偏好配置。
    pub fn save_smart_care_preferences(
        &self,
        preferences: FfiSmartCarePreferences,
    ) -> Result<FfiSmartCarePreferences, FfiError> {
        let saved = self
            .engine
            .save_smart_care_preferences(preferences.into())?;
        Ok(saved.into())
    }

    /// 从本地持久化快照加载最近一次已安装软件扫描结果。
    pub fn load_persisted_software_snapshot(&self) -> Result<Vec<FfiSoftwareItem>, FfiError> {
        let items = self
            .engine
            .load_persisted_software_snapshot()?
            .unwrap_or_default();
        Ok(items.into_iter().map(Into::into).collect())
    }

    /// 从本地持久化快照加载最近一次深度清理扫描报告。
    pub fn load_persisted_cleanup_report(&self) -> Result<Option<FfiCleanupScanReport>, FfiError> {
        let report = self.engine.load_persisted_cleanup_report()?;
        Ok(report.map(Into::into))
    }

    /// 执行智能养护五维编排扫描并实时回调统一扫描进度。
    pub async fn run_smart_care_scan(
        &self,
        operation_id: Option<String>,
        preferences: Option<FfiSmartCarePreferences>,
        listener: Option<Box<dyn ScanProgressListener>>,
    ) -> Result<FfiSmartCareReport, FfiError> {
        let report = self
            .engine
            .run_smart_care_scan(
                operation_id,
                preferences.map(Into::into),
                build_progress_callback(listener),
            )
            .await?;
        Ok(report.into())
    }

    /// 读取最近一次内存缓存或持久化落盘的智能养护扫描报告。
    pub fn get_last_smart_care_report(&self) -> Result<Option<FfiSmartCareReport>, FfiError> {
        let report = self.engine.last_smart_care_report()?;
        Ok(report.map(Into::into))
    }

    /// 从最新智能养护报告与深度清理缓存中剪枝已移除条目并重新落盘健康评分与建议。
    pub fn prune_smart_care_report(
        &self,
        removed_item_ids: Vec<String>,
    ) -> Result<Option<FfiSmartCareReport>, FfiError> {
        let report = self.engine.prune_smart_care_report(removed_item_ids)?;
        Ok(report.map(Into::into))
    }

    /// 计算并返回当前透明可解释的 Mac 综合健康评分。
    pub fn get_mac_health_score(&self) -> Result<FfiMacHealthScore, FfiError> {
        Ok(self.engine.compute_health_score()?.into())
    }

    /// 异步采集系统性能维护任务目录、可选 Spotlight 卷与实时内存概览。
    pub async fn maintenance_overview(&self) -> FfiMaintenanceOverview {
        self.engine.maintenance_overview().await.into()
    }

    /// 异步执行选定的系统性能维护任务集合、流式回传实时执行日志并按需请求管理员提权授权。
    pub async fn run_maintenance_tasks(
        &self,
        request: FfiMaintenanceRunRequest,
        listener: Option<Box<dyn MaintenanceLogListener>>,
        askpass: Option<Box<dyn SudoAskpassProvider>>,
    ) -> Result<FfiMaintenanceRunReport, FfiError> {
        let report = self
            .engine
            .run_maintenance_tasks_with_askpass(
                request.into(),
                build_maintenance_log_callback(listener),
                build_askpass_callback(askpass),
            )
            .await?;
        Ok(report.into())
    }
}
