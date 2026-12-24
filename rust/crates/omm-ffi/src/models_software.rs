//! 面向 Swift 宿主的软件资产、存储分析、启动项、事件回调与错误类型定义。

use thiserror::Error;

/// 跨 FFI 传输的软件安装来源分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiInstallSource {
    AppBundle,
    AppStore,
    HomebrewCask,
    HomebrewFormula,
    System,
    Unknown,
}

/// 跨 FFI 传输的二进制指令集架构类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBinaryArchitecture {
    AppleSilicon,
    Intel,
    Universal,
    ArchIndependent,
    Unknown,
}

/// 跨 FFI 传输的静态代码签名校验状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCodeSignStatus {
    SignedValid,
    AdHoc,
    Unsigned,
    BrokenSignature,
    Unknown,
}

/// 跨 FFI 传输的 Apple 公证与系统内置信任状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNotarizationStatus {
    Notarized,
    NotNotarized,
    SystemBuiltIn,
    Unknown,
}

/// 跨 FFI 传输的关联残留文件匹配置信度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConfidenceLevel {
    Exact,
    Heuristic,
}

/// 跨 FFI 传输的应用关联产物类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiArtifactCategory {
    AppBinary,
    Cache,
    Logs,
    UserData,
    Preferences,
    Container,
    GroupContainer,
    LaunchAgent,
    PrivilegedHelper,
    ShipItUpdater,
    HomebrewCache,
}

/// 跨 FFI 传输的 macOS 启动项作用域分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLaunchItemScope {
    UserAgent,
    GlobalAgent,
    GlobalDaemon,
    LoginItem,
}

/// 跨 FFI 传输的核心引擎健康状态与元信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCoreHealthInfo {
    pub engine_version: String,
    pub rust_target: String,
    pub host_arch: String,
    pub registered_providers: Vec<String>,
    pub uptime_ms: u64,
}

/// 跨 FFI 传输的已安装软件条目信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSoftwareItem {
    pub id: String,
    pub name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub bundle_version: Option<String>,
    pub source: FfiInstallSource,
    pub install_path: String,
    pub resolved_path: Option<String>,
    pub architecture: FfiBinaryArchitecture,
    pub disk_bytes: Option<u64>,
    pub is_protected: bool,
    pub brew_token: Option<String>,
    pub brew_tap: Option<String>,
    pub installed_on_request: Option<bool>,
    pub is_pinned: bool,
    pub mas_app_id: Option<u64>,
    pub sparkle_feed_url: Option<String>,
    pub sparkle_public_ed_key: Option<String>,
    pub cask_zap_paths: Vec<String>,
    pub last_used_epoch: Option<u64>,
    pub app_group_ids: Vec<String>,
    pub requires_admin_upgrade: bool,
    pub code_sign_status: FfiCodeSignStatus,
    pub signing_team_id: Option<String>,
    pub notarization_status: FfiNotarizationStatus,
    pub is_legacy_32bit: bool,
}

/// 跨 FFI 传输的单个应用关联文件或目录描述。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAssociatedArtifact {
    pub id: String,
    pub path: String,
    pub display_name: String,
    pub size_bytes: Option<u64>,
    pub confidence: FfiConfidenceLevel,
    pub category: FfiArtifactCategory,
    pub reason: String,
    pub is_protected: bool,
    pub requires_admin: bool,
    pub safe_to_clean: bool,
}

/// 跨 FFI 传输的应用磁盘空间分类明细。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAppStorageBreakdown {
    pub app_id: String,
    pub binary_bytes: u64,
    pub cache_bytes: u64,
    pub user_data_bytes: u64,
    pub other_bytes: u64,
    pub artifacts: Vec<FfiAssociatedArtifact>,
    pub restricted_dir_count: u32,
}

/// 跨 FFI 传输的单个应用缓存占用汇总信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAppCacheSummary {
    pub app_id: String,
    pub app_name: String,
    pub source: FfiInstallSource,
    pub install_path: String,
    pub is_protected: bool,
    pub cache_bytes: u64,
    pub artifact_count: u32,
    pub categories_summary: String,
    pub artifacts: Vec<FfiAssociatedArtifact>,
}

/// 跨 FFI 传输的孤立残留文件分组信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOrphanLeftoverGroup {
    pub id: String,
    pub inferred_name: String,
    pub bundle_id: Option<String>,
    pub confidence: FfiConfidenceLevel,
    pub total_bytes: u64,
    pub artifacts: Vec<FfiAssociatedArtifact>,
}

/// 跨 FFI 传输的全局可回收空间扫描报告。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGlobalSpaceReport {
    pub total_cache_bytes: u64,
    pub total_orphan_bytes: u64,
    pub total_quick_clean_bytes: u64,
    pub app_cache_summaries: Vec<FfiAppCacheSummary>,
    pub orphan_groups: Vec<FfiOrphanLeftoverGroup>,
    pub quick_clean_items: Vec<FfiAssociatedArtifact>,
    pub restricted_dir_count: u32,
}

/// 跨 FFI 传输的可更新 Homebrew 软件包信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrewOutdatedEntry {
    pub token: String,
    pub is_cask: bool,
    pub installed_versions: Vec<String>,
    pub current_version: String,
    pub pinned: bool,
    pub installed_on_request: bool,
}

/// 跨 FFI 传输的可更新 App Store 应用信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMasOutdatedEntry {
    pub app_id: u64,
    pub name: String,
    pub installed_version: String,
    pub latest_version: String,
}

/// 跨 FFI 传输的后台启动项记录信息。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLaunchItemRecord {
    pub id: String,
    pub label: String,
    pub plist_path: String,
    pub scope: FfiLaunchItemScope,
    pub program: Option<String>,
    pub run_at_load: bool,
    pub keep_alive: bool,
    pub is_disabled: bool,
    pub is_loaded: bool,
    pub requires_admin: bool,
}

/// 跨 FFI 传输的操作执行实时日志事件。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiOperationLogEvent {
    pub operation_id: String,
    pub stream: String,
    pub line: String,
    pub progress: Option<f64>,
    pub is_finished: bool,
    pub succeeded: Option<bool>,
}

/// 跨 FFI 传输的扫描阶段实时进度事件。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiScanProgressEvent {
    pub stage: String,
    pub message: String,
    pub completed_steps: u32,
    pub total_steps: u32,
    pub discovered_count: u32,
}

/// 跨 FFI 传输的管理员提权密码请求上下文。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSudoPromptRequest {
    pub operation_id: String,
    pub prompt: String,
    pub attempt: u32,
}

/// 跨 FFI 传输的后台启动项启停操作请求参数。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLaunchItemToggleRequest {
    pub operation_id: String,
    pub label: String,
    pub plist_path: String,
    pub scope: FfiLaunchItemScope,
    pub enabled: bool,
}

/// 跨 FFI 传输的 Homebrew Cask 接管或覆写安装请求参数。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrewAdoptCaskRequest {
    pub operation_id: String,
    pub token: String,
    pub appdir: Option<String>,
    pub force_overwrite: bool,
}

/// 跨 FFI 传输的 Homebrew 软件包安装请求参数。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrewInstallRequest {
    pub operation_id: String,
    pub token: String,
    pub is_cask: bool,
    pub appdir: Option<String>,
}

/// 跨 FFI 边界返回给宿主层的统一错误类型。
#[derive(Debug, Error, uniffi::Error)]
pub enum FfiError {
    #[error("{message}")]
    ProtectedPath { message: String },
    #[error("{message}")]
    InvalidArgument { message: String },
    #[error("{message}")]
    OperationFailed { message: String },
}

/// 宿主侧实现的扫描进度事件监听回调接口。
#[uniffi::export(callback_interface)]
pub trait ScanProgressListener: Send + Sync {
    /// 接收单次扫描进度变更事件。
    fn on_progress(&self, event: FfiScanProgressEvent);
}

/// 宿主侧实现的任务执行日志流监听回调接口。
#[uniffi::export(callback_interface)]
pub trait OperationLogListener: Send + Sync {
    /// 接收单条实时操作日志事件。
    fn on_log(&self, event: FfiOperationLogEvent);
}

/// 宿主侧实现的管理员提权凭证按需提供回调接口。
#[uniffi::export(callback_interface)]
pub trait SudoAskpassProvider: Send + Sync {
    /// 按需向宿主请求管理员密码，取消时返回空值。
    fn request_password(&self, request: FfiSudoPromptRequest) -> Option<String>;
}
