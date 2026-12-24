//! 面向 Swift 宿主的深度清理分类、扫描报告、配置与执行结果类型定义。

/// 跨 FFI 传输的深度清理业务分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleanupCategory {
    StaleProjectArtifacts,
    DuplicateFiles,
    OldInstallers,
    DockerSlimming,
    DevToolCaches,
    XcodeAppleDev,
    AiModelsAndCaches,
    OrphanedAppLeftovers,
    LargeOldFiles,
    SystemAndAppCaches,
}

/// 跨 FFI 传输的深度清理执行动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleanupActionKind {
    MoveToTrash,
    DockerImageRemove,
    DockerVolumeRemove,
    DockerContainerRemove,
    DockerBuildCachePrune,
    OllamaModelRemove,
    XcodeUnavailableSimulatorsPrune,
    EmptyTrashVolume,
    TimeMachineThinSnapshots,
    RemoveAppLanguages,
    ThinUniversalBinary,
    AdvisoryOnly,
}

/// 跨 FFI 传输的深度清理风险等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleanupRiskLevel {
    Safe,
    ReviewRequired,
    Protected,
}

/// 跨 FFI 传输的单条深度清理候选条目。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupItem {
    pub id: String,
    pub category: FfiCleanupCategory,
    pub subcategory: String,
    pub title: String,
    pub target_path: String,
    pub resource_id: String,
    pub size_bytes: u64,
    pub last_modified_epoch_secs: Option<i64>,
    pub inactive_days: Option<u32>,
    pub risk: FfiCleanupRiskLevel,
    pub action: FfiCleanupActionKind,
    pub recommended_selected: bool,
    pub reason: String,
    pub rebuild_hint: Option<String>,
    pub group_id: Option<String>,
    pub group_title: Option<String>,
    pub is_group_primary: bool,
    pub project_root: Option<String>,
    pub protection_reason: Option<String>,
    pub metadata_notes: Vec<String>,
}

/// 跨 FFI 传输的深度清理持久化扫描配置。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupConfig {
    pub stale_project_days: u32,
    pub project_roots: Vec<String>,
    pub auto_detect_project_roots: bool,
    pub scan_directories: Vec<String>,
    pub duplicate_min_bytes: u64,
    pub large_file_min_bytes: u64,
    pub large_file_inactive_days: u32,
    pub docker_unused_days: u32,
    pub xcode_derived_data_days: u32,
    pub enabled_categories: Vec<FfiCleanupCategory>,
    pub ignored_paths: Vec<String>,
    pub enable_binary_slimming: bool,
    pub preserved_languages: Vec<String>,
}

/// 跨 FFI 传输的单个深度清理分类统计汇总。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCategorySummary {
    pub category: FfiCleanupCategory,
    pub item_count: u32,
    pub reclaimable_bytes: u64,
    pub protected_count: u32,
    pub status_note: Option<String>,
}

/// 跨 FFI 传输的完整深度清理扫描报告。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupScanReport {
    pub items: Vec<FfiCleanupItem>,
    pub category_summaries: Vec<FfiCategorySummary>,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub scanned_project_roots: Vec<String>,
    pub scanned_directories: Vec<String>,
    pub docker_runtime: Option<String>,
    pub docker_available: bool,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

/// 跨 FFI 传输的单项深度清理执行请求。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupActionRequest {
    pub item_id: String,
    pub action: FfiCleanupActionKind,
    pub resource_id: String,
    pub target_path: String,
}

/// 跨 FFI 传输的单项深度清理执行结果。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleanupActionOutcome {
    pub item_id: String,
    pub succeeded: bool,
    pub reclaimed_bytes: u64,
    pub message: String,
}
