//! 面向 Swift 宿主的持久化活动历史、跨模块忽略清单与智能养护偏好类型定义。

/// 跨 FFI 传输的活动记录所属功能模块。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiActivityModule {
    SmartCare,
    Cleanup,
    Protection,
    Performance,
    Applications,
    Clutter,
    SpaceLens,
    Cloud,
    Email,
    System,
}

/// 跨 FFI 传输的活动记录执行终态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiActivityStatus {
    Succeeded,
    Partial,
    Failed,
    Cancelled,
}

/// 跨 FFI 传输的单条持久化活动历史记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiActivityEvent {
    pub id: String,
    pub module: FfiActivityModule,
    pub action: String,
    pub title: String,
    pub detail: Option<String>,
    pub reclaimed_bytes: u64,
    pub item_count: u32,
    pub status: FfiActivityStatus,
    pub created_at_epoch_secs: i64,
}

/// 跨 FFI 传输的新增活动历史输入载荷。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNewActivityEvent {
    pub module: FfiActivityModule,
    pub action: String,
    pub title: String,
    pub detail: Option<String>,
    pub reclaimed_bytes: u64,
    pub item_count: u32,
    pub status: FfiActivityStatus,
}

/// 跨 FFI 传输的单个模块历史统计汇总。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiModuleActivityTotal {
    pub module: FfiActivityModule,
    pub event_count: u32,
    pub reclaimed_bytes: u64,
}

/// 跨 FFI 传输的历史活动全局汇总摘要。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiActivitySummary {
    pub total_events: u32,
    pub total_reclaimed_bytes: u64,
    pub total_items_processed: u64,
    pub last_activity_epoch_secs: Option<i64>,
    pub module_totals: Vec<FfiModuleActivityTotal>,
}

/// 跨 FFI 传输的全局忽略规则作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiIgnoreScope {
    Global,
    Cleanup,
    Applications,
    Clutter,
    Protection,
    Performance,
}

/// 跨 FFI 传输的忽略规则匹配方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiIgnoreMatchKind {
    PathPrefix,
    ExactId,
}

/// 跨 FFI 传输的单条持久化忽略规则。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIgnoreRule {
    pub id: String,
    pub scope: FfiIgnoreScope,
    pub match_kind: FfiIgnoreMatchKind,
    pub target: String,
    pub note: Option<String>,
    pub created_at_epoch_secs: i64,
}

/// 跨 FFI 传输的新增忽略规则输入参数。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNewIgnoreRule {
    pub scope: FfiIgnoreScope,
    pub match_kind: FfiIgnoreMatchKind,
    pub target: String,
    pub note: Option<String>,
}

/// 跨 FFI 传输的智能养护扫描偏好配置。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSmartCarePreferences {
    pub include_cleanup: bool,
    pub include_protection: bool,
    pub include_performance: bool,
    pub include_updates: bool,
    pub include_clutter: bool,
    pub deep_scan_enabled: bool,
}
