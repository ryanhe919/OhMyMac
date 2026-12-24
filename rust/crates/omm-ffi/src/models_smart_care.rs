//! 面向 Swift 宿主的智能养护五维报告、健康评分与智能建议 FFI 类型定义。

use crate::models_cleanup::FfiCleanupScanReport;

/// 跨 FFI 传输的智能养护五维分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSmartCareDimension {
    Clean,
    Protect,
    SpeedUp,
    Update,
    Declutter,
}

/// 跨 FFI 传输的智能养护维度状态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSmartCareDimensionStatus {
    Clean,
    Actionable,
    PlannedSlot,
    Skipped,
    Unavailable,
}

/// 跨 FFI 传输的智能养护单维度状态卡片。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSmartCareCard {
    pub dimension: FfiSmartCareDimension,
    pub status: FfiSmartCareDimensionStatus,
    pub headline: String,
    pub detail: String,
    pub reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub issue_count: u32,
    pub safe_item_count: u32,
    pub target_section: String,
}

/// 跨 FFI 传输的 Mac 健康评分评级枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiHealthGrade {
    Excellent,
    Good,
    Fair,
    NeedsAttention,
}

/// 跨 FFI 传输的 Mac 健康评分单个透明影响因子。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHealthScoreFactor {
    pub key: String,
    pub title: String,
    pub impact: i32,
    pub detail: String,
}

/// 跨 FFI 传输的 Mac 综合健康评分结构。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMacHealthScore {
    pub score: u8,
    pub grade: FfiHealthGrade,
    pub summary: String,
    pub factors: Vec<FfiHealthScoreFactor>,
}

/// 跨 FFI 传输的智能助手建议优先级枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRecommendationPriority {
    High,
    Medium,
    Low,
}

/// 跨 FFI 传输的单条智能助手可执行建议。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSmartCareRecommendation {
    pub id: String,
    pub priority: FfiRecommendationPriority,
    pub title: String,
    pub detail: String,
    pub target_section: String,
}

/// 跨 FFI 传输的完整智能养护五维编排报告。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSmartCareReport {
    pub cards: Vec<FfiSmartCareCard>,
    pub health_score: FfiMacHealthScore,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub total_issue_count: u32,
    pub safe_actionable_item_ids: Vec<String>,
    pub cleanup_report: Option<FfiCleanupScanReport>,
    pub recommendations: Vec<FfiSmartCareRecommendation>,
    pub scanned_at_epoch_secs: i64,
    pub duration_ms: u64,
}
