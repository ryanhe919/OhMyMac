//! 智能养护领域模型与 FFI 传输模型之间的单向与双向转换实现。

use omm_domain::{
    HealthGrade, HealthScoreFactor, MacHealthScore, RecommendationPriority, SmartCareCard,
    SmartCareDimension, SmartCareDimensionStatus, SmartCareRecommendation, SmartCareReport,
};

use crate::models_smart_care::{
    FfiHealthGrade, FfiHealthScoreFactor, FfiMacHealthScore, FfiRecommendationPriority,
    FfiSmartCareCard, FfiSmartCareDimension, FfiSmartCareDimensionStatus,
    FfiSmartCareRecommendation, FfiSmartCareReport,
};

impl From<SmartCareDimension> for FfiSmartCareDimension {
    /// 将领域智能养护维度枚举转换为 FFI 枚举。
    fn from(value: SmartCareDimension) -> Self {
        match value {
            SmartCareDimension::Clean => Self::Clean,
            SmartCareDimension::Protect => Self::Protect,
            SmartCareDimension::SpeedUp => Self::SpeedUp,
            SmartCareDimension::Update => Self::Update,
            SmartCareDimension::Declutter => Self::Declutter,
        }
    }
}

impl From<SmartCareDimensionStatus> for FfiSmartCareDimensionStatus {
    /// 将领域智能养护维度状态转换为 FFI 维度状态。
    fn from(value: SmartCareDimensionStatus) -> Self {
        match value {
            SmartCareDimensionStatus::Clean => Self::Clean,
            SmartCareDimensionStatus::Actionable => Self::Actionable,
            SmartCareDimensionStatus::PlannedSlot => Self::PlannedSlot,
            SmartCareDimensionStatus::Skipped => Self::Skipped,
            SmartCareDimensionStatus::Unavailable => Self::Unavailable,
        }
    }
}

impl From<SmartCareCard> for FfiSmartCareCard {
    /// 将领域智能养护卡片转换为 FFI 卡片记录。
    fn from(value: SmartCareCard) -> Self {
        Self {
            dimension: value.dimension.into(),
            status: value.status.into(),
            headline: value.headline,
            detail: value.detail,
            reclaimable_bytes: value.reclaimable_bytes,
            safe_reclaimable_bytes: value.safe_reclaimable_bytes,
            issue_count: value.issue_count,
            safe_item_count: value.safe_item_count,
            target_section: value.target_section,
        }
    }
}

impl From<HealthGrade> for FfiHealthGrade {
    /// 将领域健康评级转换为 FFI 健康评级。
    fn from(value: HealthGrade) -> Self {
        match value {
            HealthGrade::Excellent => Self::Excellent,
            HealthGrade::Good => Self::Good,
            HealthGrade::Fair => Self::Fair,
            HealthGrade::NeedsAttention => Self::NeedsAttention,
        }
    }
}

impl From<HealthScoreFactor> for FfiHealthScoreFactor {
    /// 将领域健康评分因子转换为 FFI 因子记录。
    fn from(value: HealthScoreFactor) -> Self {
        Self {
            key: value.key,
            title: value.title,
            impact: value.impact,
            detail: value.detail,
        }
    }
}

impl From<MacHealthScore> for FfiMacHealthScore {
    /// 将领域综合健康评分转换为 FFI 健康评分记录。
    fn from(value: MacHealthScore) -> Self {
        Self {
            score: value.score,
            grade: value.grade.into(),
            summary: value.summary,
            factors: value.factors.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<RecommendationPriority> for FfiRecommendationPriority {
    /// 将领域建议优先级转换为 FFI 建议优先级。
    fn from(value: RecommendationPriority) -> Self {
        match value {
            RecommendationPriority::High => Self::High,
            RecommendationPriority::Medium => Self::Medium,
            RecommendationPriority::Low => Self::Low,
        }
    }
}

impl From<SmartCareRecommendation> for FfiSmartCareRecommendation {
    /// 将领域智能建议记录转换为 FFI 建议记录。
    fn from(value: SmartCareRecommendation) -> Self {
        Self {
            id: value.id,
            priority: value.priority.into(),
            title: value.title,
            detail: value.detail,
            target_section: value.target_section,
        }
    }
}

impl From<SmartCareReport> for FfiSmartCareReport {
    /// 将领域智能养护扫描报告转换为 FFI 报告记录。
    fn from(value: SmartCareReport) -> Self {
        Self {
            cards: value.cards.into_iter().map(Into::into).collect(),
            health_score: value.health_score.into(),
            total_reclaimable_bytes: value.total_reclaimable_bytes,
            safe_reclaimable_bytes: value.safe_reclaimable_bytes,
            total_issue_count: value.total_issue_count,
            safe_actionable_item_ids: value.safe_actionable_item_ids,
            cleanup_report: value.cleanup_report.map(Into::into),
            recommendations: value.recommendations.into_iter().map(Into::into).collect(),
            scanned_at_epoch_secs: value.scanned_at_epoch_secs,
            duration_ms: value.duration_ms,
        }
    }
}
