//! 定义智能养护五维编排、健康评分因子、智能建议与扫描报告的领域模型。

use serde::{Deserialize, Serialize};

use crate::cleanup::{CleanupCategory, CleanupScanReport};

const HEALTH_EXCELLENT_THRESHOLD: u8 = 90; // 极佳健康评级最低分阈值
const HEALTH_GOOD_THRESHOLD: u8 = 75; // 良好健康评级最低分阈值
const HEALTH_FAIR_THRESHOLD: u8 = 55; // 一般健康评级最低分阈值

/// 标识智能养护五合一编排覆盖的核心维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartCareDimension {
    /// 系统缓存、开发缓存与垃圾清理维度。
    Clean,
    /// 安全防护与隐私威胁检测维度。
    Protect,
    /// 性能优化与系统维护维度。
    SpeedUp,
    /// 应用资产与软件包更新检测维度。
    Update,
    /// 重复文件、旧安装包、大文件与休眠项目整理维度。
    Declutter,
}

impl SmartCareDimension {
    /// 按固定展示顺序返回全部五个智能养护维度。
    pub fn all() -> Vec<Self> {
        vec![
            Self::Clean,
            Self::Protect,
            Self::SpeedUp,
            Self::Update,
            Self::Declutter,
        ]
    }

    /// 返回智能养护维度的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Protect => "protect",
            Self::SpeedUp => "speed_up",
            Self::Update => "update",
            Self::Declutter => "declutter",
        }
    }

    /// 返回该维度查看详情时跳转的目标工作区标识。
    pub fn target_section(self) -> &'static str {
        match self {
            Self::Clean => "deep_cleanup",
            Self::Protect => "smart_care",
            Self::SpeedUp => "performance",
            Self::Update => "software",
            Self::Declutter => "deep_cleanup",
        }
    }
}

/// 标识智能养护单个维度的扫描结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartCareDimensionStatus {
    /// 已完成检测且未发现待处理事项。
    Clean,
    /// 发现可处理条目或可用软件更新。
    Actionable,
    /// 预留给后续里程碑接入的标准扩展槽位。
    PlannedSlot,
    /// 用户已在偏好配置中关闭该维度扫描。
    Skipped,
    /// 因权限或非致命异常未能完整获取数据。
    Unavailable,
}

impl SmartCareDimensionStatus {
    /// 返回维度状态的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Actionable => "actionable",
            Self::PlannedSlot => "planned_slot",
            Self::Skipped => "skipped",
            Self::Unavailable => "unavailable",
        }
    }
}

/// 描述智能养护总览中的单张维度状态卡片。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartCareCard {
    /// 卡片对应的养护维度。
    pub dimension: SmartCareDimension,
    /// 卡片当前状态。
    pub status: SmartCareDimensionStatus,
    /// 面向用户展示的主结论标题。
    pub headline: String,
    /// 面向用户展示的补充说明。
    pub detail: String,
    /// 该维度可回收的总字节数。
    pub reclaimable_bytes: u64,
    /// 该维度可安全一键移入废纸篓的字节数。
    pub safe_reclaimable_bytes: u64,
    /// 该维度检出的可处理问题数量。
    pub issue_count: u32,
    /// 该维度可安全一键执行的条目数量。
    pub safe_item_count: u32,
    /// 点击查看详情时跳转的目标工作区标识。
    pub target_section: String,
}

/// 标识健康评分对应的总体健康等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthGrade {
    /// 状态极佳（90 至 100 分）。
    Excellent,
    /// 状态良好（75 至 89 分）。
    Good,
    /// 状态一般（55 至 74 分）。
    Fair,
    /// 需要关注（0 至 54 分）。
    NeedsAttention,
}

impl HealthGrade {
    /// 根据百分制分数映射对应的健康评级。
    pub fn from_score(score: u8) -> Self {
        if score >= HEALTH_EXCELLENT_THRESHOLD {
            Self::Excellent
        } else if score >= HEALTH_GOOD_THRESHOLD {
            Self::Good
        } else if score >= HEALTH_FAIR_THRESHOLD {
            Self::Fair
        } else {
            Self::NeedsAttention
        }
    }

    /// 返回健康评级的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Excellent => "excellent",
            Self::Good => "good",
            Self::Fair => "fair",
            Self::NeedsAttention => "needs_attention",
        }
    }
}

/// 描述影响 Mac 健康评分的单个可解释评估因子。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthScoreFactor {
    /// 评估因子的稳定唯一键名。
    pub key: String,
    /// 评估因子面向用户的展示名称。
    pub title: String,
    /// 对总分产生的带符号分值影响。
    pub impact: i32,
    /// 该因子的实时观测值与评分说明。
    pub detail: String,
}

/// 描述透明可解释的 Mac 综合健康评分结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacHealthScore {
    /// 百分制综合健康得分（0 至 100）。
    pub score: u8,
    /// 综合得分对应的健康评级。
    pub grade: HealthGrade,
    /// 面向用户展示的综合状态摘要。
    pub summary: String,
    /// 逐项列出的评分影响因子明细。
    pub factors: Vec<HealthScoreFactor>,
}

/// 标识智能助手建议条目的处理优先级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationPriority {
    /// 高优先级建议，需尽快处理。
    High,
    /// 中优先级建议，建议适时清理或更新。
    Medium,
    /// 低优先级建议或日常养护提示。
    Low,
}

impl RecommendationPriority {
    /// 返回建议优先级的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// 描述面向智能助手抽屉的可执行养护建议条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartCareRecommendation {
    /// 建议条目的稳定唯一标识。
    pub id: String,
    /// 建议处理优先级。
    pub priority: RecommendationPriority,
    /// 面向用户展示的建议标题。
    pub title: String,
    /// 建议依据的具体扫描发现与操作说明。
    pub detail: String,
    /// 点击建议后跳转的目标工作区标识。
    pub target_section: String,
}

/// 描述智能养护五维编排扫描产出的完整报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartCareReport {
    /// 固定按五维顺序排列的养护卡片列表。
    pub cards: Vec<SmartCareCard>,
    /// 本次体检计算得到的 Mac 健康评分明细。
    pub health_score: MacHealthScore,
    /// 全部维度合计可回收磁盘字节数（无重复统计）。
    pub total_reclaimable_bytes: u64,
    /// 全部维度合计可安全一键清理的字节数。
    pub safe_reclaimable_bytes: u64,
    /// 全部维度发现的待处理问题总数。
    pub total_issue_count: u32,
    /// 允许一键安全移入废纸篓的清理条目唯一标识集合。
    pub safe_actionable_item_ids: Vec<String>,
    /// 关联的单次深度清理扫描原始报告。
    pub cleanup_report: Option<CleanupScanReport>,
    /// 基于真实扫描结果生成的可执行建议列表。
    pub recommendations: Vec<SmartCareRecommendation>,
    /// 报告生成时的 Unix 秒级时间戳。
    pub scanned_at_epoch_secs: i64,
    /// 本次五维编排扫描耗时毫秒数。
    pub duration_ms: u64,
}

/// 返回归属系统清理维度的全部深度清理分类列表。
pub fn clean_dimension_categories() -> Vec<CleanupCategory> {
    vec![
        CleanupCategory::SystemAndAppCaches,
        CleanupCategory::DevToolCaches,
        CleanupCategory::XcodeAppleDev,
        CleanupCategory::AiModelsAndCaches,
        CleanupCategory::OrphanedAppLeftovers,
        CleanupCategory::DockerSlimming,
    ]
}

/// 返回归属杂乱整理维度的全部深度清理分类列表。
pub fn declutter_dimension_categories() -> Vec<CleanupCategory> {
    vec![
        CleanupCategory::DuplicateFiles,
        CleanupCategory::LargeOldFiles,
        CleanupCategory::OldInstallers,
        CleanupCategory::StaleProjectArtifacts,
    ]
}

/// 判断给定深度清理分类是否归属于杂乱整理维度。
pub fn is_declutter_category(category: CleanupCategory) -> bool {
    matches!(
        category,
        CleanupCategory::DuplicateFiles
            | CleanupCategory::LargeOldFiles
            | CleanupCategory::OldInstallers
            | CleanupCategory::StaleProjectArtifacts
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// 验证清理与杂乱整理维度的分类划分互斥且完整覆盖全部深度清理分类。
    #[test]
    fn clean_and_declutter_categories_partition_all_cleanup_categories() {
        let clean: BTreeSet<CleanupCategory> = clean_dimension_categories().into_iter().collect();
        let declutter: BTreeSet<CleanupCategory> =
            declutter_dimension_categories().into_iter().collect();
        let all: BTreeSet<CleanupCategory> = CleanupCategory::all().into_iter().collect();

        assert!(clean.is_disjoint(&declutter));
        let union: BTreeSet<CleanupCategory> = clean.union(&declutter).copied().collect();
        assert_eq!(union, all);
        for cat in &clean {
            assert!(!is_declutter_category(*cat));
        }
        for cat in &declutter {
            assert!(is_declutter_category(*cat));
        }
    }

    /// 验证健康评级边界映射与五维卡片固定顺序符合契约。
    #[test]
    fn health_grade_boundaries_and_dimension_order_match_spec() {
        assert_eq!(HealthGrade::from_score(100), HealthGrade::Excellent);
        assert_eq!(HealthGrade::from_score(90), HealthGrade::Excellent);
        assert_eq!(HealthGrade::from_score(89), HealthGrade::Good);
        assert_eq!(HealthGrade::from_score(75), HealthGrade::Good);
        assert_eq!(HealthGrade::from_score(74), HealthGrade::Fair);
        assert_eq!(HealthGrade::from_score(55), HealthGrade::Fair);
        assert_eq!(HealthGrade::from_score(54), HealthGrade::NeedsAttention);
        assert_eq!(HealthGrade::from_score(0), HealthGrade::NeedsAttention);

        assert_eq!(
            SmartCareDimension::all(),
            vec![
                SmartCareDimension::Clean,
                SmartCareDimension::Protect,
                SmartCareDimension::SpeedUp,
                SmartCareDimension::Update,
                SmartCareDimension::Declutter,
            ]
        );
    }
}
