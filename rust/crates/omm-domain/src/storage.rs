//! 定义操作历史、跨模块忽略清单、扫描快照缓存与智能养护偏好的领域模型。

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::safety_home::{expand_leading_tilde, normalize_reconcile_path};

const MAX_IGNORE_TARGET_LEN: usize = 4096; // 忽略规则目标字符串的最大允许长度
const MAX_ACTIVITY_TEXT_LEN: usize = 512; // 活动记录标题与动作名称的最大允许长度

/// 标识产生历史活动记录的功能模块。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityModule {
    /// 智能养护五维总控模块。
    SmartCare,
    /// 系统与深度清理模块。
    Cleanup,
    /// 安全查杀与隐私保护模块。
    Protection,
    /// 性能优化与系统维护模块。
    Performance,
    /// 应用管理、更新与卸载模块。
    Applications,
    /// 个人杂乱文件整理模块。
    Clutter,
    /// 空间透镜与文件粉碎模块。
    SpaceLens,
    /// 云端存储清理模块。
    Cloud,
    /// 邮箱收件箱清理模块。
    Email,
    /// 系统通用与基础工具模块。
    System,
}

impl ActivityModule {
    /// 返回全部活动模块枚举的有序集合。
    pub fn all() -> Vec<Self> {
        vec![
            Self::SmartCare,
            Self::Cleanup,
            Self::Protection,
            Self::Performance,
            Self::Applications,
            Self::Clutter,
            Self::SpaceLens,
            Self::Cloud,
            Self::Email,
            Self::System,
        ]
    }

    /// 返回活动模块的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::SmartCare => "smart_care",
            Self::Cleanup => "cleanup",
            Self::Protection => "protection",
            Self::Performance => "performance",
            Self::Applications => "applications",
            Self::Clutter => "clutter",
            Self::SpaceLens => "space_lens",
            Self::Cloud => "cloud",
            Self::Email => "email",
            Self::System => "system",
        }
    }

    /// 将稳定字符串标识解析为活动模块枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        Self::all()
            .into_iter()
            .find(|module| module.id() == normalized)
    }
}

/// 标识单次历史操作的执行终态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityStatus {
    /// 操作全部成功完成。
    Succeeded,
    /// 操作部分成功但存在少量跳过或失败项。
    Partial,
    /// 操作执行失败。
    Failed,
    /// 操作被用户主动取消。
    Cancelled,
}

impl ActivityStatus {
    /// 返回活动状态的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 将稳定字符串标识解析为活动状态枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "succeeded" => Some(Self::Succeeded),
            "partial" => Some(Self::Partial),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 描述持久化存储的单条用户操作历史记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent {
    /// 活动记录唯一标识。
    pub id: String,
    /// 所属功能模块。
    pub module: ActivityModule,
    /// 具体动作标识符。
    pub action: String,
    /// 面向用户展示的操作标题。
    pub title: String,
    /// 可选的结果摘要或异常说明。
    pub detail: Option<String>,
    /// 本次操作释放的磁盘字节数。
    pub reclaimed_bytes: u64,
    /// 本次操作处理的条目总数。
    pub item_count: u32,
    /// 本次操作最终状态。
    pub status: ActivityStatus,
    /// 记录生成的 Unix 秒级时间戳。
    pub created_at_epoch_secs: i64,
}

/// 描述写入新历史活动记录时的输入载体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewActivityEvent {
    /// 所属功能模块。
    pub module: ActivityModule,
    /// 具体动作标识符。
    pub action: String,
    /// 面向用户展示的操作标题。
    pub title: String,
    /// 可选的结果摘要或异常说明。
    pub detail: Option<String>,
    /// 本次操作释放的磁盘字节数。
    pub reclaimed_bytes: u64,
    /// 本次操作处理的条目总数。
    pub item_count: u32,
    /// 本次操作最终状态。
    pub status: ActivityStatus,
}

/// 描述单个模块在活动汇总中的累计统计指标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleActivityTotal {
    /// 统计对应的功能模块。
    pub module: ActivityModule,
    /// 该模块累计活动次数。
    pub event_count: u32,
    /// 该模块累计释放的字节数。
    pub reclaimed_bytes: u64,
}

/// 描述面向活动页与命令行输出的历史累计统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySummary {
    /// 全部历史活动总次数。
    pub total_events: u32,
    /// 累计释放的总磁盘字节数。
    pub total_reclaimed_bytes: u64,
    /// 累计处理的总条目数量。
    pub total_items_processed: u64,
    /// 最近一次活动记录的 Unix 秒级时间戳。
    pub last_activity_epoch_secs: Option<i64>,
    /// 按功能模块拆分的累计统计列表。
    pub module_totals: Vec<ModuleActivityTotal>,
}

/// 标识跨模块全局忽略清单条目的生效范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreScope {
    /// 跨全部功能模块统一生效。
    Global,
    /// 仅在系统与深度清理模块生效。
    Cleanup,
    /// 仅在应用管理与更新模块生效。
    Applications,
    /// 仅在杂乱文件与空间透镜模块生效。
    Clutter,
    /// 仅在安全查杀与隐私保护模块生效。
    Protection,
    /// 仅在性能优化与后台项模块生效。
    Performance,
}

impl IgnoreScope {
    /// 返回全部忽略作用域的有序列表。
    pub fn all() -> Vec<Self> {
        vec![
            Self::Global,
            Self::Cleanup,
            Self::Applications,
            Self::Clutter,
            Self::Protection,
            Self::Performance,
        ]
    }

    /// 返回忽略作用域的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Cleanup => "cleanup",
            Self::Applications => "applications",
            Self::Clutter => "clutter",
            Self::Protection => "protection",
            Self::Performance => "performance",
        }
    }

    /// 将稳定字符串标识解析为忽略作用域枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        Self::all()
            .into_iter()
            .find(|scope| scope.id() == normalized)
    }
}

/// 标识忽略规则匹配候选目标的方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreMatchKind {
    /// 匹配路径本身及其任意子目录与子文件。
    PathPrefix,
    /// 严格按完整标识符字符串精确匹配。
    ExactId,
}

impl IgnoreMatchKind {
    /// 返回匹配方式的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::PathPrefix => "path_prefix",
            Self::ExactId => "exact_id",
        }
    }

    /// 将稳定字符串标识解析为匹配方式枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "path_prefix" => Some(Self::PathPrefix),
            "exact_id" => Some(Self::ExactId),
            _ => None,
        }
    }
}

/// 描述持久化存储的单条跨模块忽略规则。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreRule {
    /// 忽略规则唯一标识。
    pub id: String,
    /// 规则生效的功能模块范围。
    pub scope: IgnoreScope,
    /// 目标匹配方式。
    pub match_kind: IgnoreMatchKind,
    /// 规范化后的忽略路径或资源标识。
    pub target: String,
    /// 可选的用户备注说明。
    pub note: Option<String>,
    /// 规则创建的 Unix 秒级时间戳。
    pub created_at_epoch_secs: i64,
}

impl IgnoreRule {
    /// 判断指定作用域下的候选路径或标识是否命中当前忽略规则（自动展开 `~/` 并统一 `/private` 前缀）。
    pub fn matches(&self, scope: IgnoreScope, candidate: &str) -> bool {
        if self.scope != IgnoreScope::Global && self.scope != scope {
            return false;
        }
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            return false;
        }
        match self.match_kind {
            IgnoreMatchKind::ExactId => trimmed == self.target,
            IgnoreMatchKind::PathPrefix => {
                let norm_target = normalize_prefix_for_match(&self.target);
                let norm_candidate = normalize_prefix_for_match(trimmed);
                !norm_target.is_empty()
                    && (norm_candidate == norm_target
                        || norm_candidate.starts_with(&format!("{norm_target}/")))
            }
        }
    }
}

/// 展开前导波浪号并对绝对路径执行跨模块统一规范化，供前缀忽略匹配复用。
fn normalize_prefix_for_match(raw: &str) -> String {
    let expanded = expand_leading_tilde(raw.trim());
    if expanded.starts_with('/') {
        let normalized = normalize_reconcile_path(&expanded);
        if normalized == "/" {
            return String::new();
        }
        return normalized;
    }
    expanded.trim_end_matches('/').to_string()
}

/// 描述新增忽略规则时的输入参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewIgnoreRule {
    /// 规则生效的功能模块范围。
    pub scope: IgnoreScope,
    /// 目标匹配方式。
    pub match_kind: IgnoreMatchKind,
    /// 待忽略的路径或资源标识。
    pub target: String,
    /// 可选的用户备注说明。
    pub note: Option<String>,
}

/// 描述智能养护五维扫描范围与深度的持久化偏好配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartCarePreferences {
    /// 是否纳入系统清理扫描维度。
    pub include_cleanup: bool,
    /// 是否纳入安全与隐私保护维度。
    pub include_protection: bool,
    /// 是否纳入性能优化与维护维度。
    pub include_performance: bool,
    /// 是否纳入应用更新检测维度。
    pub include_updates: bool,
    /// 是否纳入个人杂乱文件整理维度。
    pub include_clutter: bool,
    /// 是否在智能养护中启用更深层扫描策略。
    pub deep_scan_enabled: bool,
}

impl Default for SmartCarePreferences {
    /// 返回默认全量开启基础维度的智能养护偏好设置。
    fn default() -> Self {
        Self {
            include_cleanup: true,
            include_protection: true,
            include_performance: true,
            include_updates: true,
            include_clutter: true,
            deep_scan_enabled: false,
        }
    }
}

/// 描述按名称持久化缓存的扫描快照记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSnapshotRecord {
    /// 快照唯一键名。
    pub key: String,
    /// 序列化后的快照载荷文本。
    pub payload_json: String,
    /// 最近写入的 Unix 秒级时间戳。
    pub updated_at_epoch_secs: i64,
}

/// 校验并规范化忽略规则的目标路径或标识符。
pub fn normalize_ignore_target(
    match_kind: IgnoreMatchKind,
    raw: &str,
) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidArgument(
            "ignore target cannot be empty".to_string(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "ignore target cannot contain NUL byte".to_string(),
        ));
    }
    if trimmed.len() > MAX_IGNORE_TARGET_LEN {
        return Err(DomainError::InvalidArgument(
            "ignore target exceeds maximum length".to_string(),
        ));
    }
    match match_kind {
        IgnoreMatchKind::ExactId => Ok(trimmed.to_string()),
        IgnoreMatchKind::PathPrefix => {
            let expanded = expand_leading_tilde(trimmed);
            let normalized = expanded.trim_end_matches('/');
            if normalized.is_empty() {
                return Err(DomainError::InvalidArgument(
                    "root directory '/' cannot be added as a prefix ignore rule".to_string(),
                ));
            }
            Ok(normalized.to_string())
        }
    }
}

/// 校验新活动记录的必填字段长度与合法性。
pub fn validate_new_activity(event: &NewActivityEvent) -> Result<(), DomainError> {
    let action = event.action.trim();
    let title = event.title.trim();
    if action.is_empty() || title.is_empty() {
        return Err(DomainError::InvalidArgument(
            "activity action and title cannot be empty".to_string(),
        ));
    }
    if action.contains('\0') || title.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "activity fields cannot contain NUL byte".to_string(),
        ));
    }
    if action.len() > MAX_ACTIVITY_TEXT_LEN || title.len() > MAX_ACTIVITY_TEXT_LEN {
        return Err(DomainError::InvalidArgument(
            "activity action or title exceeds maximum length".to_string(),
        ));
    }
    Ok(())
}

/// 根据原始目标字符串推断旧版清理忽略项对应的匹配方式。
pub fn infer_ignore_match_kind(raw: &str) -> IgnoreMatchKind {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') || trimmed == "~" || trimmed.starts_with("~/") {
        IgnoreMatchKind::PathPrefix
    } else {
        IgnoreMatchKind::ExactId
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证忽略规则作用域隔离与路径前缀精确边界匹配行为。
    #[test]
    fn ignore_rule_matches_scope_and_path_boundaries() {
        let rule = IgnoreRule {
            id: "ign:1".to_string(),
            scope: IgnoreScope::Cleanup,
            match_kind: IgnoreMatchKind::PathPrefix,
            target: "/Users/demo/Projects/keep".to_string(),
            note: None,
            created_at_epoch_secs: 1_730_000_000,
        };
        assert!(rule.matches(IgnoreScope::Cleanup, "/Users/demo/Projects/keep"));
        assert!(rule.matches(IgnoreScope::Cleanup, "/Users/demo/Projects/keep/.venv"));
        assert!(!rule.matches(IgnoreScope::Cleanup, "/Users/demo/Projects/keep-other"));
        assert!(!rule.matches(IgnoreScope::Applications, "/Users/demo/Projects/keep"));

        let global_rule = IgnoreRule {
            scope: IgnoreScope::Global,
            ..rule
        };
        assert!(global_rule.matches(IgnoreScope::Applications, "/Users/demo/Projects/keep"));
    }

    /// 验证忽略目标规范化拒绝空值、根目录前缀及空字节注入。
    #[test]
    fn normalize_ignore_target_rejects_invalid_inputs() {
        assert!(normalize_ignore_target(IgnoreMatchKind::PathPrefix, "").is_err());
        assert!(normalize_ignore_target(IgnoreMatchKind::PathPrefix, "/").is_err());
        assert!(normalize_ignore_target(IgnoreMatchKind::PathPrefix, "///").is_err());
        assert!(normalize_ignore_target(IgnoreMatchKind::ExactId, "bad\0id").is_err());
        assert_eq!(
            normalize_ignore_target(IgnoreMatchKind::PathPrefix, "/Users/demo/app/").ok(),
            Some("/Users/demo/app".to_string())
        );
    }
}
