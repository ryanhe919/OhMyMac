//! 定义深度磁盘清理策略、候选项、配置项与执行结果的领域模型。

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::safety::{MacOsSafetyGuard, SafetyGuard};
use crate::safety_home::{expand_leading_tilde, normalize_reconcile_path};

const DEFAULT_STALE_PROJECT_DAYS: u32 = 30; // 休眠项目默认不活跃天数阈值
const DEFAULT_DUPLICATE_MIN_BYTES: u64 = 1_048_576; // 重复文件默认最小字节阈值
const DEFAULT_LARGE_FILE_MIN_BYTES: u64 = 524_288_000; // 大文件默认最小字节阈值
const DEFAULT_LARGE_FILE_INACTIVE_DAYS: u32 = 90; // 陈旧大文件默认不活跃天数阈值
const DEFAULT_DOCKER_UNUSED_DAYS: u32 = 30; // Docker 资源默认闲置天数阈值
const DEFAULT_XCODE_DERIVED_DATA_DAYS: u32 = 14; // Xcode 派生数据默认过期天数阈值

/// 标识深度清理功能覆盖的策略分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupCategory {
    /// 长期未活跃项目的依赖与构建产物。
    StaleProjectArtifacts,
    /// 内容完全一致的重复文件副本。
    DuplicateFiles,
    /// 多版本或已安装的旧安装包文件。
    OldInstallers,
    /// Docker 闲置镜像、卷、容器与构建缓存。
    DockerSlimming,
    /// 包管理器与语言工具链全局缓存。
    DevToolCaches,
    /// Xcode 与 Apple 开发相关缓存产物。
    XcodeAppleDev,
    /// 本地 AI 模型权重与推理缓存。
    AiModelsAndCaches,
    /// 已卸载应用遗留的残留文件。
    OrphanedAppLeftovers,
    /// 用户目录中的大文件与陈旧文件。
    LargeOldFiles,
    /// 可重建应用缓存与系统维护提示。
    SystemAndAppCaches,
}

impl CleanupCategory {
    /// 返回全部深度清理分类的有序列表。
    pub fn all() -> Vec<Self> {
        vec![
            Self::StaleProjectArtifacts,
            Self::DuplicateFiles,
            Self::OldInstallers,
            Self::DockerSlimming,
            Self::DevToolCaches,
            Self::XcodeAppleDev,
            Self::AiModelsAndCaches,
            Self::OrphanedAppLeftovers,
            Self::LargeOldFiles,
            Self::SystemAndAppCaches,
        ]
    }

    /// 返回清理分类的稳定字符串标识。
    pub fn id(&self) -> &'static str {
        match self {
            Self::StaleProjectArtifacts => "stale_project_artifacts",
            Self::DuplicateFiles => "duplicate_files",
            Self::OldInstallers => "old_installers",
            Self::DockerSlimming => "docker_slimming",
            Self::DevToolCaches => "dev_tool_caches",
            Self::XcodeAppleDev => "xcode_apple_dev",
            Self::AiModelsAndCaches => "ai_models_and_caches",
            Self::OrphanedAppLeftovers => "orphaned_app_leftovers",
            Self::LargeOldFiles => "large_old_files",
            Self::SystemAndAppCaches => "system_and_app_caches",
        }
    }

    /// 返回清理分类面向用户的中文名称。
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::StaleProjectArtifacts => "休眠项目依赖与构建",
            Self::DuplicateFiles => "完全重复文件",
            Self::OldInstallers => "多版本与旧安装包",
            Self::DockerSlimming => "Docker 瘦身",
            Self::DevToolCaches => "包管理器与语言缓存",
            Self::XcodeAppleDev => "Xcode 与 Apple 开发",
            Self::AiModelsAndCaches => "本地 AI 模型与缓存",
            Self::OrphanedAppLeftovers => "已卸载应用残留",
            Self::LargeOldFiles => "大文件与陈旧文件",
            Self::SystemAndAppCaches => "应用缓存与系统提示",
        }
    }
}

/// 标识已确认清理候选条目的执行动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupActionKind {
    /// 移入系统废纸篓的可逆删除动作。
    MoveToTrash,
    /// 删除指定 Docker 镜像。
    DockerImageRemove,
    /// 删除指定 Docker 数据卷。
    DockerVolumeRemove,
    /// 删除指定已停止的 Docker 容器。
    DockerContainerRemove,
    /// 清理 Docker 构建缓存。
    DockerBuildCachePrune,
    /// 删除指定本地 Ollama 模型。
    OllamaModelRemove,
    /// 通过 simctl 清理不可用的旧版模拟器设备。
    XcodeUnavailableSimulatorsPrune,
    /// 永久清倒指定磁盘卷的废纸篓内容（不可撤销）。
    EmptyTrashVolume,
    /// 执行 Time Machine 本地 APFS 快照瘦身或删除指定快照（不可撤销）。
    TimeMachineThinSnapshots,
    /// 清理可重签第三方应用包内的冗余本地化语言包并安全重签校验（不可撤销）。
    RemoveAppLanguages,
    /// 裁剪可重签第三方通用二进制应用的非宿主机架构切片并安全重签校验（不可撤销）。
    ThinUniversalBinary,
    /// 仅作信息提示或受保护条目，不执行自动删除。
    AdvisoryOnly,
}

/// 标识清理候选项的风险与默认勾选建议等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupRiskLevel {
    /// 可安全重建或可明确判定冗余的低风险项。
    Safe,
    /// 需要用户主动审阅确认的中风险项。
    ReviewRequired,
    /// 受运行状态或安全策略保护的不可清理项。
    Protected,
}

/// 描述单条深度清理候选项或受保护提示记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupItem {
    /// 候选项唯一标识。
    pub id: String,
    /// 所属深度清理分类。
    pub category: CleanupCategory,
    /// 细分来源或子类别名称。
    pub subcategory: String,
    /// 面向用户展示的条目标题。
    pub title: String,
    /// 目标文件或资源路径。
    pub target_path: String,
    /// 执行清理动作所需的资源标识。
    pub resource_id: String,
    /// 预计可回收的磁盘字节数。
    pub size_bytes: u64,
    /// 最近修改时间的 Unix 秒级时间戳。
    pub last_modified_epoch_secs: Option<i64>,
    /// 距离最近活跃经过的天数。
    pub inactive_days: Option<u32>,
    /// 风险等级判定。
    pub risk: CleanupRiskLevel,
    /// 对应的清理执行动作类型。
    pub action: CleanupActionKind,
    /// 是否建议默认勾选。
    pub recommended_selected: bool,
    /// 纳入清理候选的原因说明。
    pub reason: String,
    /// 清理后重新构建或恢复的提示。
    pub rebuild_hint: Option<String>,
    /// 归属分组的唯一标识。
    pub group_id: Option<String>,
    /// 归属分组的展示标题。
    pub group_title: Option<String>,
    /// 是否为分组内建议保留的主条目。
    pub is_group_primary: bool,
    /// 关联的工程根目录路径。
    pub project_root: Option<String>,
    /// 受保护条目不可删除的具体原因。
    pub protection_reason: Option<String>,
    /// 附加展示的元信息说明列表。
    pub metadata_notes: Vec<String>,
}

/// 描述可持久化与自定义的深度清理扫描配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupConfig {
    /// 判定休眠项目的不活跃天数阈值。
    pub stale_project_days: u32,
    /// 用户显式指定的工程根目录列表。
    pub project_roots: Vec<String>,
    /// 是否自动发现本机常见开发工程根目录。
    pub auto_detect_project_roots: bool,
    /// 参与通用扫描的用户目录列表。
    pub scan_directories: Vec<String>,
    /// 重复文件检测的最小文件字节数。
    pub duplicate_min_bytes: u64,
    /// 大文件雷达的最小文件字节数。
    pub large_file_min_bytes: u64,
    /// 大文件被视为陈旧的最少不活跃天数。
    pub large_file_inactive_days: u32,
    /// Docker 资源被视为闲置的最少天数。
    pub docker_unused_days: u32,
    /// Xcode 派生数据被视为过期的最少天数。
    pub xcode_derived_data_days: u32,
    /// 已启用的深度清理分类列表。
    pub enabled_categories: Vec<CleanupCategory>,
    /// 扫描时排除忽略的路径或标识列表。
    pub ignored_paths: Vec<String>,
    /// 是否启用应用冗余语言包与通用二进制架构瘦身扫描（默认关闭）。
    #[serde(default)]
    pub enable_binary_slimming: bool,
    /// 应用语言包瘦身时额外保留的语言代码列表。
    #[serde(default)]
    pub preserved_languages: Vec<String>,
}

impl CleanupConfig {
    /// 构建适用于 macOS 环境的默认深度清理配置。
    pub fn default_macos() -> Self {
        let mut scan_directories = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            let home_path = PathBuf::from(home);
            scan_directories.push(home_path.join("Documents").to_string_lossy().to_string());
            scan_directories.push(home_path.join("Downloads").to_string_lossy().to_string());
        }

        Self {
            stale_project_days: DEFAULT_STALE_PROJECT_DAYS,
            project_roots: Vec::new(),
            auto_detect_project_roots: true,
            scan_directories,
            duplicate_min_bytes: DEFAULT_DUPLICATE_MIN_BYTES,
            large_file_min_bytes: DEFAULT_LARGE_FILE_MIN_BYTES,
            large_file_inactive_days: DEFAULT_LARGE_FILE_INACTIVE_DAYS,
            docker_unused_days: DEFAULT_DOCKER_UNUSED_DAYS,
            xcode_derived_data_days: DEFAULT_XCODE_DERIVED_DATA_DAYS,
            enabled_categories: CleanupCategory::all(),
            ignored_paths: Vec::new(),
            enable_binary_slimming: false,
            preserved_languages: Vec::new(),
        }
    }

    /// 判断指定的深度清理分类是否已启用。
    pub fn is_category_enabled(&self, category: CleanupCategory) -> bool {
        self.enabled_categories.contains(&category)
    }

    /// 判断给定路径或资源标识是否命中忽略规则（支持展开前导 `~/` 与 `/private` 前缀归一化）。
    pub fn is_ignored(&self, path_or_id: &str) -> bool {
        let trimmed = path_or_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        let expanded_cand = expand_leading_tilde(trimmed);
        let cand_is_abs = expanded_cand.starts_with('/');
        let norm_cand = if cand_is_abs {
            normalize_reconcile_path(&expanded_cand)
        } else {
            expanded_cand.trim_end_matches('/').to_string()
        };

        self.ignored_paths.iter().any(|ignored| {
            let ig_trimmed = ignored.trim();
            if ig_trimmed.is_empty() {
                return false;
            }
            let expanded_ig = expand_leading_tilde(ig_trimmed);
            if expanded_ig.starts_with('/') {
                let norm_ig = normalize_reconcile_path(&expanded_ig);
                !norm_ig.is_empty()
                    && cand_is_abs
                    && (norm_cand == norm_ig
                        || (norm_ig != "/" && norm_cand.starts_with(&format!("{norm_ig}/"))))
            } else {
                trimmed == ig_trimmed || norm_cand == ig_trimmed.trim_end_matches('/')
            }
        })
    }
}

/// 严格校验单条清理项是否满足一键安全移入废纸篓（Safe + MoveToTrash + 推荐勾选 + 非主副本 + 安全路径）条件。
pub fn is_safe_one_click_item(item: &CleanupItem) -> bool {
    if item.risk != CleanupRiskLevel::Safe
        || item.action != CleanupActionKind::MoveToTrash
        || !item.recommended_selected
        || item.is_group_primary
    {
        return false;
    }
    let trimmed = item.target_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return false;
    }
    let has_traversal = path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir));
    if has_traversal {
        return false;
    }
    MacOsSafetyGuard.validate_removable(path).is_ok()
}

impl Default for CleanupConfig {
    /// 返回默认的 macOS 深度清理配置。
    fn default() -> Self {
        Self::default_macos()
    }
}

/// 描述深度清理报告中单个分类的统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategorySummary {
    /// 统计对应的清理分类。
    pub category: CleanupCategory,
    /// 该分类下发现的候选项总数。
    pub item_count: u32,
    /// 该分类预计可回收的总字节数。
    pub reclaimable_bytes: u64,
    /// 该分类下受保护的条目数量。
    pub protected_count: u32,
    /// 分类级别的附加状态说明。
    pub status_note: Option<String>,
}

/// 描述面向界面与命令行返回的完整深度清理扫描报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupScanReport {
    /// 全部发现的清理候选项与提示列表。
    pub items: Vec<CleanupItem>,
    /// 各清理分类的汇总统计列表。
    pub category_summaries: Vec<CategorySummary>,
    /// 全部候选项合计可回收字节数。
    pub total_reclaimable_bytes: u64,
    /// 低风险安全候选项合计可回收字节数。
    pub safe_reclaimable_bytes: u64,
    /// 实际扫描过的工程根目录列表。
    pub scanned_project_roots: Vec<String>,
    /// 实际扫描过的通用用户目录列表。
    pub scanned_directories: Vec<String>,
    /// 检测到的本机 Docker 运行时名称。
    pub docker_runtime: Option<String>,
    /// 本机 Docker 服务是否可用。
    pub docker_available: bool,
    /// 扫描过程中记录的非致命告警列表。
    pub warnings: Vec<String>,
    /// 本次扫描耗时毫秒数。
    pub duration_ms: u64,
}

/// 描述提交给核心引擎执行的单条清理动作请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupActionRequest {
    /// 对应清理候选项的唯一标识。
    pub item_id: String,
    /// 需要执行的清理动作类型。
    pub action: CleanupActionKind,
    /// 动作目标资源标识。
    pub resource_id: String,
    /// 动作目标文件系统路径。
    pub target_path: String,
}

/// 描述单条清理动作的执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupActionOutcome {
    /// 对应清理候选项的唯一标识。
    pub item_id: String,
    /// 清理动作是否执行成功。
    pub succeeded: bool,
    /// 实际释放的磁盘字节数。
    pub reclaimed_bytes: u64,
    /// 执行结果或失败原因说明。
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证忽略路径匹配规则能精确命中目录自身及其子路径。
    #[test]
    fn cleanup_config_ignore_matching_handles_subpaths() {
        let mut cfg = CleanupConfig::default_macos();
        cfg.ignored_paths
            .push("/Users/demo/Projects/keep-me/".to_string());
        assert!(cfg.is_ignored("/Users/demo/Projects/keep-me"));
        assert!(cfg.is_ignored("/Users/demo/Projects/keep-me/.venv"));
        assert!(!cfg.is_ignored("/Users/demo/Projects/keep-me-not/.venv"));
    }

    /// 验证默认清理配置关闭应用语言包与二进制瘦身并初始化空保留语言列表。
    #[test]
    fn cleanup_config_defaults_binary_slimming_off() {
        let cfg = CleanupConfig::default_macos();
        assert!(!cfg.enable_binary_slimming);
        assert!(cfg.preserved_languages.is_empty());
    }
}
