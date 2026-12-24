//! 定义软件清单、关联产物、更新检测、后台启动项与运行状态领域模型。

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// 标识软件条目的安装或发现来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource {
    /// 独立应用程序包来源。
    AppBundle,
    /// Mac App Store 商店来源。
    AppStore,
    /// Homebrew Cask 桌面应用来源。
    HomebrewCask,
    /// Homebrew Formula 命令行工具来源。
    HomebrewFormula,
    /// macOS 系统内置应用来源。
    System,
    /// 未能归类的未知来源。
    Unknown,
}

/// 标识软件可执行文件支持的处理器架构类型。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryArchitecture {
    /// Apple Silicon 架构。
    AppleSilicon,
    /// Intel 架构。
    Intel,
    /// 同时兼容 Apple Silicon 与 Intel 的通用架构。
    Universal,
    /// 与处理器架构无关的脚本或解释型程序。
    ArchIndependent,
    /// 未能识别的架构类型。
    #[default]
    Unknown,
}

/// 标识应用包静态代码签名的客观技术校验状态。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeSignStatus {
    /// 已通过有效开发者或官方证书签名且密封校验通过。
    SignedValid,
    /// 仅使用 Ad-hoc 临时签名。
    AdHoc,
    /// 应用包未附带任何代码签名。
    Unsigned,
    /// 应用包存在签名但完整密封校验失败或被篡改。
    BrokenSignature,
    /// 尚未完成检测或无法确定签名状态。
    #[default]
    Unknown,
}

/// 标识应用包的 Apple 公证与系统内置信任状态。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotarizationStatus {
    /// 已通过 Apple 公证或来自 App Store 及官方签名信任链。
    Notarized,
    /// 未通过 Apple 公证或被 Gatekeeper 拒绝评估。
    NotNotarized,
    /// macOS 系统内置组件或平台二进制。
    SystemBuiltIn,
    /// 尚未完成检测或无法确定公证状态。
    #[default]
    Unknown,
}

/// 标识卸载关联文件匹配结果的可信度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    /// 通过精确标识符或官方清单确认的关联项。
    Exact,
    /// 通过名称或厂商规则推测的关联项。
    Heuristic,
}

/// 标识应用关联文件或目录的功能分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCategory {
    /// 应用程序本体。
    AppBinary,
    /// 应用缓存目录或文件。
    Cache,
    /// 运行日志文件。
    Logs,
    /// 用户业务数据。
    UserData,
    /// 应用偏好设置文件。
    Preferences,
    /// 应用沙盒容器。
    Container,
    /// 应用共享容器。
    GroupContainer,
    /// 后台启动项配置。
    LaunchAgent,
    /// 特权辅助工具。
    PrivilegedHelper,
    /// 更新暂存包。
    ShipItUpdater,
    /// Homebrew 下载缓存。
    HomebrewCache,
}

impl ArtifactCategory {
    /// 判断该分类是否属于可安全清理且不损失用户数据的缓存类别。
    pub fn is_safe_cache(self) -> bool {
        matches!(
            self,
            Self::Cache | Self::Logs | Self::ShipItUpdater | Self::HomebrewCache
        )
    }

    /// 返回适合界面展示的分类中文名称。
    pub fn display_label(self) -> &'static str {
        match self {
            Self::AppBinary => "应用程序本体",
            Self::Cache => "应用缓存",
            Self::Logs => "运行日志",
            Self::UserData => "用户数据",
            Self::Preferences => "偏好设置",
            Self::Container => "沙盒容器",
            Self::GroupContainer => "共享容器",
            Self::LaunchAgent => "后台启动项",
            Self::PrivilegedHelper => "特权辅助工具",
            Self::ShipItUpdater => "更新暂存包 (ShipIt)",
            Self::HomebrewCache => "Homebrew 下载缓存",
        }
    }
}

/// 描述 macOS 上一条受管软件记录的完整领域信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareItem {
    /// 软件条目的唯一标识。
    pub id: String,
    /// 面向用户展示的软件名称。
    pub name: String,
    /// macOS 应用包标识符。
    pub bundle_id: Option<String>,
    /// 面向用户展示的版本号。
    pub version: Option<String>,
    /// 原始构建版本号。
    pub bundle_version: Option<String>,
    /// 软件安装来源分类。
    pub source: InstallSource,
    /// 软件对外安装路径。
    pub install_path: String,
    /// 符号链接解析后的规范路径。
    pub resolved_path: Option<String>,
    /// 检测到的二进制架构类型。
    pub architecture: BinaryArchitecture,
    /// 实际占用的物理磁盘字节数。
    pub disk_bytes: Option<u64>,
    /// 是否受系统保护不可删除。
    pub is_protected: bool,
    /// Homebrew 软件包标识名。
    pub brew_token: Option<String>,
    /// Homebrew 仓库源名称。
    pub brew_tap: Option<String>,
    /// 是否为用户显式安装的软件包。
    pub installed_on_request: Option<bool>,
    /// 是否处于版本锁定状态。
    pub is_pinned: bool,
    /// Mac App Store 数字应用编号。
    pub mas_app_id: Option<u64>,
    /// Sparkle 更新源地址。
    pub sparkle_feed_url: Option<String>,
    /// Sparkle 更新校验公钥。
    pub sparkle_public_ed_key: Option<String>,
    /// Homebrew Cask 声明的关联清理路径列表。
    pub cask_zap_paths: Vec<String>,
    /// 最近使用或修改的 Unix 时间戳。
    pub last_used_epoch: Option<u64>,
    /// 应用声明的共享容器组标识列表。
    pub app_group_ids: Vec<String>,
    /// 升级时是否需要管理员权限。
    pub requires_admin_upgrade: bool,
    /// 静态代码签名校验状态。
    #[serde(default)]
    pub code_sign_status: CodeSignStatus,
    /// 代码签名证书关联的开发者团队标识。
    #[serde(default)]
    pub signing_team_id: Option<String>,
    /// Apple 公证或系统内置状态。
    #[serde(default)]
    pub notarization_status: NotarizationStatus,
    /// 是否为仅含 32 位 Mach-O 切片的遗留应用。
    #[serde(default)]
    pub is_legacy_32bit: bool,
}

/// 描述归属于某个应用或全局缓存的关联文件条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociatedArtifact {
    /// 关联产物的唯一标识。
    pub id: String,
    /// 产物所在的文件系统路径。
    pub path: String,
    /// 产物展示名称。
    pub display_name: String,
    /// 产物占用的磁盘字节数。
    pub size_bytes: Option<u64>,
    /// 关联匹配的可信度等级。
    pub confidence: ConfidenceLevel,
    /// 产物所属功能分类。
    pub category: ArtifactCategory,
    /// 判定归属关系的说明文本。
    pub reason: String,
    /// 是否受系统安全保护。
    pub is_protected: bool,
    /// 清理时是否需要管理员权限。
    pub requires_admin: bool,
    /// 是否属于可安全清理条目。
    pub safe_to_clean: bool,
}

/// 描述单个应用按功能类别拆分后的存储占用明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStorageBreakdown {
    /// 所属应用的唯一标识。
    pub app_id: String,
    /// 应用本体占用的字节数。
    pub binary_bytes: u64,
    /// 缓存类别占用的字节数。
    pub cache_bytes: u64,
    /// 用户数据占用的字节数。
    pub user_data_bytes: u64,
    /// 其他关联文件占用的字节数。
    pub other_bytes: u64,
    /// 关联产物明细列表。
    pub artifacts: Vec<AssociatedArtifact>,
    /// 因权限受限未能统计的目录数量。
    pub restricted_dir_count: u32,
}

/// 描述单个应用在全局空间回收视图中的可安全清理缓存汇总。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCacheSummary {
    /// 应用唯一标识。
    pub app_id: String,
    /// 应用展示名称。
    pub app_name: String,
    /// 应用安装来源。
    pub source: InstallSource,
    /// 应用安装路径。
    pub install_path: String,
    /// 应用是否受系统保护。
    pub is_protected: bool,
    /// 可安全清理的缓存总字节数。
    pub cache_bytes: u64,
    /// 可安全清理的缓存条目数量。
    pub artifact_count: u32,
    /// 涉及缓存类别的汇总描述。
    pub categories_summary: String,
    /// 可安全清理的关联产物明细。
    pub artifacts: Vec<AssociatedArtifact>,
}

/// 描述已卸载应用遗留的成组孤立残留文件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanLeftoverGroup {
    /// 残留分组唯一标识。
    pub id: String,
    /// 推测对应的原应用名称。
    pub inferred_name: String,
    /// 推测对应的原应用包标识符。
    pub bundle_id: Option<String>,
    /// 残留识别的可信度等级。
    pub confidence: ConfidenceLevel,
    /// 分组内残留文件总字节数。
    pub total_bytes: u64,
    /// 分组包含的残留产物列表。
    pub artifacts: Vec<AssociatedArtifact>,
}

/// 描述汇总应用缓存、快捷缓存与孤立残留的全局空间回收报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSpaceReport {
    /// 应用可清理缓存总字节数。
    pub total_cache_bytes: u64,
    /// 已卸载应用残留总字节数。
    pub total_orphan_bytes: u64,
    /// 快捷清理缓存总字节数。
    pub total_quick_clean_bytes: u64,
    /// 按应用聚合的缓存汇总列表。
    pub app_cache_summaries: Vec<AppCacheSummary>,
    /// 已卸载应用残留分组列表。
    pub orphan_groups: Vec<OrphanLeftoverGroup>,
    /// 可快捷清理的全局缓存条目列表。
    pub quick_clean_items: Vec<AssociatedArtifact>,
    /// 统计过程中遇到的权限受限目录数量。
    pub restricted_dir_count: u32,
}

/// 描述 Homebrew 检测到的可升级软件包信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrewOutdatedEntry {
    /// 软件包标识名。
    pub token: String,
    /// 是否为桌面应用 Cask 类型。
    pub is_cask: bool,
    /// 当前本机已安装的版本列表。
    pub installed_versions: Vec<String>,
    /// 远端可用的最新版本号。
    pub current_version: String,
    /// 是否处于版本锁定状态。
    pub pinned: bool,
    /// 是否为用户显式安装项。
    pub installed_on_request: bool,
}

/// 描述 Mac App Store 检测到的可升级应用信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasOutdatedEntry {
    /// 商店数字应用编号。
    pub app_id: u64,
    /// 应用展示名称。
    pub name: String,
    /// 当前已安装版本号。
    pub installed_version: String,
    /// 商店最新版本号。
    pub latest_version: String,
}

/// 标识 macOS 后台启动项或登录项的作用范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchItemScope {
    /// 当前用户级后台代理。
    UserAgent,
    /// 系统全局级后台代理。
    GlobalAgent,
    /// 系统全局级守护进程。
    GlobalDaemon,
    /// 用户登录启动项。
    LoginItem,
}

/// 描述与应用关联的 macOS 后台启动项记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchItemRecord {
    /// 启动项唯一标识。
    pub id: String,
    /// 启动项任务标签。
    pub label: String,
    /// 启动项配置文件路径。
    pub plist_path: String,
    /// 启动项作用范围。
    pub scope: LaunchItemScope,
    /// 启动项执行的目标程序路径。
    pub program: Option<String>,
    /// 是否在加载时立即运行。
    pub run_at_load: bool,
    /// 是否启用异常退出自动拉起。
    pub keep_alive: bool,
    /// 当前是否处于禁用状态。
    pub is_disabled: bool,
    /// 当前是否已被系统加载。
    pub is_loaded: bool,
    /// 变更状态时是否需要管理员权限。
    pub requires_admin: bool,
}

/// 描述软件升级或卸载执行过程中产生的流式日志事件。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationLogEvent {
    /// 关联操作的唯一标识。
    pub operation_id: String,
    /// 输出流通道名称。
    pub stream: String,
    /// 单行日志内容。
    pub line: String,
    /// 可选的归一化执行进度。
    pub progress: Option<f64>,
    /// 指示操作是否已结束。
    pub is_finished: bool,
    /// 操作结束时的成功与否状态。
    pub succeeded: Option<bool>,
}

/// 描述提权命令执行期间向宿主发起的管理员认证请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoPromptRequest {
    /// 触发提权的操作标识。
    pub operation_id: String,
    /// 向用户展示的认证提示文案。
    pub prompt: String,
    /// 当前认证重试次数。
    pub attempt: u32,
}

/// 描述核心引擎的运行健康快照信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreHealthInfo {
    /// 核心引擎版本号。
    pub engine_version: String,
    /// 编译目标平台三元组。
    pub rust_target: String,
    /// 当前宿主机处理器架构。
    pub host_arch: String,
    /// 已注册的软件发现提供方列表。
    pub registered_providers: Vec<String>,
    /// 引擎启动至今的运行时长毫秒数。
    pub uptime_ms: u64,
}

/// 描述长耗时扫描任务上报的阶段进度事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgressEvent {
    /// 当前扫描阶段名称。
    pub stage: String,
    /// 面向用户的进度说明文本。
    pub message: String,
    /// 已完成的步骤数。
    pub completed_steps: u32,
    /// 预计总步骤数。
    pub total_steps: u32,
    /// 累计已发现的条目数量。
    pub discovered_count: u32,
}

/// 定义按特定来源扫描发现软件条目的可插拔提供方契约。
#[async_trait]
pub trait SoftwareProvider: Send + Sync {
    /// 返回提供方的唯一英文标识符。
    fn id(&self) -> &'static str;

    /// 返回提供方适合展示的名称。
    fn display_name(&self) -> &'static str;

    /// 执行软件发现扫描并返回本来源的软件条目列表。
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError>;
}
