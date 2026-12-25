//! 定义第三方云盘 OAuth 2.0 直连配置、配额、文件元数据与分析报告的领域模型。

use serde::{Deserialize, Serialize};

pub const DEFAULT_REMOTE_CLOUD_LARGE_BYTES: u64 = 100_000_000; // 云端直连大文件默认最小体积阈值（100 MB）
pub const DEFAULT_REMOTE_CLOUD_STALE_DAYS: u32 = 180; // 云端直连陈旧文件默认最小闲置天数阈值
pub const DEFAULT_REMOTE_CLOUD_MAX_ITEMS: u32 = 5_000; // 云端直连单次分析默认最大文件条目上限
pub const HARD_REMOTE_CLOUD_MAX_ITEMS: u32 = 10_000; // 云端直连单次分析允许的最大文件条目硬上限

/// 标识支持 OAuth 2.0 PKCE 直连清理的第三方云盘提供方。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteCloudProvider {
    /// Google Drive 云端直连。
    GoogleDrive,
    /// Microsoft OneDrive 云端直连。
    OneDrive,
    /// Dropbox 云端直连。
    Dropbox,
}

impl RemoteCloudProvider {
    /// 返回全部受支持的第三方云盘直连提供方有序列表。
    pub fn all() -> Vec<Self> {
        vec![Self::GoogleDrive, Self::OneDrive, Self::Dropbox]
    }

    /// 返回提供方的稳定下划线标识符。
    pub fn id(self) -> &'static str {
        match self {
            Self::GoogleDrive => "google_drive",
            Self::OneDrive => "onedrive",
            Self::Dropbox => "dropbox",
        }
    }

    /// 返回提供方用于命令行与回调路径的短横线标识符。
    pub fn slug(self) -> &'static str {
        match self {
            Self::GoogleDrive => "google-drive",
            Self::OneDrive => "onedrive",
            Self::Dropbox => "dropbox",
        }
    }

    /// 返回提供方的标准展示名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::GoogleDrive => "Google Drive",
            Self::OneDrive => "OneDrive",
            Self::Dropbox => "Dropbox",
        }
    }

    /// 从命令行或配置字符串解析第三方云盘直连提供方枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "google" | "gdrive" | "google_drive" | "google-drive" => Some(Self::GoogleDrive),
            "onedrive" | "one_drive" | "one-drive" | "microsoft" => Some(Self::OneDrive),
            "dropbox" | "dbx" => Some(Self::Dropbox),
            _ => None,
        }
    }
}

/// 描述单个第三方云盘提供方的官方 OAuth 2.0 PKCE 端点与主机白名单元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthProviderDescriptor {
    /// 所属第三方云盘提供方。
    pub provider: RemoteCloudProvider,
    /// 官方 HTTPS OAuth 授权入口地址。
    pub authorize_endpoint: String,
    /// 官方 HTTPS OAuth 令牌签发与刷新地址。
    pub token_endpoint: String,
    /// 可选的官方 HTTPS 令牌吊销地址。
    pub revoke_endpoint: Option<String>,
    /// 官方云盘 REST API 基础地址。
    pub api_base_url: String,
    /// 直连清理所需的最小权限作用域列表。
    pub default_scopes: Vec<String>,
    /// 允许访问的精确官方主机名白名单。
    pub allowed_hosts: Vec<String>,
    /// 桌面端自定义协议 OAuth 回调地址。
    pub redirect_uri: String,
    /// 指示是否强制启用 PKCE S256 校验。
    pub pkce_required: bool,
}

/// 描述第三方云盘账号的云端总容量、已用容量与回收站占用配额信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCloudQuota {
    /// 所属第三方云盘提供方。
    pub provider: RemoteCloudProvider,
    /// 账号邮箱地址（脱敏展示用，不含任何凭证）。
    pub account_email: String,
    /// 账号显示名称。
    pub account_display_name: String,
    /// 云端已使用字节数。
    pub used_bytes: u64,
    /// 云端总配额字节数。
    pub total_bytes: u64,
    /// 云端回收站占用字节数。
    pub trash_bytes: u64,
}

/// 标识云端重复文件的匹配依据类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteCloudDuplicateMatchKind {
    /// 基于云端提供方返回的内容校验和与体积精确匹配。
    ContentHash,
    /// 缺少校验和时基于归一化文件名与体积匹配。
    NameAndSize,
}

/// 描述从第三方云盘 REST API 解析得到的单条云端文件元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCloudFile {
    /// 提供方分配的远端文件唯一标识。
    pub remote_id: String,
    /// 所属第三方云盘提供方。
    pub provider: RemoteCloudProvider,
    /// 文件名。
    pub name: String,
    /// 面向界面展示的云端逻辑路径。
    pub path_display: String,
    /// 文件逻辑字节大小。
    pub size_bytes: u64,
    /// 最近修改时间的 Unix 秒级时间戳。
    pub modified_epoch_secs: i64,
    /// 距分析基准时间的未修改天数。
    pub age_days: u32,
    /// 可选的云端内容校验和。
    pub content_hash: Option<String>,
    /// 可选的 MIME 文件类型。
    pub mime_type: Option<String>,
    /// 指示该文件当前是否已位于云端回收站。
    pub is_trashed: bool,
    /// 可选的云端网页查看链接。
    pub web_url: Option<String>,
}

/// 描述按内容哈希或同名同大小归集的一组云端重复文件（按修改时间降序保留最新副本在首位）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCloudDuplicateGroup {
    /// 确定性无碰撞重复分组唯一标识。
    pub group_id: String,
    /// 所属第三方云盘提供方。
    pub provider: RemoteCloudProvider,
    /// 重复匹配依据类型。
    pub match_kind: RemoteCloudDuplicateMatchKind,
    /// 用于分组的归一化匹配键。
    pub match_key: String,
    /// 单份重复文件的字节大小。
    pub size_bytes: u64,
    /// 保留 1 份主本后可移入云端回收站释放的字节数。
    pub reclaimable_bytes: u64,
    /// 按最近修改时间降序排列的组内文件列表（首位为建议保留的最新副本）。
    pub files: Vec<RemoteCloudFile>,
}

/// 描述云端文件分析的体积阈值、陈旧天数阈值、条数上限与基准时间配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCloudScanConfig {
    /// 判定为云端大文件的最小字节数阈值。
    pub large_file_min_bytes: u64,
    /// 判定为云端陈旧文件的最小未修改天数阈值。
    pub stale_min_age_days: u32,
    /// 单次分析允许处理的云端文件最大条数上限。
    pub max_items: u32,
    /// 用于计算文件闲置天数的 Unix 秒级基准时间戳（0 表示采用当前系统时间）。
    pub now_epoch_secs: i64,
}

impl Default for RemoteCloudScanConfig {
    /// 构造默认大文件 100 MB、陈旧 180 天、上限 5000 条的云端分析配置。
    fn default() -> Self {
        Self {
            large_file_min_bytes: DEFAULT_REMOTE_CLOUD_LARGE_BYTES,
            stale_min_age_days: DEFAULT_REMOTE_CLOUD_STALE_DAYS,
            max_items: DEFAULT_REMOTE_CLOUD_MAX_ITEMS,
            now_epoch_secs: 0,
        }
    }
}

/// 描述一次第三方云盘全量元数据解析与分类分析的完整报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCloudAnalysisReport {
    /// 所属第三方云盘提供方。
    pub provider: RemoteCloudProvider,
    /// 账号配额与空间使用汇总。
    pub quota: RemoteCloudQuota,
    /// 去重并截断后纳入分析的云端文件总数。
    pub total_scanned_files: u64,
    /// 纳入分析的云端文件总字节数。
    pub total_scanned_bytes: u64,
    /// 按体积降序排列的云端大文件列表（不含回收站条目）。
    pub large_files: Vec<RemoteCloudFile>,
    /// 按体积与闲置天数降序排列的云端陈旧文件列表（不含回收站条目）。
    pub stale_files: Vec<RemoteCloudFile>,
    /// 按可释放空间降序排列的云端重复文件分组列表（不含回收站条目）。
    pub duplicate_groups: Vec<RemoteCloudDuplicateGroup>,
    /// 已位于云端回收站的文件列表。
    pub trashed_files: Vec<RemoteCloudFile>,
    /// 全部云端大文件合计字节数。
    pub reclaimable_large_bytes: u64,
    /// 全部云端陈旧文件合计字节数。
    pub reclaimable_stale_bytes: u64,
    /// 全部重复分组保留最新主本后合计可释放字节数。
    pub reclaimable_duplicate_bytes: u64,
    /// 云端回收站合计占用字节数。
    pub trash_bytes: u64,
    /// 指示输入文件数是否超过安全上限并发生截断。
    pub truncated: bool,
    /// 分析过程中的非致命告警说明列表。
    pub warnings: Vec<String>,
    /// 本次分析耗时（毫秒）。
    pub duration_ms: u64,
}

/// 描述单页第三方云盘文件列表 JSON 解析后的分页结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCloudPageParseResult {
    /// 本页解析得到的有效云端文件列表。
    pub files: Vec<RemoteCloudFile>,
    /// 经 SSRF 校验的下一页游标或完整分页链接。
    pub next_cursor: Option<String>,
    /// 指示远端是否仍有后续分页待拉取。
    pub has_more: bool,
    /// 解析过程中的非致命提示与跳过告警。
    pub warnings: Vec<String>,
}
