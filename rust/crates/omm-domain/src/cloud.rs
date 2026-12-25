//! 定义 iCloud Drive 本地驱逐与本地 FileProvider 云盘只读元数据扫描的领域模型。

use serde::{Deserialize, Serialize};

pub const DEFAULT_CLOUD_MAX_ITEMS: u32 = 500; // 云盘单次扫描默认返回的最大条目数量
pub const HARD_CLOUD_MAX_ITEMS: u32 = 5_000; // 云盘单次扫描允许返回的最大条目硬上限

/// 标识本机检测到的云端存储提供方类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProviderKind {
    /// Apple iCloud Drive 及其应用通用同步容器。
    ICloudDrive,
    /// Google Drive FileProvider 本地挂载卷。
    GoogleDrive,
    /// Microsoft OneDrive FileProvider 本地挂载卷。
    OneDrive,
    /// Dropbox FileProvider 本地挂载卷。
    Dropbox,
    /// Box Drive FileProvider 本地挂载卷。
    Box,
    /// 其他第三方 macOS FileProvider 云盘挂载卷。
    OtherFileProvider,
}

impl CloudProviderKind {
    /// 返回全部云盘提供方枚举的有序列表。
    pub fn all() -> Vec<Self> {
        vec![
            Self::ICloudDrive,
            Self::GoogleDrive,
            Self::OneDrive,
            Self::Dropbox,
            Self::Box,
            Self::OtherFileProvider,
        ]
    }

    /// 返回云盘提供方的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::ICloudDrive => "icloud_drive",
            Self::GoogleDrive => "google_drive",
            Self::OneDrive => "onedrive",
            Self::Dropbox => "dropbox",
            Self::Box => "box",
            Self::OtherFileProvider => "other_file_provider",
        }
    }

    /// 返回云盘提供方的标准展示名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::ICloudDrive => "iCloud Drive",
            Self::GoogleDrive => "Google Drive",
            Self::OneDrive => "OneDrive",
            Self::Dropbox => "Dropbox",
            Self::Box => "Box",
            Self::OtherFileProvider => "FileProvider Cloud",
        }
    }

    /// 将命令行或持久化中的稳定标识解析为云盘提供方枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "icloud" | "icloud_drive" | "icloud-drive" => Some(Self::ICloudDrive),
            "google" | "gdrive" | "google_drive" | "google-drive" => Some(Self::GoogleDrive),
            "onedrive" | "one_drive" | "one-drive" => Some(Self::OneDrive),
            "dropbox" => Some(Self::Dropbox),
            "box" | "box_drive" | "box-drive" => Some(Self::Box),
            "other" | "other_file_provider" | "other-file-provider" | "fileprovider" => {
                Some(Self::OtherFileProvider)
            }
            _ => None,
        }
    }

    /// 判断当前云盘提供方是否支持安全的本地副本驱逐操作。
    pub fn supports_safe_eviction(self) -> bool {
        matches!(self, Self::ICloudDrive)
    }
}

/// 描述云盘本地只读元数据扫描的过滤与上限参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudScanRequest {
    /// 可选的单一云盘提供方过滤条件。
    pub provider_filter: Option<CloudProviderKind>,
    /// 返回文件条目所需的最小体积阈值（字节）。
    pub min_size_bytes: u64,
    /// 返回文件条目所需的最小闲置天数阈值。
    pub min_age_days: u32,
    /// 是否在明细列表中包含云端占位（dataless）文件条目。
    pub include_dataless: bool,
    /// 单个报告最多返回的文件条目数上限。
    pub max_items: u32,
}

impl Default for CloudScanRequest {
    /// 构造默认包含全部云盘与占位条目的只读扫描请求。
    fn default() -> Self {
        Self {
            provider_filter: None,
            min_size_bytes: 0,
            min_age_days: 0,
            include_dataless: true,
            max_items: DEFAULT_CLOUD_MAX_ITEMS,
        }
    }
}

/// 描述单个已发现云盘挂载卷的本地物理块与云端占位汇总统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudProviderSummary {
    /// 云盘提供方类别。
    pub provider: CloudProviderKind,
    /// 面向界面与终端展示的挂载卷友好名称。
    pub display_name: String,
    /// 本地同步目录或 FileProvider 挂载根路径。
    pub mount_path: String,
    /// 当前在本地磁盘存在物理块的文件总数。
    pub downloaded_file_count: u64,
    /// 当前仅存于云端且本地零物理占用的占位文件总数。
    pub dataless_file_count: u64,
    /// 该挂载卷实际占用的本地物理磁盘字节数。
    pub local_physical_bytes: u64,
    /// 该挂载卷云端占位文件对应的逻辑总字节数。
    pub cloud_only_logical_bytes: u64,
    /// 该挂载卷全部文件的逻辑总字节数。
    pub total_logical_bytes: u64,
    /// 该挂载卷是否支持安全的 iCloud 本地驱逐操作。
    pub supports_safe_eviction: bool,
}

/// 描述单条云盘文件的零回拉只读元数据快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudStorageItem {
    /// 基于提供方与绝对路径生成的无碰撞确定性唯一标识。
    pub id: String,
    /// 所属云盘提供方类别。
    pub provider: CloudProviderKind,
    /// 面向用户展示的文件名（对 `.icloud` 占位符自动剥离隐藏前后缀）。
    pub display_name: String,
    /// 文件在本地文件系统中的绝对路径。
    pub path: String,
    /// 文件相对于所属云盘根目录的清晰路径。
    pub relative_path: String,
    /// 文件系统元数据声明的逻辑文件大小（字节）。
    pub logical_bytes: u64,
    /// 文件在本地 SSD 实际分配的物理磁盘块大小（字节，占位文件恒为 0）。
    pub physical_bytes: u64,
    /// 是否为云端占位（dataless）文件。
    pub is_dataless: bool,
    /// 文件最近访问时间的 Unix 秒级时间戳。
    pub last_accessed_epoch_secs: i64,
    /// 文件最近修改时间的 Unix 秒级时间戳。
    pub modified_epoch_secs: i64,
    /// 文件距当前时间的未活跃天数。
    pub age_days: u32,
    /// 当前条目是否具备执行安全本地驱逐的前提条件。
    pub supports_safe_eviction: bool,
}

/// 描述一次云盘本地只读元数据扫描的完整聚合报告。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudScanReport {
    /// 检测到的各云盘挂载卷汇总统计列表。
    pub providers: Vec<CloudProviderSummary>,
    /// 按本地物理占用降序排列的有界文件明细列表。
    pub items: Vec<CloudStorageItem>,
    /// 全部已发现云盘合计占用的本地物理磁盘字节数。
    pub total_local_physical_bytes: u64,
    /// 全部云端占位文件合计声明的逻辑字节数。
    pub total_cloud_only_logical_bytes: u64,
    /// 全部已下载至本地的文件总数。
    pub total_downloaded_files: u64,
    /// 全部云端占位文件总数。
    pub total_dataless_files: u64,
    /// 遍历过程中因权限不足而优雅跳过的受限目录数量。
    pub restricted_dir_count: u32,
    /// 扫描过程中的非致命提示与权限降级告警列表。
    pub warnings: Vec<String>,
    /// 本次只读扫描耗时（毫秒）。
    pub duration_ms: u64,
}
