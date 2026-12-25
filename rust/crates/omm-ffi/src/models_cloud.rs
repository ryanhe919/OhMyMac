//! 定义面向 Swift 宿主的云盘存储元数据扫描 UniFFI 值对象与枚举模型。

/// 标识跨语言桥接的云盘提供方类别枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCloudProviderKind {
    /// Apple iCloud Drive。
    ICloudDrive,
    /// Google Drive。
    GoogleDrive,
    /// Microsoft OneDrive。
    OneDrive,
    /// Dropbox。
    Dropbox,
    /// Box Drive。
    Box,
    /// 其他第三方 FileProvider 云盘。
    OtherFileProvider,
}

/// 描述跨语言传递的云盘只读扫描请求参数。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCloudScanRequest {
    /// 可选的单一云盘提供方过滤条件。
    pub provider_filter: Option<FfiCloudProviderKind>,
    /// 返回文件条目所需的最小体积阈值（字节）。
    pub min_size_bytes: u64,
    /// 返回文件条目所需的最小闲置天数阈值。
    pub min_age_days: u32,
    /// 是否在明细列表中包含云端占位（dataless）文件。
    pub include_dataless: bool,
    /// 单次扫描返回的文件条目最大上限。
    pub max_items: u32,
}

/// 描述跨语言传递的单个云盘挂载卷汇总统计模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCloudProviderSummary {
    /// 云盘提供方类别。
    pub provider: FfiCloudProviderKind,
    /// 挂载卷友好展示名称。
    pub display_name: String,
    /// 本地挂载根路径。
    pub mount_path: String,
    /// 本地已下载文件总数。
    pub downloaded_file_count: u64,
    /// 云端占位（dataless）文件总数。
    pub dataless_file_count: u64,
    /// 本地物理磁盘块实际占用字节数。
    pub local_physical_bytes: u64,
    /// 云端占位文件对应的逻辑总字节数。
    pub cloud_only_logical_bytes: u64,
    /// 全部文件的逻辑总字节数。
    pub total_logical_bytes: u64,
    /// 是否支持安全的本地副本驱逐操作。
    pub supports_safe_eviction: bool,
}

/// 描述跨语言传递的单条云盘文件元数据模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCloudStorageItem {
    /// 无碰撞确定性唯一标识。
    pub id: String,
    /// 所属云盘提供方类别。
    pub provider: FfiCloudProviderKind,
    /// 友好展示文件名。
    pub display_name: String,
    /// 本地绝对文件路径。
    pub path: String,
    /// 相对云盘根目录的清晰路径。
    pub relative_path: String,
    /// 逻辑文件大小（字节）。
    pub logical_bytes: u64,
    /// 实际本地物理磁盘占用大小（字节）。
    pub physical_bytes: u64,
    /// 是否为云端占位（dataless）文件。
    pub is_dataless: bool,
    /// 最近访问时间的 Unix 秒级时间戳。
    pub last_accessed_epoch_secs: i64,
    /// 最近修改时间的 Unix 秒级时间戳。
    pub modified_epoch_secs: i64,
    /// 距当前时间的未活跃天数。
    pub age_days: u32,
    /// 当前条目是否支持安全本地驱逐。
    pub supports_safe_eviction: bool,
}

/// 描述跨语言传递的云盘扫描完整汇总报告。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCloudScanReport {
    /// 检测到的云盘挂载卷统计列表。
    pub providers: Vec<FfiCloudProviderSummary>,
    /// 按本地物理占用降序排列的文件明细列表。
    pub items: Vec<FfiCloudStorageItem>,
    /// 全部云盘合计占用的本地物理字节数。
    pub total_local_physical_bytes: u64,
    /// 全部云端占位文件合计声明的逻辑字节数。
    pub total_cloud_only_logical_bytes: u64,
    /// 全部已下载本地文件总数。
    pub total_downloaded_files: u64,
    /// 全部云端占位文件总数。
    pub total_dataless_files: u64,
    /// 因权限受限而跳过的目录数量。
    pub restricted_dir_count: u32,
    /// 非致命告警与权限降级说明列表。
    pub warnings: Vec<String>,
    /// 本次只读扫描耗时（毫秒）。
    pub duration_ms: u64,
}
