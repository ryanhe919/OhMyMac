//! 定义面向 Swift 宿主的第三方云盘 OAuth 2.0 直连配置、解析与分析 UniFFI 模型。

/// 标识跨语言桥接的第三方云盘直连提供方枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRemoteCloudProvider {
    /// Google Drive 云端直连。
    GoogleDrive,
    /// Microsoft OneDrive 云端直连。
    OneDrive,
    /// Dropbox 云端直连。
    Dropbox,
}

/// 标识跨语言桥接的云端重复文件匹配模式枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRemoteCloudDuplicateMatchKind {
    /// 基于云端内容校验和与体积精确匹配。
    ContentHash,
    /// 基于归一化文件名与体积回退匹配。
    NameAndSize,
}

/// 描述跨语言传递的第三方云盘官方 OAuth 2.0 PKCE 端点描述符。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOAuthProviderDescriptor {
    /// 所属第三方云盘提供方。
    pub provider: FfiRemoteCloudProvider,
    /// 官方 HTTPS OAuth 授权地址。
    pub authorize_endpoint: String,
    /// 官方 HTTPS OAuth 令牌签发与刷新地址。
    pub token_endpoint: String,
    /// 可选的官方 HTTPS 令牌吊销地址。
    pub revoke_endpoint: Option<String>,
    /// 官方云盘 API 基础地址。
    pub api_base_url: String,
    /// 默认请求的最小权限作用域列表。
    pub default_scopes: Vec<String>,
    /// 允许访问的精确官方主机白名单。
    pub allowed_hosts: Vec<String>,
    /// 桌面端自定义协议回调地址。
    pub redirect_uri: String,
    /// 是否强制要求 PKCE S256 校验。
    pub pkce_required: bool,
}

/// 描述跨语言传递的第三方云盘账号空间配额模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemoteCloudQuota {
    /// 所属第三方云盘提供方。
    pub provider: FfiRemoteCloudProvider,
    /// 账号邮箱地址。
    pub account_email: String,
    /// 账号显示名称。
    pub account_display_name: String,
    /// 已使用云端空间字节数。
    pub used_bytes: u64,
    /// 云端总配额字节数。
    pub total_bytes: u64,
    /// 云端回收站占用字节数。
    pub trash_bytes: u64,
}

/// 描述跨语言传递的单条第三方云盘文件元数据模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemoteCloudFile {
    /// 提供方分配的远端文件唯一标识。
    pub remote_id: String,
    /// 所属第三方云盘提供方。
    pub provider: FfiRemoteCloudProvider,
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
    /// 是否已位于云端回收站。
    pub is_trashed: bool,
    /// 可选的云端网页链接。
    pub web_url: Option<String>,
}

/// 描述跨语言传递的一组云端重复文件模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemoteCloudDuplicateGroup {
    /// 确定性重复分组唯一标识。
    pub group_id: String,
    /// 所属第三方云盘提供方。
    pub provider: FfiRemoteCloudProvider,
    /// 重复匹配模式。
    pub match_kind: FfiRemoteCloudDuplicateMatchKind,
    /// 归一化匹配键。
    pub match_key: String,
    /// 单份文件的字节大小。
    pub size_bytes: u64,
    /// 保留最新主本后预计可释放字节数。
    pub reclaimable_bytes: u64,
    /// 按最新修改降序排列的组内文件列表。
    pub files: Vec<FfiRemoteCloudFile>,
}

/// 描述跨语言传递的云端文件分析阈值与上限配置模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemoteCloudScanConfig {
    /// 判定大文件的最小字节阈值。
    pub large_file_min_bytes: u64,
    /// 判定陈旧文件的最小未修改天数阈值。
    pub stale_min_age_days: u32,
    /// 单次分析允许的最大文件条目上限。
    pub max_items: u32,
    /// 参考当前 Unix 秒级时间戳（0 表示当前系统时间）。
    pub now_epoch_secs: i64,
}

/// 描述跨语言传递的第三方云盘文件分析汇总报告模型。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemoteCloudAnalysisReport {
    /// 所属第三方云盘提供方。
    pub provider: FfiRemoteCloudProvider,
    /// 账号配额与空间使用汇总。
    pub quota: FfiRemoteCloudQuota,
    /// 纳入分析的文件总数。
    pub total_scanned_files: u64,
    /// 纳入分析的文件总字节数。
    pub total_scanned_bytes: u64,
    /// 云端大文件列表。
    pub large_files: Vec<FfiRemoteCloudFile>,
    /// 云端陈旧文件列表。
    pub stale_files: Vec<FfiRemoteCloudFile>,
    /// 云端重复文件分组列表。
    pub duplicate_groups: Vec<FfiRemoteCloudDuplicateGroup>,
    /// 云端回收站文件列表。
    pub trashed_files: Vec<FfiRemoteCloudFile>,
    /// 云端大文件合计字节数。
    pub reclaimable_large_bytes: u64,
    /// 云端陈旧文件合计字节数。
    pub reclaimable_stale_bytes: u64,
    /// 云端重复文件可释放字节数。
    pub reclaimable_duplicate_bytes: u64,
    /// 云端回收站合计占用字节数。
    pub trash_bytes: u64,
    /// 是否触发最大条数截断。
    pub truncated: bool,
    /// 非致命告警说明列表。
    pub warnings: Vec<String>,
    /// 本次分析耗时（毫秒）。
    pub duration_ms: u64,
}

/// 描述跨语言传递的单页第三方云盘文件列表解析结果。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemoteCloudPageParseResult {
    /// 本页解析得到的有效云端文件列表。
    pub files: Vec<FfiRemoteCloudFile>,
    /// 经 SSRF 校验的下一页游标或链接。
    pub next_cursor: Option<String>,
    /// 是否存在更多待拉取分页。
    pub has_more: bool,
    /// 解析告警列表。
    pub warnings: Vec<String>,
}
