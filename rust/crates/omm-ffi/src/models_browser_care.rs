//! 定义面向 Swift 宿主的浏览器管家（Browser Care）UniFFI 枚举与值对象模型。

/// 标识跨语言桥接的受支持 Chromium 浏览器类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiChromiumBrowserKind {
    /// Google Chrome。
    Chrome,
    /// Arc。
    Arc,
    /// Microsoft Edge。
    Edge,
    /// Brave。
    Brave,
}

/// 标识跨语言桥接的浏览器标签治理动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBrowserCareActionKind {
    /// 保留优先级最高副本并关闭重复 URL 标签。
    CloseDuplicates,
    /// 休眠超过闲置阈值的不活跃标签。
    DiscardInactive,
    /// 按指定域名批量关闭非受保护标签。
    CloseDomainTabs,
}

/// 表示跨语言传递的单浏览器按域名聚合标签统计项。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareDomainSummary {
    /// 标准化纯小写主机域名。
    pub domain: String,
    /// 该域名下当前打开的标签总数。
    pub tab_count: u32,
    /// 该域名下冗余重复标签数量。
    pub duplicate_count: u32,
    /// 该域名下可休眠不活跃标签数量。
    pub inactive_count: u32,
    /// 该域名下允许批量关闭的非受保护标签数量。
    pub closable_count: u32,
}

/// 表示跨语言传递的单个 Chromium 浏览器实时遥测快照。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareBrowserSnapshot {
    /// 浏览器类型枚举。
    pub browser: FfiChromiumBrowserKind,
    /// 浏览器展示名称。
    pub display_name: String,
    /// 当前是否处于在线连接状态。
    pub connected: bool,
    /// 最近一次收到快照的 Unix 秒级时间戳。
    pub updated_epoch_secs: i64,
    /// 打开标签页总数。
    pub total_tabs: u32,
    /// 重复标签页数量。
    pub duplicate_tabs: u32,
    /// 长期不活跃可休眠标签页数量。
    pub inactive_tabs: u32,
    /// 已休眠标签页数量。
    pub discarded_tabs: u32,
    /// 固定受保护标签页数量。
    pub pinned_tabs: u32,
    /// 播放音视频受保护标签页数量。
    pub audible_tabs: u32,
    /// 按域名聚合的统计列表。
    pub domains: Vec<FfiBrowserCareDomainSummary>,
}

/// 表示跨语言传递的单浏览器 Native Messaging Host 清单注册状态。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareHostInstallEntry {
    /// 目标浏览器类型。
    pub browser: FfiChromiumBrowserKind,
    /// 浏览器展示名称。
    pub display_name: String,
    /// 清单目标绝对路径。
    pub manifest_path: String,
    /// 是否已有效注册。
    pub installed: bool,
    /// 清单中配置的宿主可执行文件路径。
    pub executable_path: Option<String>,
    /// 清单允许连接的 32 位扩展 ID 白名单。
    pub allowed_extension_ids: Vec<String>,
}

/// 表示跨语言传递的浏览器管家全机汇总总览。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareOverview {
    /// 各已上报快照的浏览器列表。
    pub browsers: Vec<FfiBrowserCareBrowserSnapshot>,
    /// 全部四款受支持浏览器的宿主清单注册状态。
    pub host_installations: Vec<FfiBrowserCareHostInstallEntry>,
    /// 在线浏览器总标签数。
    pub total_tabs: u32,
    /// 在线浏览器可关闭重复标签总数。
    pub total_duplicate_tabs: u32,
    /// 在线浏览器可休眠不活跃标签总数。
    pub total_inactive_tabs: u32,
    /// 在线浏览器已休眠标签总数。
    pub total_discarded_tabs: u32,
    /// 在线连接浏览器总数。
    pub connected_browser_count: u32,
    /// 快照离线判定超时秒数阈值。
    pub stale_threshold_secs: u64,
    /// 非致命诊断告警列表。
    pub warnings: Vec<String>,
}

/// 表示跨语言传递的标签治理动作执行请求。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareActionRequest {
    /// 治理动作类型。
    pub action: FfiBrowserCareActionKind,
    /// 可选目标浏览器（为空时作用全部在线浏览器）。
    pub browser: Option<FfiChromiumBrowserKind>,
    /// 休眠不活跃标签页使用的闲置分钟阈值。
    pub min_idle_minutes: u32,
    /// 按域名批量关闭时的标准化目标域名。
    pub domain: Option<String>,
}

/// 表示跨语言传递的标签治理动作执行结果回执。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareActionResult {
    /// 动作是否成功执行。
    pub succeeded: bool,
    /// 已执行的动作类型。
    pub action: FfiBrowserCareActionKind,
    /// 实际关闭或休眠的标签数量。
    pub affected_tabs: u32,
    /// 受保护未处理的标签数量。
    pub skipped_protected_tabs: u32,
    /// 面向界面展示的执行结果摘要。
    pub summary: String,
    /// 失败或离线时的详细错误说明。
    pub error: Option<String>,
}

/// 表示跨语言传递的 Native Messaging Host 清单注册请求。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBrowserCareRegisterRequest {
    /// 严格校验的 32 位小写 a-p Chromium 扩展 ID。
    pub extension_id: String,
    /// 目标浏览器集合（为空时默认全部四款浏览器）。
    pub browsers: Vec<FfiChromiumBrowserKind>,
    /// 可选的显式宿主可执行文件绝对路径。
    pub host_executable_path: Option<String>,
}
