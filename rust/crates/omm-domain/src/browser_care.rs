//! 定义浏览器管家（Browser Care）跨浏览器标签页状态快照、清理动作与 Native Messaging 宿主配置领域模型。

use serde::{Deserialize, Serialize};

pub const BROWSER_CARE_HOST_NAME: &str = "com.ohmymac.browser_care"; // Chromium Native Messaging 宿主唯一标识名
pub const BROWSER_CARE_DEFAULT_STALE_SECS: u64 = 180; // 浏览器实时快照超过该秒数未更新则判定为离线
pub const BROWSER_CARE_DEFAULT_IDLE_MINUTES: u32 = 30; // 休眠不活跃标签页的默认闲置分钟阈值

/// 标识浏览器管家支持的 Chromium 内核浏览器类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromiumBrowserKind {
    /// Google Chrome 浏览器。
    Chrome,
    /// Arc 浏览器。
    Arc,
    /// Microsoft Edge 浏览器。
    Edge,
    /// Brave 浏览器。
    Brave,
}

impl ChromiumBrowserKind {
    /// 返回全部受支持的 Chromium 浏览器有序列表。
    pub fn all() -> Vec<Self> {
        vec![Self::Chrome, Self::Arc, Self::Edge, Self::Brave]
    }

    /// 返回浏览器稳定的小写字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Arc => "arc",
            Self::Edge => "edge",
            Self::Brave => "brave",
        }
    }

    /// 将字符串标识解析为 Chromium 浏览器枚举值。
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chrome" | "google_chrome" | "google-chrome" => Some(Self::Chrome),
            "arc" => Some(Self::Arc),
            "edge" | "microsoft_edge" | "microsoft-edge" => Some(Self::Edge),
            "brave" | "brave_browser" | "brave-browser" => Some(Self::Brave),
            _ => None,
        }
    }

    /// 返回面向用户展示的浏览器标准名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Arc => "Arc",
            Self::Edge => "Microsoft Edge",
            Self::Brave => "Brave",
        }
    }

    /// 返回该浏览器在 macOS Application Support 目录下的 NativeMessagingHosts 相对子路径。
    pub fn native_messaging_relative_dir(self) -> &'static str {
        match self {
            Self::Chrome => "Google/Chrome/NativeMessagingHosts",
            Self::Arc => "Arc/User Data/NativeMessagingHosts",
            Self::Edge => "Microsoft Edge/NativeMessagingHosts",
            Self::Brave => "BraveSoftware/Brave-Browser/NativeMessagingHosts",
        }
    }
}

/// 标识桌面端可向浏览器扩展下发的标签页治理动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCareActionKind {
    /// 保留优先级最高副本并关闭其余重复 URL 标签页。
    CloseDuplicates,
    /// 休眠超过闲置阈值且非活跃、非固定、非播放音频的标签页。
    DiscardInactive,
    /// 按指定域名批量关闭可安全关闭的标签页。
    CloseDomainTabs,
}

impl BrowserCareActionKind {
    /// 返回动作在 Native Messaging 协议中使用的稳定操作码。
    pub fn opcode(self) -> &'static str {
        match self {
            Self::CloseDuplicates => "close_duplicates",
            Self::DiscardInactive => "discard_inactive",
            Self::CloseDomainTabs => "close_domain_tabs",
        }
    }

    /// 将协议操作码或命令行短名解析为治理动作枚举值。
    pub fn from_opcode(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "close_duplicates" | "close-duplicates" => Some(Self::CloseDuplicates),
            "discard_inactive" | "discard-inactive" => Some(Self::DiscardInactive),
            "close_domain_tabs" | "close-domain" | "close_domain" => Some(Self::CloseDomainTabs),
            _ => None,
        }
    }
}

/// 表示单个浏览器内按域名聚合后的标签页统计摘要（仅含脱敏域名与计数，不含查询参数或标题）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareDomainSummary {
    /// 标准化后的纯小写主机域名。
    pub domain: String,
    /// 该域名下当前打开的网页标签总数。
    pub tab_count: u32,
    /// 该域名下可关闭的冗余重复标签数。
    pub duplicate_count: u32,
    /// 该域名下可休眠的不活跃标签数。
    pub inactive_count: u32,
    /// 该域名下允许被批量关闭的非受保护标签数。
    pub closable_count: u32,
}

/// 表示单个 Chromium 浏览器实例的实时标签页负载与连接状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareBrowserSnapshot {
    /// 所属 Chromium 浏览器类型。
    pub browser: ChromiumBrowserKind,
    /// 浏览器展示名称。
    pub display_name: String,
    /// 当前是否处于在线连接状态（快照未超时且宿主活跃）。
    pub connected: bool,
    /// 最近一次接收到扩展快照的 Unix 秒级时间戳。
    pub updated_epoch_secs: i64,
    /// 当前打开的标签页总数。
    pub total_tabs: u32,
    /// 可关闭的冗余重复标签页数量。
    pub duplicate_tabs: u32,
    /// 超过闲置阈值的可休眠标签页数量。
    pub inactive_tabs: u32,
    /// 当前已处于休眠释放内存状态的标签页数量。
    pub discarded_tabs: u32,
    /// 当前固定保护的标签页数量。
    pub pinned_tabs: u32,
    /// 当前正在播放音视频的受保护标签页数量。
    pub audible_tabs: u32,
    /// 按标签数降序排列的域名聚合摘要列表。
    pub domains: Vec<BrowserCareDomainSummary>,
}

/// 描述单个 Chromium 浏览器的 Native Messaging Host 清单注册状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareHostInstallEntry {
    /// 目标 Chromium 浏览器类型。
    pub browser: ChromiumBrowserKind,
    /// 浏览器展示名称。
    pub display_name: String,
    /// 清单文件的目标绝对路径。
    pub manifest_path: String,
    /// 清单文件是否已有效安装。
    pub installed: bool,
    /// 清单中绑定的宿主可执行文件路径。
    pub executable_path: Option<String>,
    /// 清单中显式白名单绑定的 32 位扩展 ID 列表。
    pub allowed_extension_ids: Vec<String>,
}

/// 汇总全机 Chromium 浏览器管家实时标签负载、宿主注册状态与诊断提示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareOverview {
    /// 各已上报快照的浏览器实时状态列表。
    pub browsers: Vec<BrowserCareBrowserSnapshot>,
    /// 四款受支持 Chromium 浏览器的 Native Messaging Host 清单注册状态列表。
    pub host_installations: Vec<BrowserCareHostInstallEntry>,
    /// 全部在线浏览器的总标签页数。
    pub total_tabs: u32,
    /// 全部在线浏览器的可关闭重复标签页总数。
    pub total_duplicate_tabs: u32,
    /// 全部在线浏览器的可休眠不活跃标签页总数。
    pub total_inactive_tabs: u32,
    /// 全部在线浏览器的已休眠标签页总数。
    pub total_discarded_tabs: u32,
    /// 当前处于活跃连接状态的浏览器数量。
    pub connected_browser_count: u32,
    /// 判定连接过期的快照超时阈值（秒）。
    pub stale_threshold_secs: u64,
    /// 采集或解析期间的非致命诊断告警列表。
    pub warnings: Vec<String>,
}

impl Default for BrowserCareOverview {
    /// 构造默认的空浏览器管家总览对象。
    fn default() -> Self {
        Self {
            browsers: Vec::new(),
            host_installations: Vec::new(),
            total_tabs: 0,
            total_duplicate_tabs: 0,
            total_inactive_tabs: 0,
            total_discarded_tabs: 0,
            connected_browser_count: 0,
            stale_threshold_secs: BROWSER_CARE_DEFAULT_STALE_SECS,
            warnings: Vec::new(),
        }
    }
}

/// 描述桌面端或命令行请求执行一次浏览器标签治理动作的参数载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareActionRequest {
    /// 目标标签治理动作类型。
    pub action: BrowserCareActionKind,
    /// 可选的单一目标浏览器，为空时面向全部在线浏览器执行。
    pub browser: Option<ChromiumBrowserKind>,
    /// 休眠不活跃标签页使用的最小闲置分钟阈值。
    pub min_idle_minutes: u32,
    /// 按域名批量关闭时的标准化目标域名。
    pub domain: Option<String>,
}

/// 描述单次浏览器标签治理动作的执行汇总与受保护跳过统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareActionResult {
    /// 动作是否成功投递并完成执行。
    pub succeeded: bool,
    /// 已执行的治理动作类型。
    pub action: BrowserCareActionKind,
    /// 实际关闭或休眠的标签页总数。
    pub affected_tabs: u32,
    /// 因受保护（活跃/固定/播放音频/内部页）而跳过的标签页总数。
    pub skipped_protected_tabs: u32,
    /// 面向界面展示的简明执行结果摘要。
    pub summary: String,
    /// 执行失败或无在线宿主时的详细错误说明。
    pub error: Option<String>,
}

/// 描述向目标 Chromium 浏览器写入 Native Messaging Host 清单的注册请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCareRegisterRequest {
    /// 严格校验的 32 位小写 a-p Chromium 扩展 ID。
    pub extension_id: String,
    /// 需要写入宿主清单的目标浏览器列表（为空时默认全部四款浏览器）。
    pub browsers: Vec<ChromiumBrowserKind>,
    /// 可选的显式指定 omm 宿主可执行文件绝对路径。
    pub host_executable_path: Option<String>,
}
