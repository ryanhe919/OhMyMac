//! 面向 Swift 宿主暴露的隐私痕迹扫描、选择性清理与 Cookie 白名单 FFI 模型定义。

/// 跨 FFI 传输的隐私痕迹类别枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPrivacyCategory {
    BrowserHistory,
    BrowserDownloads,
    BrowserSearchHistory,
    BrowserCookies,
    BrowserAutofill,
    BrowserCache,
    BrowserSession,
    SystemRecentItems,
    WifiHistory,
}

/// 跨 FFI 传输的受支持主流浏览器枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBrowserKind {
    Safari,
    Chrome,
    Arc,
    Edge,
    Firefox,
    Brave,
}

/// 跨 FFI 传输的单条隐私痕迹发现记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyFinding {
    pub id: String,
    pub category: FfiPrivacyCategory,
    pub browser: Option<FfiBrowserKind>,
    pub profile_name: Option<String>,
    pub title: String,
    pub subtitle: String,
    pub target_path: Option<String>,
    pub ssid: Option<String>,
    pub wifi_interface: Option<String>,
    pub size_bytes: u64,
    pub item_count: u64,
    pub browser_running: bool,
    pub requires_fda: bool,
    pub whitelisted_cookie_count: u64,
    pub is_selectable: bool,
}

/// 跨 FFI 传输的隐私痕迹全量扫描报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyScanReport {
    pub findings: Vec<FfiPrivacyFinding>,
    pub cookie_whitelist: Vec<String>,
    pub running_browsers: Vec<FfiBrowserKind>,
    pub safari_fda_restricted: bool,
    pub total_size_bytes: u64,
    pub total_item_count: u64,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
    pub scanned_at_epoch_secs: i64,
}

/// 跨 FFI 传输的单条隐私痕迹清理回执记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyCleanOutcome {
    pub finding_id: String,
    pub succeeded: bool,
    pub items_removed: u64,
    pub bytes_reclaimed: u64,
    pub preserved_whitelisted_cookies: u64,
    pub skipped_reason: Option<String>,
    pub error: Option<String>,
}

/// 跨 FFI 传输的隐私痕迹批量清理汇总报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyCleanReport {
    pub dry_run: bool,
    pub outcomes: Vec<FfiPrivacyCleanOutcome>,
    pub cleaned_count: u32,
    pub skipped_count: u32,
    pub failed_count: u32,
    pub total_reclaimed_bytes: u64,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}
