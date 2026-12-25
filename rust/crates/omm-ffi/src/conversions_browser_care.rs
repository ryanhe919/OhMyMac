//! 实现浏览器管家领域模型与 UniFFI 跨语言传输模型之间的双向转换。

use omm_domain::{
    BrowserCareActionKind, BrowserCareActionRequest, BrowserCareActionResult,
    BrowserCareBrowserSnapshot, BrowserCareDomainSummary, BrowserCareHostInstallEntry,
    BrowserCareOverview, BrowserCareRegisterRequest, ChromiumBrowserKind,
};

use crate::models_browser_care::{
    FfiBrowserCareActionKind, FfiBrowserCareActionRequest, FfiBrowserCareActionResult,
    FfiBrowserCareBrowserSnapshot, FfiBrowserCareDomainSummary, FfiBrowserCareHostInstallEntry,
    FfiBrowserCareOverview, FfiBrowserCareRegisterRequest, FfiChromiumBrowserKind,
};

impl From<ChromiumBrowserKind> for FfiChromiumBrowserKind {
    /// 将领域 Chromium 浏览器枚举转换为 FFI 枚举。
    fn from(value: ChromiumBrowserKind) -> Self {
        match value {
            ChromiumBrowserKind::Chrome => Self::Chrome,
            ChromiumBrowserKind::Arc => Self::Arc,
            ChromiumBrowserKind::Edge => Self::Edge,
            ChromiumBrowserKind::Brave => Self::Brave,
        }
    }
}

impl From<FfiChromiumBrowserKind> for ChromiumBrowserKind {
    /// 将 FFI Chromium 浏览器枚举转换为领域枚举。
    fn from(value: FfiChromiumBrowserKind) -> Self {
        match value {
            FfiChromiumBrowserKind::Chrome => Self::Chrome,
            FfiChromiumBrowserKind::Arc => Self::Arc,
            FfiChromiumBrowserKind::Edge => Self::Edge,
            FfiChromiumBrowserKind::Brave => Self::Brave,
        }
    }
}

impl From<BrowserCareActionKind> for FfiBrowserCareActionKind {
    /// 将领域标签治理动作枚举转换为 FFI 枚举。
    fn from(value: BrowserCareActionKind) -> Self {
        match value {
            BrowserCareActionKind::CloseDuplicates => Self::CloseDuplicates,
            BrowserCareActionKind::DiscardInactive => Self::DiscardInactive,
            BrowserCareActionKind::CloseDomainTabs => Self::CloseDomainTabs,
        }
    }
}

impl From<FfiBrowserCareActionKind> for BrowserCareActionKind {
    /// 将 FFI 标签治理动作枚举转换为领域枚举。
    fn from(value: FfiBrowserCareActionKind) -> Self {
        match value {
            FfiBrowserCareActionKind::CloseDuplicates => Self::CloseDuplicates,
            FfiBrowserCareActionKind::DiscardInactive => Self::DiscardInactive,
            FfiBrowserCareActionKind::CloseDomainTabs => Self::CloseDomainTabs,
        }
    }
}

impl From<BrowserCareDomainSummary> for FfiBrowserCareDomainSummary {
    /// 将领域域名聚合摘要转换为 FFI 记录。
    fn from(value: BrowserCareDomainSummary) -> Self {
        Self {
            domain: value.domain,
            tab_count: value.tab_count,
            duplicate_count: value.duplicate_count,
            inactive_count: value.inactive_count,
            closable_count: value.closable_count,
        }
    }
}

impl From<BrowserCareBrowserSnapshot> for FfiBrowserCareBrowserSnapshot {
    /// 将领域单浏览器快照转换为 FFI 记录。
    fn from(value: BrowserCareBrowserSnapshot) -> Self {
        Self {
            browser: value.browser.into(),
            display_name: value.display_name,
            connected: value.connected,
            updated_epoch_secs: value.updated_epoch_secs,
            total_tabs: value.total_tabs,
            duplicate_tabs: value.duplicate_tabs,
            inactive_tabs: value.inactive_tabs,
            discarded_tabs: value.discarded_tabs,
            pinned_tabs: value.pinned_tabs,
            audible_tabs: value.audible_tabs,
            domains: value.domains.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<BrowserCareHostInstallEntry> for FfiBrowserCareHostInstallEntry {
    /// 将领域宿主注册状态项转换为 FFI 记录。
    fn from(value: BrowserCareHostInstallEntry) -> Self {
        Self {
            browser: value.browser.into(),
            display_name: value.display_name,
            manifest_path: value.manifest_path,
            installed: value.installed,
            executable_path: value.executable_path,
            allowed_extension_ids: value.allowed_extension_ids,
        }
    }
}

impl From<BrowserCareOverview> for FfiBrowserCareOverview {
    /// 将领域浏览器管家总览转换为 FFI 记录。
    fn from(value: BrowserCareOverview) -> Self {
        Self {
            browsers: value.browsers.into_iter().map(Into::into).collect(),
            host_installations: value
                .host_installations
                .into_iter()
                .map(Into::into)
                .collect(),
            total_tabs: value.total_tabs,
            total_duplicate_tabs: value.total_duplicate_tabs,
            total_inactive_tabs: value.total_inactive_tabs,
            total_discarded_tabs: value.total_discarded_tabs,
            connected_browser_count: value.connected_browser_count,
            stale_threshold_secs: value.stale_threshold_secs,
            warnings: value.warnings,
        }
    }
}

impl From<FfiBrowserCareActionRequest> for BrowserCareActionRequest {
    /// 将 FFI 标签治理动作请求转换为领域请求。
    fn from(value: FfiBrowserCareActionRequest) -> Self {
        Self {
            action: value.action.into(),
            browser: value.browser.map(Into::into),
            min_idle_minutes: value.min_idle_minutes,
            domain: value.domain,
        }
    }
}

impl From<BrowserCareActionResult> for FfiBrowserCareActionResult {
    /// 将领域标签治理动作执行结果转换为 FFI 记录。
    fn from(value: BrowserCareActionResult) -> Self {
        Self {
            succeeded: value.succeeded,
            action: value.action.into(),
            affected_tabs: value.affected_tabs,
            skipped_protected_tabs: value.skipped_protected_tabs,
            summary: value.summary,
            error: value.error,
        }
    }
}

impl From<FfiBrowserCareRegisterRequest> for BrowserCareRegisterRequest {
    /// 将 FFI 宿主清单注册请求转换为领域请求。
    fn from(value: FfiBrowserCareRegisterRequest) -> Self {
        Self {
            extension_id: value.extension_id,
            browsers: value.browsers.into_iter().map(Into::into).collect(),
            host_executable_path: value.host_executable_path,
        }
    }
}
