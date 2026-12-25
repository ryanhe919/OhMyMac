//! 提供领域隐私痕迹模型与 FFI 传输模型之间的双向零损耗转换实现。

use omm_domain::{
    BrowserKind, PrivacyCategory, PrivacyCleanOutcome, PrivacyCleanReport, PrivacyFinding,
    PrivacyScanReport,
};

use crate::models_privacy::{
    FfiBrowserKind, FfiPrivacyCategory, FfiPrivacyCleanOutcome, FfiPrivacyCleanReport,
    FfiPrivacyFinding, FfiPrivacyScanReport,
};

impl From<PrivacyCategory> for FfiPrivacyCategory {
    /// 将领域隐私类别枚举转换为 FFI 隐私类别枚举。
    fn from(value: PrivacyCategory) -> Self {
        match value {
            PrivacyCategory::BrowserHistory => Self::BrowserHistory,
            PrivacyCategory::BrowserDownloads => Self::BrowserDownloads,
            PrivacyCategory::BrowserSearchHistory => Self::BrowserSearchHistory,
            PrivacyCategory::BrowserCookies => Self::BrowserCookies,
            PrivacyCategory::BrowserAutofill => Self::BrowserAutofill,
            PrivacyCategory::BrowserCache => Self::BrowserCache,
            PrivacyCategory::BrowserSession => Self::BrowserSession,
            PrivacyCategory::SystemRecentItems => Self::SystemRecentItems,
            PrivacyCategory::WifiHistory => Self::WifiHistory,
        }
    }
}

impl From<BrowserKind> for FfiBrowserKind {
    /// 将领域浏览器类型枚举转换为 FFI 浏览器类型枚举。
    fn from(value: BrowserKind) -> Self {
        match value {
            BrowserKind::Safari => Self::Safari,
            BrowserKind::Chrome => Self::Chrome,
            BrowserKind::Arc => Self::Arc,
            BrowserKind::Edge => Self::Edge,
            BrowserKind::Firefox => Self::Firefox,
            BrowserKind::Brave => Self::Brave,
        }
    }
}

impl From<PrivacyFinding> for FfiPrivacyFinding {
    /// 将领域单条隐私发现记录转换为 FFI 传输记录。
    fn from(value: PrivacyFinding) -> Self {
        Self {
            id: value.id,
            category: value.category.into(),
            browser: value.browser.map(Into::into),
            profile_name: value.profile_name,
            title: value.title,
            subtitle: value.subtitle,
            target_path: value.target_path,
            ssid: value.ssid,
            wifi_interface: value.wifi_interface,
            size_bytes: value.size_bytes,
            item_count: value.item_count,
            browser_running: value.browser_running,
            requires_fda: value.requires_fda,
            whitelisted_cookie_count: value.whitelisted_cookie_count,
            is_selectable: value.is_selectable,
        }
    }
}

impl From<PrivacyScanReport> for FfiPrivacyScanReport {
    /// 将领域隐私扫描汇总报告转换为 FFI 传输报告。
    fn from(value: PrivacyScanReport) -> Self {
        Self {
            findings: value.findings.into_iter().map(Into::into).collect(),
            cookie_whitelist: value.cookie_whitelist,
            running_browsers: value.running_browsers.into_iter().map(Into::into).collect(),
            safari_fda_restricted: value.safari_fda_restricted,
            total_size_bytes: value.total_size_bytes,
            total_item_count: value.total_item_count,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
            scanned_at_epoch_secs: value.scanned_at_epoch_secs,
        }
    }
}

impl From<PrivacyCleanOutcome> for FfiPrivacyCleanOutcome {
    /// 将领域单条隐私清理回执转换为 FFI 传输回执。
    fn from(value: PrivacyCleanOutcome) -> Self {
        Self {
            finding_id: value.finding_id,
            succeeded: value.succeeded,
            items_removed: value.items_removed,
            bytes_reclaimed: value.bytes_reclaimed,
            preserved_whitelisted_cookies: value.preserved_whitelisted_cookies,
            skipped_reason: value.skipped_reason,
            error: value.error,
        }
    }
}

impl From<PrivacyCleanReport> for FfiPrivacyCleanReport {
    /// 将领域隐私清理汇总报告转换为 FFI 传输报告。
    fn from(value: PrivacyCleanReport) -> Self {
        Self {
            dry_run: value.dry_run,
            outcomes: value.outcomes.into_iter().map(Into::into).collect(),
            cleaned_count: value.cleaned_count,
            skipped_count: value.skipped_count,
            failed_count: value.failed_count,
            total_reclaimed_bytes: value.total_reclaimed_bytes,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
        }
    }
}
