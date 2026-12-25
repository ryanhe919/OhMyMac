//! 定义浏览器隐私痕迹、Cookie 站点白名单、系统最近记录与 Wi-Fi 历史清理的核心领域模型。

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

const MAX_COOKIE_DOMAIN_LEN: usize = 253; // Cookie 白名单域名的最大允许总长度
const MAX_COOKIE_LABEL_LEN: usize = 63; // Cookie 白名单单个域名标签的最大允许长度

/// 标识可扫描与可清理的隐私痕迹类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyCategory {
    /// 浏览器访问历史记录。
    BrowserHistory,
    /// 浏览器下载历史记录。
    BrowserDownloads,
    /// 浏览器地址栏与站内搜索历史。
    BrowserSearchHistory,
    /// 浏览器网站 Cookies 与登录态数据。
    BrowserCookies,
    /// 浏览器表单自动填充与地址记录。
    BrowserAutofill,
    /// 浏览器页面与脚本缓存目录。
    BrowserCache,
    /// 浏览器标签页与会话恢复数据。
    BrowserSession,
    /// 系统共享文件列表与访达最近使用记录。
    SystemRecentItems,
    /// 系统首选无线网络历史 SSID 配置。
    WifiHistory,
}

impl PrivacyCategory {
    /// 返回隐私类别的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::BrowserHistory => "browser_history",
            Self::BrowserDownloads => "browser_downloads",
            Self::BrowserSearchHistory => "browser_search_history",
            Self::BrowserCookies => "browser_cookies",
            Self::BrowserAutofill => "browser_autofill",
            Self::BrowserCache => "browser_cache",
            Self::BrowserSession => "browser_session",
            Self::SystemRecentItems => "system_recent_items",
            Self::WifiHistory => "wifi_history",
        }
    }

    /// 判断当前类别是否归属于浏览器隐私痕迹分组。
    pub fn is_browser_category(self) -> bool {
        !matches!(self, Self::SystemRecentItems | Self::WifiHistory)
    }
}

/// 标识受隐私清理引擎支持的主流 macOS 浏览器类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    /// Apple Safari 浏览器。
    Safari,
    /// Google Chrome 浏览器。
    Chrome,
    /// The Browser Company Arc 浏览器。
    Arc,
    /// Microsoft Edge 浏览器。
    Edge,
    /// Mozilla Firefox 浏览器。
    Firefox,
    /// Brave 浏览器。
    Brave,
}

impl BrowserKind {
    /// 返回全部受支持浏览器的有序集合。
    pub fn all() -> [Self; 6] {
        [
            Self::Safari,
            Self::Chrome,
            Self::Arc,
            Self::Edge,
            Self::Firefox,
            Self::Brave,
        ]
    }

    /// 返回浏览器类型的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Safari => "safari",
            Self::Chrome => "chrome",
            Self::Arc => "arc",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
            Self::Brave => "brave",
        }
    }

    /// 返回面向用户展示的浏览器标准名称。
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Safari => "Safari",
            Self::Chrome => "Google Chrome",
            Self::Arc => "Arc",
            Self::Edge => "Microsoft Edge",
            Self::Firefox => "Firefox",
            Self::Brave => "Brave",
        }
    }
}

/// 描述单条可审计与可选择清理的隐私痕迹发现记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyFinding {
    /// 隐私条目的稳定唯一标识符。
    pub id: String,
    /// 所属隐私痕迹类别。
    pub category: PrivacyCategory,
    /// 若归属于浏览器则记录对应浏览器类型。
    pub browser: Option<BrowserKind>,
    /// 若归属于多配置浏览器则记录配置名称。
    pub profile_name: Option<String>,
    /// 面向界面与命令行展示的主标题。
    pub title: String,
    /// 面向界面与命令行展示的补充说明。
    pub subtitle: String,
    /// 目标本地文件或目录绝对路径。
    pub target_path: Option<String>,
    /// 若为无线网络历史则记录目标网络名称。
    pub ssid: Option<String>,
    /// 若为无线网络历史则记录网络接口名。
    pub wifi_interface: Option<String>,
    /// 目标条目当前占用的磁盘字节数。
    pub size_bytes: u64,
    /// 目标条目包含的记录数量。
    pub item_count: u64,
    /// 对应浏览器在扫描瞬间是否处于运行状态。
    pub browser_running: bool,
    /// 该条目访问是否依赖完全磁盘访问权限。
    pub requires_fda: bool,
    /// 当前条目中命中 Cookie 白名单将被保护的记录条数。
    pub whitelisted_cookie_count: u64,
    /// 界面是否允许用户勾选该条目执行清理。
    pub is_selectable: bool,
}

/// 描述一次全量隐私痕迹只读扫描的汇总结果报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyScanReport {
    /// 扫描发现的全部隐私痕迹条目列表。
    pub findings: Vec<PrivacyFinding>,
    /// 当前持久化生效的 Cookie 白名单域名列表。
    pub cookie_whitelist: Vec<String>,
    /// 扫描瞬间检测到处于运行状态的浏览器集合。
    pub running_browsers: Vec<BrowserKind>,
    /// Safari 受保护目录是否因缺少完全磁盘访问权限而受限。
    pub safari_fda_restricted: bool,
    /// 全部可发现隐私痕迹的总磁盘字节数。
    pub total_size_bytes: u64,
    /// 全部可发现隐私痕迹的累计条目数。
    pub total_item_count: u64,
    /// 扫描过程中产生的非致命告警说明列表。
    pub warnings: Vec<String>,
    /// 本次隐私扫描耗时毫秒数。
    pub duration_ms: u64,
    /// 本次扫描完成的 Unix 秒级时间戳。
    pub scanned_at_epoch_secs: i64,
}

/// 描述单条隐私痕迹清理请求的执行回执明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyCleanOutcome {
    /// 对应隐私条目的唯一标识符。
    pub finding_id: String,
    /// 本条目是否已成功完成清理。
    pub succeeded: bool,
    /// 本条目实际移除的记录或文件数量。
    pub items_removed: u64,
    /// 本条目实际释放的磁盘字节数。
    pub bytes_reclaimed: u64,
    /// 清理过程中受白名单保护而完整保留的 Cookie 条数。
    pub preserved_whitelisted_cookies: u64,
    /// 若条目因运行态保护或只读策略被安全跳过则说明原因。
    pub skipped_reason: Option<String>,
    /// 若条目清理过程中发生错误则记录错误详情。
    pub error: Option<String>,
}

/// 描述一次隐私痕迹批量清理或预演执行的汇总结果报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyCleanReport {
    /// 本次执行是否为只读预演模式。
    pub dry_run: bool,
    /// 各目标条目的逐项清理结果列表。
    pub outcomes: Vec<PrivacyCleanOutcome>,
    /// 成功完成清理的条目计数。
    pub cleaned_count: u32,
    /// 因运行态保护或其他安全策略跳过的条目计数。
    pub skipped_count: u32,
    /// 执行失败的条目计数。
    pub failed_count: u32,
    /// 本次清理累计释放的磁盘字节数。
    pub total_reclaimed_bytes: u64,
    /// 清理过程中产生的非致命告警说明列表。
    pub warnings: Vec<String>,
    /// 本次清理耗时毫秒数。
    pub duration_ms: u64,
}

/// 严格校验并规范化 Cookie 白名单域名，拒绝空白、非法主机字符与通配注入输入。
pub fn normalize_cookie_domain(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain cannot be empty".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain cannot contain whitespace or control characters".to_string(),
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let stripped = lowered.strip_prefix('.').unwrap_or(&lowered);
    if stripped.is_empty() || stripped.len() > MAX_COOKIE_DOMAIN_LEN {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain length is invalid".to_string(),
        ));
    }
    if stripped.starts_with('.') || stripped.ends_with('.') || stripped.contains("..") {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain contains invalid dot placement".to_string(),
        ));
    }
    let labels: Vec<&str> = stripped.split('.').collect();
    if labels.len() < 2 && stripped != "localhost" {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain must include a valid top-level domain".to_string(),
        ));
    }
    for label in &labels {
        validate_domain_label(label)?;
    }
    if labels.len() >= 2
        && let Some(tld) = labels.last()
        && tld.len() < 2
    {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain top-level label must be at least 2 characters".to_string(),
        ));
    }
    Ok(stripped.to_string())
}

/// 校验单个 DNS 域名标签仅包含合法字母、数字或中置连字符。
fn validate_domain_label(label: &str) -> Result<(), DomainError> {
    if label.is_empty() || label.len() > MAX_COOKIE_LABEL_LEN {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain label length is invalid".to_string(),
        ));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain label cannot start or end with '-'".to_string(),
        ));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(DomainError::InvalidArgument(
            "cookie whitelist domain contains illegal host characters".to_string(),
        ));
    }
    Ok(())
}

/// 按严格域名标签边界判断 Cookie 所属主机是否命中白名单域名集合。
pub fn cookie_host_matches_whitelist(host: &str, whitelist: &[String]) -> bool {
    let norm_host = normalize_host_for_match(host);
    if norm_host.is_empty() {
        return false;
    }
    for domain in whitelist {
        let norm_domain = normalize_host_for_match(domain);
        if norm_domain.is_empty() {
            continue;
        }
        if norm_host == norm_domain {
            return true;
        }
        if let Some(prefix) = norm_host.strip_suffix(&norm_domain)
            && prefix.ends_with('.')
        {
            return true;
        }
    }
    false
}

/// 将待比对的 Cookie 主机名或域名规整为小写且去除首尾点号的形式。
fn normalize_host_for_match(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 Cookie 白名单域名规范化可接受合法域名并拒绝空白、通配符与注入字符。
    #[test]
    fn normalize_cookie_domain_validates_strictly() {
        assert_eq!(
            normalize_cookie_domain("  .GitHub.COM ").ok(),
            Some("github.com".to_string())
        );
        assert_eq!(
            normalize_cookie_domain("mail.google.com").ok(),
            Some("mail.google.com".to_string())
        );
        assert_eq!(
            normalize_cookie_domain("localhost").ok(),
            Some("localhost".to_string())
        );
        assert!(normalize_cookie_domain("").is_err());
        assert!(normalize_cookie_domain("   ").is_err());
        assert!(normalize_cookie_domain("*.github.com").is_err());
        assert!(normalize_cookie_domain("%github.com").is_err());
        assert!(normalize_cookie_domain("foo_bar.com").is_err());
        assert!(normalize_cookie_domain("github.com; DROP TABLE cookies").is_err());
        assert!(normalize_cookie_domain("https://github.com").is_err());
        assert!(normalize_cookie_domain("..github.com").is_err());
        assert!(normalize_cookie_domain("-bad.com").is_err());
        assert!(normalize_cookie_domain("singlelabel").is_err());
    }

    /// 验证 Cookie 主机后缀边界匹配保护子域名并杜绝连字符后缀绕过。
    #[test]
    fn cookie_host_matches_whitelist_enforces_dot_boundary() {
        let whitelist = vec!["github.com".to_string(), "google.com".to_string()];
        assert!(cookie_host_matches_whitelist("github.com", &whitelist));
        assert!(cookie_host_matches_whitelist(".github.com", &whitelist));
        assert!(cookie_host_matches_whitelist("api.github.com", &whitelist));
        assert!(cookie_host_matches_whitelist(
            ".mail.google.com",
            &whitelist
        ));
        assert!(!cookie_host_matches_whitelist(
            "evil-github.com",
            &whitelist
        ));
        assert!(!cookie_host_matches_whitelist("notgoogle.com", &whitelist));
        assert!(!cookie_host_matches_whitelist("tracker.ad", &whitelist));
        assert!(!cookie_host_matches_whitelist("", &whitelist));
    }
}
