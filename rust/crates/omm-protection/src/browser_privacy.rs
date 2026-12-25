//! 实现 Safari、Chrome、Arc、Edge、Firefox 与 Brave 六大主流浏览器的无锁只读扫描与配置发现。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{BrowserKind, PrivacyCategory, PrivacyFinding};

use crate::browser_firefox::scan_firefox;
use crate::browser_safari::scan_safari;
use crate::browser_sqlite::{
    CookieTableKind, SqliteTraceKind, inspect_sqlite_cookies, inspect_sqlite_trace_count,
};
use crate::path_safety::{sqlite_total_size_bytes, stable_short_hash};

pub const RUNNING_BROWSER_SKIP_REASON: &str = // 运行中浏览器强制跳过清理的标准说明文案
    "Browser is currently running; quit it before cleaning to prevent profile corruption";

/// 封装 Chromium 系浏览器配置目录与缓存目录相对主目录的布局描述。
pub(crate) struct ChromiumBrowserLayout {
    pub browser: BrowserKind,
    pub data_rel: &'static str,
    pub cache_rel: &'static str,
}

/// 封装单次浏览器扫描的共享环境参数与输出收集器。
pub(crate) struct BrowserScanContext<'a> {
    pub home_dir: &'a Path,
    pub running_browsers: &'a HashSet<BrowserKind>,
    pub cookie_whitelist: &'a [String],
    pub out: BrowserScanOutput,
}

/// 封装构造单条浏览器隐私发现记录所需的规格字段。
pub(crate) struct FindingSpec<'a> {
    pub browser: BrowserKind,
    pub profile_name: &'a str,
    pub category: PrivacyCategory,
    pub target_path: &'a Path,
    pub size_bytes: u64,
    pub item_count: u64,
    pub whitelisted_cookie_count: u64,
    pub browser_running: bool,
    pub requires_fda: bool,
    pub id_discriminator: Option<&'a str>,
}

/// 封装单条非 Cookie SQLite 浏览器隐私发现的具名构造参数。
pub(crate) struct SqliteFindingSpec<'a> {
    pub browser: BrowserKind,
    pub profile_name: &'a str,
    pub category: PrivacyCategory,
    pub db_path: &'a Path,
    pub reported_size_bytes: u64,
    pub underlying_db_bytes: u64,
    pub trace_kind: SqliteTraceKind,
}

pub(crate) const CHROMIUM_LAYOUTS: [ChromiumBrowserLayout; 4] = [
    // 主流 Chromium 内核浏览器在 macOS 下的默认配置与缓存路径布局
    ChromiumBrowserLayout {
        browser: BrowserKind::Chrome,
        data_rel: "Library/Application Support/Google/Chrome",
        cache_rel: "Library/Caches/Google/Chrome",
    },
    ChromiumBrowserLayout {
        browser: BrowserKind::Arc,
        data_rel: "Library/Application Support/Arc/User Data",
        cache_rel: "Library/Caches/company.thebrowser.Browser",
    },
    ChromiumBrowserLayout {
        browser: BrowserKind::Edge,
        data_rel: "Library/Application Support/Microsoft Edge",
        cache_rel: "Library/Caches/Microsoft Edge",
    },
    ChromiumBrowserLayout {
        browser: BrowserKind::Brave,
        data_rel: "Library/Application Support/BraveSoftware/Brave-Browser",
        cache_rel: "Library/Caches/BraveSoftware/Brave-Browser",
    },
];

/// 保存浏览器隐私扫描阶段产出的发现列表、Safari 权限受限标记与告警集合。
#[derive(Debug, Default)]
pub struct BrowserScanOutput {
    /// 扫描得到的全部浏览器隐私条目。
    pub findings: Vec<PrivacyFinding>,
    /// Safari 受保护目录是否触发权限拒绝降级。
    pub safari_fda_restricted: bool,
    /// 扫描期间产生的非致命告警说明列表。
    pub warnings: Vec<String>,
}

/// 扫描主目录下全部受支持浏览器的隐私痕迹，遇到 Safari 权限受限时优雅降级。
pub fn scan_all_browsers(
    home_dir: &Path,
    running_browsers: &HashSet<BrowserKind>,
    cookie_whitelist: &[String],
) -> BrowserScanOutput {
    let mut ctx = BrowserScanContext {
        home_dir,
        running_browsers,
        cookie_whitelist,
        out: BrowserScanOutput::default(),
    };
    scan_safari(&mut ctx);
    for layout in &CHROMIUM_LAYOUTS {
        scan_chromium_browser(&mut ctx, layout);
    }
    scan_firefox(&mut ctx);
    ctx.out
}

/// 扫描单个 Chromium 系浏览器全部配置文件目录中的七类隐私数据。
fn scan_chromium_browser(ctx: &mut BrowserScanContext<'_>, layout: &ChromiumBrowserLayout) {
    let data_root = ctx.home_dir.join(layout.data_rel);
    if !is_dir_non_symlink(&data_root) {
        return;
    }
    let cache_root = ctx.home_dir.join(layout.cache_rel);
    for (profile_name, profile_dir) in discover_chromium_profiles(&data_root) {
        scan_chromium_profile(
            ctx,
            layout.browser,
            &profile_name,
            &profile_dir,
            &cache_root,
        );
    }
}

/// 扫描单个 Chromium 配置文件内的历史、下载、搜索、Cookies、自动填充、缓存与会话。
fn scan_chromium_profile(
    ctx: &mut BrowserScanContext<'_>,
    browser: BrowserKind,
    profile_name: &str,
    profile_dir: &Path,
    cache_root: &Path,
) {
    scan_chromium_history_db(ctx, browser, profile_name, profile_dir);
    for cookie_db in [
        profile_dir.join("Network/Cookies"),
        profile_dir.join("Cookies"),
    ] {
        if is_regular_non_symlink(&cookie_db) {
            append_cookie_sqlite_finding(
                ctx,
                browser,
                profile_name,
                &cookie_db,
                CookieTableKind::Chromium,
            );
            break;
        }
    }
    let web_data = profile_dir.join("Web Data");
    if is_regular_non_symlink(&web_data) {
        let size = sqlite_total_size_bytes(&web_data);
        append_sqlite_finding(
            ctx,
            SqliteFindingSpec {
                browser,
                profile_name,
                category: PrivacyCategory::BrowserAutofill,
                db_path: &web_data,
                reported_size_bytes: size,
                underlying_db_bytes: size,
                trace_kind: SqliteTraceKind::ChromiumAutofill,
            },
        );
    }
    let external_cache = cache_root.join(profile_name).join("Cache");
    let cache_target = if is_dir_non_symlink(&external_cache) {
        external_cache
    } else {
        profile_dir.join("Cache")
    };
    append_directory_finding(
        ctx,
        browser,
        profile_name,
        PrivacyCategory::BrowserCache,
        &cache_target,
        None,
    );
    let sessions_dir = profile_dir.join("Sessions");
    append_directory_finding(
        ctx,
        browser,
        profile_name,
        PrivacyCategory::BrowserSession,
        &sessions_dir,
        None,
    );
}

/// 扫描单个 Chromium 配置文件中的 `History` 数据库（浏览历史、下载历史与搜索记录）。
fn scan_chromium_history_db(
    ctx: &mut BrowserScanContext<'_>,
    browser: BrowserKind,
    profile_name: &str,
    profile_dir: &Path,
) {
    let history_db = profile_dir.join("History");
    if !is_regular_non_symlink(&history_db) {
        return;
    }
    let size = sqlite_total_size_bytes(&history_db);
    append_sqlite_finding(
        ctx,
        SqliteFindingSpec {
            browser,
            profile_name,
            category: PrivacyCategory::BrowserHistory,
            db_path: &history_db,
            reported_size_bytes: size,
            underlying_db_bytes: size,
            trace_kind: SqliteTraceKind::ChromiumHistory,
        },
    );
    append_sqlite_finding(
        ctx,
        SqliteFindingSpec {
            browser,
            profile_name,
            category: PrivacyCategory::BrowserDownloads,
            db_path: &history_db,
            reported_size_bytes: 0,
            underlying_db_bytes: size,
            trace_kind: SqliteTraceKind::ChromiumDownloads,
        },
    );
    append_sqlite_finding(
        ctx,
        SqliteFindingSpec {
            browser,
            profile_name,
            category: PrivacyCategory::BrowserSearchHistory,
            db_path: &history_db,
            reported_size_bytes: 0,
            underlying_db_bytes: size,
            trace_kind: SqliteTraceKind::ChromiumSearchHistory,
        },
    );
}

/// 枚举 Chromium 数据根目录下的 Default 与 Profile 子配置目录列表。
fn discover_chromium_profiles(data_root: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(data_root) else {
        return Vec::new();
    };
    let mut profiles = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !is_dir_non_symlink(&path) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "Default" || name.starts_with("Profile ") {
            profiles.push((name, path));
        }
    }
    profiles.sort_by(|a, b| a.0.cmp(&b.0));
    profiles
}

/// 追加单个非 Cookie SQLite 隐私类别发现；运行态浏览器读取受阻时仍保留受锁占位条目。
pub(crate) fn append_sqlite_finding(ctx: &mut BrowserScanContext<'_>, spec: SqliteFindingSpec<'_>) {
    let is_running = ctx.running_browsers.contains(&spec.browser);
    let count_res = inspect_sqlite_trace_count(spec.db_path, spec.trace_kind, is_running);
    let count = match count_res {
        Ok(n) => n,
        Err(_) if is_running && spec.underlying_db_bytes > 0 => 0,
        Err(_) => return,
    };
    if count == 0 && !(is_running && spec.underlying_db_bytes > 0 && count_res.is_err()) {
        return;
    }
    ctx.out.findings.push(build_browser_finding(FindingSpec {
        browser: spec.browser,
        profile_name: spec.profile_name,
        category: spec.category,
        target_path: spec.db_path,
        size_bytes: spec.reported_size_bytes,
        item_count: count,
        whitelisted_cookie_count: 0,
        browser_running: is_running,
        requires_fda: false,
        id_discriminator: None,
    }));
}

/// 追加单个 SQLite Cookie 数据库的扫描发现条目与白名单受保护计数。
pub(crate) fn append_cookie_sqlite_finding(
    ctx: &mut BrowserScanContext<'_>,
    browser: BrowserKind,
    profile_name: &str,
    cookie_db: &Path,
    kind: CookieTableKind,
) {
    let is_running = ctx.running_browsers.contains(&browser);
    let size = sqlite_total_size_bytes(cookie_db);
    let stats_res = inspect_sqlite_cookies(cookie_db, kind, ctx.cookie_whitelist, is_running);
    let stats = match stats_res {
        Ok(s) => s,
        Err(_) if is_running && size > 0 => Default::default(),
        Err(_) => return,
    };
    if stats.total_count == 0 && !(is_running && size > 0 && stats_res.is_err()) {
        return;
    }
    ctx.out.findings.push(build_browser_finding(FindingSpec {
        browser,
        profile_name,
        category: PrivacyCategory::BrowserCookies,
        target_path: cookie_db,
        size_bytes: size,
        item_count: stats.total_count,
        whitelisted_cookie_count: stats.whitelisted_count,
        browser_running: is_running,
        requires_fda: false,
        id_discriminator: None,
    }));
}

/// 追加浏览器缓存或会话目录的扫描发现条目。
pub(crate) fn append_directory_finding(
    ctx: &mut BrowserScanContext<'_>,
    browser: BrowserKind,
    profile_name: &str,
    category: PrivacyCategory,
    dir_path: &Path,
    id_discriminator: Option<&str>,
) {
    if !is_dir_non_symlink(dir_path) {
        return;
    }
    let usage = omm_scanner::calculate_disk_usage(dir_path);
    let file_count = count_regular_files_in_dir(dir_path);
    if usage.bytes == 0 && file_count == 0 {
        return;
    }
    let is_running = ctx.running_browsers.contains(&browser);
    ctx.out.findings.push(build_browser_finding(FindingSpec {
        browser,
        profile_name,
        category,
        target_path: dir_path,
        size_bytes: usage.bytes,
        item_count: file_count,
        whitelisted_cookie_count: 0,
        browser_running: is_running,
        requires_fda: false,
        id_discriminator,
    }));
}

/// 按统一命名规范与 8 位确定性短哈希后缀构造无冲突的浏览器隐私发现记录。
pub(crate) fn build_browser_finding(spec: FindingSpec<'_>) -> PrivacyFinding {
    let slug = sanitize_id_segment(spec.profile_name);
    let profile_hash = stable_short_hash(spec.profile_name);
    let id = match spec.id_discriminator {
        Some(disc) => format!(
            "privacy:browser:{}:{slug}_{profile_hash}:{}:{disc}",
            spec.browser.id(),
            spec.category.id()
        ),
        None => format!(
            "privacy:browser:{}:{slug}_{profile_hash}:{}",
            spec.browser.id(),
            spec.category.id()
        ),
    };
    let title = format!(
        "{} · {}",
        spec.browser.display_name(),
        category_label(spec.category)
    );
    let subtitle = format!("{} · {}", spec.profile_name, spec.target_path.display());
    PrivacyFinding {
        id,
        category: spec.category,
        browser: Some(spec.browser),
        profile_name: Some(spec.profile_name.to_string()),
        title,
        subtitle,
        target_path: Some(spec.target_path.to_string_lossy().to_string()),
        ssid: None,
        wifi_interface: None,
        size_bytes: spec.size_bytes,
        item_count: spec.item_count,
        browser_running: spec.browser_running,
        requires_fda: spec.requires_fda,
        whitelisted_cookie_count: spec.whitelisted_cookie_count,
        is_selectable: !spec.browser_running,
    }
}

/// 判断目标路径是否为非符号链接的常规文件。
pub(crate) fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

/// 判断目标路径是否为非符号链接的真实目录。
pub(crate) fn is_dir_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
}

/// 迭代统计目录内非符号链接常规文件的数量。
fn count_regular_files_in_dir(root: &Path) -> u64 {
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let child = entry.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file() {
                total = total.saturating_add(1);
            }
        }
    }
    total
}

/// 将配置名称规范为仅含字母数字与连字符的稳定标识片段。
fn sanitize_id_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

/// 返回浏览器隐私类别对应的简洁英文标签。
fn category_label(category: PrivacyCategory) -> &'static str {
    match category {
        PrivacyCategory::BrowserHistory => "Browsing History",
        PrivacyCategory::BrowserDownloads => "Download History",
        PrivacyCategory::BrowserSearchHistory => "Search History",
        PrivacyCategory::BrowserCookies => "Cookies",
        PrivacyCategory::BrowserAutofill => "Autofill Data",
        PrivacyCategory::BrowserCache => "Cache",
        PrivacyCategory::BrowserSession => "Session Data",
        PrivacyCategory::SystemRecentItems => "Recent Items",
        PrivacyCategory::WifiHistory => "Wi-Fi History",
    }
}
