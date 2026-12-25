//! 实现 Safari 浏览器历史、下载记录、二进制 Cookies、缓存与会话的只读扫描与 FDA 优雅降级。

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use omm_domain::{BrowserKind, DomainError, PrivacyCategory};

use crate::browser_privacy::{
    BrowserScanContext, FindingSpec, append_directory_finding, build_browser_finding,
    is_regular_non_symlink,
};
use crate::browser_sqlite::{SqliteTraceKind, inspect_sqlite_trace_count};
use crate::safari_cookies::inspect_binary_cookies;

/// 扫描 Safari 浏览器历史、下载记录、Cookies、缓存与会话，遇无权限时标记 FDA 受限。
pub(crate) fn scan_safari(ctx: &mut BrowserScanContext<'_>) {
    let safari_dir = ctx.home_dir.join("Library/Safari");
    let is_running = ctx.running_browsers.contains(&BrowserKind::Safari);
    if safari_dir.exists() {
        match fs::read_dir(&safari_dir) {
            Ok(_) => {
                scan_safari_history(ctx, &safari_dir, is_running);
                scan_safari_downloads(ctx, &safari_dir, is_running);
                scan_safari_session(ctx, &safari_dir, is_running);
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                ctx.out.safari_fda_restricted = true;
                ctx.out.warnings.push(
                    "Safari privacy directory requires Full Disk Access (permission denied)"
                        .to_string(),
                );
            }
            Err(err) => {
                ctx.out
                    .warnings
                    .push(format!("Failed to inspect Safari directory: {err}"));
            }
        }
    }
    scan_safari_cookies(ctx, is_running);
    let cache_dir = ctx.home_dir.join("Library/Caches/com.apple.Safari");
    append_directory_finding(
        ctx,
        BrowserKind::Safari,
        "Default",
        PrivacyCategory::BrowserCache,
        &cache_dir,
        false,
    );
}

/// 扫描 Safari 历史数据库并在访问被拒绝时标记 FDA 受限状态。
fn scan_safari_history(ctx: &mut BrowserScanContext<'_>, safari_dir: &Path, is_running: bool) {
    let history_db = safari_dir.join("History.db");
    if !is_regular_non_symlink(&history_db) {
        return;
    }
    if let Err(err) = fs::File::open(&history_db) {
        if err.kind() == ErrorKind::PermissionDenied {
            ctx.out.safari_fda_restricted = true;
            ctx.out
                .warnings
                .push("Safari History.db requires Full Disk Access".to_string());
        }
        return;
    }
    let count =
        inspect_sqlite_trace_count(&history_db, SqliteTraceKind::SafariHistory).unwrap_or(0);
    let size = omm_scanner::calculate_path_size_bytes(&history_db);
    if count > 0 || size > 0 {
        ctx.out.findings.push(build_browser_finding(FindingSpec {
            browser: BrowserKind::Safari,
            profile_name: "Default",
            category: PrivacyCategory::BrowserHistory,
            target_path: &history_db,
            size_bytes: size,
            item_count: count,
            whitelisted_cookie_count: 0,
            browser_running: is_running,
            requires_fda: true,
        }));
    }
}

/// 扫描 Safari 下载历史属性列表文件。
fn scan_safari_downloads(ctx: &mut BrowserScanContext<'_>, safari_dir: &Path, is_running: bool) {
    let downloads_plist = safari_dir.join("Downloads.plist");
    if !is_regular_non_symlink(&downloads_plist) {
        return;
    }
    let count = count_safari_downloads(&downloads_plist).unwrap_or(0);
    let size = omm_scanner::calculate_path_size_bytes(&downloads_plist);
    if count > 0 {
        ctx.out.findings.push(build_browser_finding(FindingSpec {
            browser: BrowserKind::Safari,
            profile_name: "Default",
            category: PrivacyCategory::BrowserDownloads,
            target_path: &downloads_plist,
            size_bytes: size,
            item_count: count,
            whitelisted_cookie_count: 0,
            browser_running: is_running,
            requires_fda: true,
        }));
    }
}

/// 扫描 Safari 上次会话属性列表文件。
fn scan_safari_session(ctx: &mut BrowserScanContext<'_>, safari_dir: &Path, is_running: bool) {
    let session_plist = safari_dir.join("LastSession.plist");
    if !is_regular_non_symlink(&session_plist) {
        return;
    }
    let size = omm_scanner::calculate_path_size_bytes(&session_plist);
    if size > 0 {
        ctx.out.findings.push(build_browser_finding(FindingSpec {
            browser: BrowserKind::Safari,
            profile_name: "Default",
            category: PrivacyCategory::BrowserSession,
            target_path: &session_plist,
            size_bytes: size,
            item_count: 1,
            whitelisted_cookie_count: 0,
            browser_running: is_running,
            requires_fda: true,
        }));
    }
}

/// 扫描 Safari 二进制 Cookie 容器并统计命中白名单的受保护条数。
fn scan_safari_cookies(ctx: &mut BrowserScanContext<'_>, is_running: bool) {
    let candidates = [
        ctx.home_dir
            .join("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"),
        ctx.home_dir.join("Library/Cookies/Cookies.binarycookies"),
    ];
    for candidate in candidates {
        if !is_regular_non_symlink(&candidate) {
            continue;
        }
        match inspect_binary_cookies(&candidate, ctx.cookie_whitelist) {
            Ok(stats_opt) => {
                let size = omm_scanner::calculate_path_size_bytes(&candidate);
                let (total, whitelisted) = stats_opt
                    .map(|s| (s.total_count, s.whitelisted_count))
                    .unwrap_or((u64::from(size > 0), 0));
                if total > 0 || size > 0 {
                    ctx.out.findings.push(build_browser_finding(FindingSpec {
                        browser: BrowserKind::Safari,
                        profile_name: "Default",
                        category: PrivacyCategory::BrowserCookies,
                        target_path: &candidate,
                        size_bytes: size,
                        item_count: total,
                        whitelisted_cookie_count: whitelisted,
                        browser_running: is_running,
                        requires_fda: true,
                    }));
                }
                return;
            }
            Err(DomainError::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
                ctx.out.safari_fda_restricted = true;
                ctx.out
                    .warnings
                    .push("Safari Cookies.binarycookies requires Full Disk Access".to_string());
                return;
            }
            Err(err) => {
                ctx.out
                    .warnings
                    .push(format!("Safari cookies scan warning: {err}"));
            }
        }
    }
}

/// 统计 Safari `Downloads.plist` 中的下载历史条目数量。
fn count_safari_downloads(path: &Path) -> Option<u64> {
    let value = plist::Value::from_file(path).ok()?;
    let arr = value.as_dictionary()?.get("DownloadHistory")?.as_array()?;
    Some(arr.len() as u64)
}
