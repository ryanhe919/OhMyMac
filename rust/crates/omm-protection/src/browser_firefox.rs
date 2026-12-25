//! 实现 Firefox 全部配置文件的历史、下载、搜索、Cookies、自动填充、缓存与主/备份会话扫描。

use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{BrowserKind, PrivacyCategory};

use crate::browser_privacy::{
    BrowserScanContext, FindingSpec, SqliteFindingSpec, append_cookie_sqlite_finding,
    append_directory_finding, append_sqlite_finding, build_browser_finding, is_dir_non_symlink,
    is_regular_non_symlink,
};
use crate::browser_sqlite::{CookieTableKind, SqliteTraceKind};
use crate::path_safety::sqlite_total_size_bytes;

/// 扫描 Firefox 全部配置文件中的历史、下载、搜索、Cookies、自动填充、缓存与主/备份会话。
pub(crate) fn scan_firefox(ctx: &mut BrowserScanContext<'_>) {
    let profiles_root = ctx
        .home_dir
        .join("Library/Application Support/Firefox/Profiles");
    if !is_dir_non_symlink(&profiles_root) {
        return;
    }
    let cache_root = ctx.home_dir.join("Library/Caches/Firefox/Profiles");
    let Ok(entries) = fs::read_dir(&profiles_root) else {
        return;
    };
    let mut profile_dirs: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if is_dir_non_symlink(&path) {
                Some((entry.file_name().to_string_lossy().to_string(), path))
            } else {
                None
            }
        })
        .collect();
    profile_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (profile_name, profile_dir) in profile_dirs {
        scan_firefox_profile(ctx, &profile_name, &profile_dir, &cache_root);
    }
}

/// 扫描单个 Firefox 配置文件目录内的数据库、缓存以及主会话文件与备份目录。
fn scan_firefox_profile(
    ctx: &mut BrowserScanContext<'_>,
    profile_name: &str,
    profile_dir: &Path,
    cache_root: &Path,
) {
    let places_db = profile_dir.join("places.sqlite");
    if is_regular_non_symlink(&places_db) {
        let size = sqlite_total_size_bytes(&places_db);
        append_sqlite_finding(
            ctx,
            SqliteFindingSpec {
                browser: BrowserKind::Firefox,
                profile_name,
                category: PrivacyCategory::BrowserHistory,
                db_path: &places_db,
                reported_size_bytes: size,
                underlying_db_bytes: size,
                trace_kind: SqliteTraceKind::FirefoxHistory,
            },
        );
        append_sqlite_finding(
            ctx,
            SqliteFindingSpec {
                browser: BrowserKind::Firefox,
                profile_name,
                category: PrivacyCategory::BrowserDownloads,
                db_path: &places_db,
                reported_size_bytes: 0,
                underlying_db_bytes: size,
                trace_kind: SqliteTraceKind::FirefoxDownloads,
            },
        );
    }
    let cookies_db = profile_dir.join("cookies.sqlite");
    if is_regular_non_symlink(&cookies_db) {
        append_cookie_sqlite_finding(
            ctx,
            BrowserKind::Firefox,
            profile_name,
            &cookies_db,
            CookieTableKind::Firefox,
        );
    }
    let form_db = profile_dir.join("formhistory.sqlite");
    if is_regular_non_symlink(&form_db) {
        let size = sqlite_total_size_bytes(&form_db);
        append_sqlite_finding(
            ctx,
            SqliteFindingSpec {
                browser: BrowserKind::Firefox,
                profile_name,
                category: PrivacyCategory::BrowserSearchHistory,
                db_path: &form_db,
                reported_size_bytes: 0,
                underlying_db_bytes: size,
                trace_kind: SqliteTraceKind::FirefoxSearchHistory,
            },
        );
        append_sqlite_finding(
            ctx,
            SqliteFindingSpec {
                browser: BrowserKind::Firefox,
                profile_name,
                category: PrivacyCategory::BrowserAutofill,
                db_path: &form_db,
                reported_size_bytes: size,
                underlying_db_bytes: size,
                trace_kind: SqliteTraceKind::FirefoxAutofill,
            },
        );
    }
    let external_cache = cache_root.join(profile_name).join("cache2");
    let cache_dir = if is_dir_non_symlink(&external_cache) {
        external_cache
    } else {
        profile_dir.join("cache2")
    };
    append_directory_finding(
        ctx,
        BrowserKind::Firefox,
        profile_name,
        PrivacyCategory::BrowserCache,
        &cache_dir,
        None,
    );
    scan_firefox_sessions(ctx, profile_name, profile_dir);
}

/// 扫描单个 Firefox 配置目录下的主会话恢复文件 `sessionstore.jsonlz4` 及备份目录。
fn scan_firefox_sessions(ctx: &mut BrowserScanContext<'_>, profile_name: &str, profile_dir: &Path) {
    let primary_session = profile_dir.join("sessionstore.jsonlz4");
    if is_regular_non_symlink(&primary_session) {
        let size = omm_scanner::calculate_path_size_bytes(&primary_session);
        if size > 0 {
            let is_running = ctx.running_browsers.contains(&BrowserKind::Firefox);
            ctx.out.findings.push(build_browser_finding(FindingSpec {
                browser: BrowserKind::Firefox,
                profile_name,
                category: PrivacyCategory::BrowserSession,
                target_path: &primary_session,
                size_bytes: size,
                item_count: 1,
                whitelisted_cookie_count: 0,
                browser_running: is_running,
                requires_fda: false,
                id_discriminator: Some("primary"),
            }));
        }
    }
    let session_dir = profile_dir.join("sessionstore-backups");
    append_directory_finding(
        ctx,
        BrowserKind::Firefox,
        profile_name,
        PrivacyCategory::BrowserSession,
        &session_dir,
        Some("backups"),
    );
}
