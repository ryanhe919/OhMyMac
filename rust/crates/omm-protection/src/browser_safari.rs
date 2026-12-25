//! 实现 Safari 浏览器历史、下载记录、二进制 Cookies、现代沙盒缓存与会话的只读扫描及 FDA 优雅降级。

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use omm_domain::{BrowserKind, DomainError, PrivacyCategory};

use crate::browser_privacy::{
    BrowserScanContext, FindingSpec, append_directory_finding, build_browser_finding,
};
use crate::browser_sqlite::{SqliteTraceKind, inspect_sqlite_trace_count};
use crate::path_safety::sqlite_total_size_bytes;
use crate::safari_cookies::inspect_binary_cookies;

/// 区分 Safari 隐私目标探测时的常规存在、符号链接、权限受限与缺失状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathProbe {
    RegularFile,
    Directory,
    Symlink,
    PermissionDenied,
    MissingOrOther,
}

/// 扫描 Safari 浏览器历史、下载记录、Cookies、现代与旧版缓存及会话，遇无权限时优雅标记 FDA 受限。
pub(crate) fn scan_safari(ctx: &mut BrowserScanContext<'_>) {
    let safari_dir = ctx.home_dir.join("Library/Safari");
    let is_running = ctx.running_browsers.contains(&BrowserKind::Safari);
    match probe_path(&safari_dir) {
        PathProbe::Directory => match fs::read_dir(&safari_dir) {
            Ok(_) => {
                scan_safari_history(ctx, &safari_dir, is_running);
                scan_safari_downloads(ctx, &safari_dir, is_running);
                scan_safari_session(ctx, &safari_dir, is_running);
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                mark_safari_fda_restricted(
                    ctx,
                    "Safari privacy directory requires Full Disk Access (permission denied)",
                );
            }
            Err(err) => {
                ctx.out
                    .warnings
                    .push(format!("Failed to inspect Safari directory: {err}"));
            }
        },
        PathProbe::PermissionDenied => {
            mark_safari_fda_restricted(
                ctx,
                "Safari privacy directory requires Full Disk Access (permission denied)",
            );
        }
        PathProbe::Symlink => {
            ctx.out
                .warnings
                .push("Skipped Safari privacy directory because it is a symlink".to_string());
        }
        PathProbe::RegularFile | PathProbe::MissingOrOther => {}
    }

    scan_safari_cookies(ctx, is_running);
    scan_safari_caches(ctx);
}

/// 扫描 Safari 历史数据库；无记录且非运行态时不产出幽灵条目，遇权限拒绝时标记 FDA 受限。
fn scan_safari_history(ctx: &mut BrowserScanContext<'_>, safari_dir: &Path, is_running: bool) {
    let history_db = safari_dir.join("History.db");
    match probe_path(&history_db) {
        PathProbe::RegularFile => {}
        PathProbe::PermissionDenied => {
            mark_safari_fda_restricted(ctx, "Safari History.db requires Full Disk Access");
            return;
        }
        _ => return,
    }
    if let Err(err) = fs::File::open(&history_db) {
        if err.kind() == ErrorKind::PermissionDenied {
            mark_safari_fda_restricted(ctx, "Safari History.db requires Full Disk Access");
        }
        return;
    }
    let size = sqlite_total_size_bytes(&history_db);
    let count_res =
        inspect_sqlite_trace_count(&history_db, SqliteTraceKind::SafariHistory, is_running);
    let count = match count_res {
        Ok(n) => n,
        Err(_) if is_running && size > 0 => 0,
        Err(_) => return,
    };
    if count == 0 && !(is_running && size > 0 && count_res.is_err()) {
        return;
    }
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
        id_discriminator: None,
    }));
}

/// 扫描 Safari 下载历史属性列表文件。
fn scan_safari_downloads(ctx: &mut BrowserScanContext<'_>, safari_dir: &Path, is_running: bool) {
    let downloads_plist = safari_dir.join("Downloads.plist");
    match probe_path(&downloads_plist) {
        PathProbe::RegularFile => {}
        PathProbe::PermissionDenied => {
            mark_safari_fda_restricted(ctx, "Safari Downloads.plist requires Full Disk Access");
            return;
        }
        _ => return,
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
            id_discriminator: None,
        }));
    }
}

/// 扫描 Safari 上次会话属性列表文件。
fn scan_safari_session(ctx: &mut BrowserScanContext<'_>, safari_dir: &Path, is_running: bool) {
    let session_plist = safari_dir.join("LastSession.plist");
    match probe_path(&session_plist) {
        PathProbe::RegularFile => {}
        PathProbe::PermissionDenied => {
            mark_safari_fda_restricted(ctx, "Safari LastSession.plist requires Full Disk Access");
            return;
        }
        _ => return,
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
            id_discriminator: None,
        }));
    }
}

/// 扫描 Safari 二进制 Cookie 容器；区分 TCC 权限拒绝并不在已清空后产出零条幽灵记录。
fn scan_safari_cookies(ctx: &mut BrowserScanContext<'_>, is_running: bool) {
    let candidates = [
        ctx.home_dir
            .join("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"),
        ctx.home_dir.join("Library/Cookies/Cookies.binarycookies"),
    ];
    for candidate in candidates {
        match probe_path(&candidate) {
            PathProbe::PermissionDenied => {
                mark_safari_fda_restricted(
                    ctx,
                    "Safari Cookies.binarycookies requires Full Disk Access",
                );
                return;
            }
            PathProbe::RegularFile => {}
            _ => continue,
        }
        match inspect_binary_cookies(&candidate, ctx.cookie_whitelist) {
            Ok(Some(stats)) => {
                if stats.total_count == 0 {
                    return;
                }
                let size = omm_scanner::calculate_path_size_bytes(&candidate);
                ctx.out.findings.push(build_browser_finding(FindingSpec {
                    browser: BrowserKind::Safari,
                    profile_name: "Default",
                    category: PrivacyCategory::BrowserCookies,
                    target_path: &candidate,
                    size_bytes: size,
                    item_count: stats.total_count,
                    whitelisted_cookie_count: stats.whitelisted_count,
                    browser_running: is_running,
                    requires_fda: true,
                    id_discriminator: None,
                }));
                return;
            }
            Ok(None) => {
                let size = omm_scanner::calculate_path_size_bytes(&candidate);
                if size > 0 {
                    ctx.out.findings.push(build_browser_finding(FindingSpec {
                        browser: BrowserKind::Safari,
                        profile_name: "Default",
                        category: PrivacyCategory::BrowserCookies,
                        target_path: &candidate,
                        size_bytes: size,
                        item_count: 1,
                        whitelisted_cookie_count: 0,
                        browser_running: is_running,
                        requires_fda: true,
                        id_discriminator: None,
                    }));
                }
                return;
            }
            Err(DomainError::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
                mark_safari_fda_restricted(
                    ctx,
                    "Safari Cookies.binarycookies requires Full Disk Access",
                );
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

/// 同时扫描现代沙盒容器与旧版路径下的 Safari 缓存目录。
fn scan_safari_caches(ctx: &mut BrowserScanContext<'_>) {
    let container_cache = ctx
        .home_dir
        .join("Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari");
    let legacy_cache = ctx.home_dir.join("Library/Caches/com.apple.Safari");
    append_directory_finding(
        ctx,
        BrowserKind::Safari,
        "Default",
        PrivacyCategory::BrowserCache,
        &container_cache,
        Some("container"),
    );
    append_directory_finding(
        ctx,
        BrowserKind::Safari,
        "Default",
        PrivacyCategory::BrowserCache,
        &legacy_cache,
        Some("legacy"),
    );
}

/// 标记 Safari FDA 受限标志并去重记录告警说明。
fn mark_safari_fda_restricted(ctx: &mut BrowserScanContext<'_>, message: &str) {
    ctx.out.safari_fda_restricted = true;
    if !ctx.out.warnings.iter().any(|existing| existing == message) {
        ctx.out.warnings.push(message.to_string());
    }
}

/// 通过 `symlink_metadata` 精确探测路径类型并显式区分无权限错误，不吞掉 `PermissionDenied`。
fn probe_path(path: &Path) -> PathProbe {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                PathProbe::Symlink
            } else if meta.is_file() {
                PathProbe::RegularFile
            } else if meta.is_dir() {
                PathProbe::Directory
            } else {
                PathProbe::MissingOrOther
            }
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => PathProbe::PermissionDenied,
        Err(_) => PathProbe::MissingOrOther,
    }
}

/// 统计 Safari `Downloads.plist` 中的下载历史条目数量。
fn count_safari_downloads(path: &Path) -> Option<u64> {
    let value = plist::Value::from_file(path).ok()?;
    let arr = value.as_dictionary()?.get("DownloadHistory")?.as_array()?;
    Some(arr.len() as u64)
}
