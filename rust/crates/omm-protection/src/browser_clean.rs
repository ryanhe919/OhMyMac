//! 实现浏览器隐私条目的运行态二次复核、根路径约束校验及各引擎选择性清理执行。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{BrowserKind, DomainError, PrivacyCategory, PrivacyCleanOutcome, PrivacyFinding};

use crate::browser_privacy::{CHROMIUM_LAYOUTS, RUNNING_BROWSER_SKIP_REASON};
use crate::browser_sqlite::{
    CookieTableKind, SqliteTraceKind, clean_sqlite_cookies, clean_sqlite_trace,
};
use crate::path_safety::{AtomicFileBackup, ensure_safe_regular_file, remove_safe_target};
use crate::safari_cookies::clean_binary_cookies;

static PLIST_TMP_SEQ: AtomicU64 = AtomicU64::new(1); // 属性列表原子写入临时文件序号

/// 执行单条浏览器隐私条目的清理或预演，并在操作前二次校验运行态与路径安全边界。
pub fn clean_browser_finding(
    home_dir: &Path,
    finding: &PrivacyFinding,
    running_browsers: &HashSet<BrowserKind>,
    cookie_whitelist: &[String],
    dry_run: bool,
) -> PrivacyCleanOutcome {
    let Some(browser) = finding.browser else {
        return failed_outcome(&finding.id, "finding is missing browser metadata");
    };
    if running_browsers.contains(&browser) {
        return PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: false,
            items_removed: 0,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: finding.whitelisted_cookie_count,
            skipped_reason: Some(RUNNING_BROWSER_SKIP_REASON.to_string()),
            error: None,
        };
    }
    let Some(raw_path) = finding.target_path.as_deref() else {
        return failed_outcome(&finding.id, "finding has no target file path");
    };
    let target = Path::new(raw_path);
    if dry_run {
        return PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: true,
            items_removed: finding
                .item_count
                .saturating_sub(finding.whitelisted_cookie_count),
            bytes_reclaimed: finding.size_bytes,
            preserved_whitelisted_cookies: finding.whitelisted_cookie_count,
            skipped_reason: None,
            error: None,
        };
    }
    let expected_root = expected_browser_root(home_dir, browser, finding.category, target);
    match execute_browser_clean(
        browser,
        finding.category,
        target,
        &expected_root,
        cookie_whitelist,
    ) {
        Ok(outcome) => PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            ..outcome
        },
        Err(err) => failed_outcome(&finding.id, &err.to_string()),
    }
}

/// 根据浏览器类型与隐私类别分派具体的数据库选择性清理或安全目录移除动作。
fn execute_browser_clean(
    browser: BrowserKind,
    category: PrivacyCategory,
    target: &Path,
    expected_root: &Path,
    cookie_whitelist: &[String],
) -> Result<PrivacyCleanOutcome, DomainError> {
    if category == PrivacyCategory::BrowserCookies {
        return clean_browser_cookies(browser, target, expected_root, cookie_whitelist);
    }
    if category == PrivacyCategory::BrowserCache || category == PrivacyCategory::BrowserSession {
        let (items, bytes) = remove_safe_target(target, expected_root)?;
        return Ok(succeeded_outcome(items, bytes, 0));
    }
    if browser == BrowserKind::Safari && category == PrivacyCategory::BrowserDownloads {
        let (items, bytes) = clean_safari_downloads_plist(target, expected_root)?;
        return Ok(succeeded_outcome(items, bytes, 0));
    }
    let kind = resolve_sqlite_trace_kind(browser, category)?;
    let stats = clean_sqlite_trace(target, expected_root, kind)?;
    Ok(succeeded_outcome(
        stats.items_removed,
        stats.bytes_reclaimed,
        0,
    ))
}

/// 分派不同浏览器引擎的带白名单 Cookie 选择性清理实现。
fn clean_browser_cookies(
    browser: BrowserKind,
    target: &Path,
    expected_root: &Path,
    cookie_whitelist: &[String],
) -> Result<PrivacyCleanOutcome, DomainError> {
    match browser {
        BrowserKind::Safari => {
            let outcome = clean_binary_cookies(target, expected_root, cookie_whitelist)?;
            Ok(PrivacyCleanOutcome {
                finding_id: String::new(),
                succeeded: outcome.skipped_reason.is_none(),
                items_removed: outcome.items_removed,
                bytes_reclaimed: outcome.bytes_reclaimed,
                preserved_whitelisted_cookies: outcome.preserved_whitelisted,
                skipped_reason: outcome.skipped_reason,
                error: None,
            })
        }
        BrowserKind::Firefox => {
            let stats = clean_sqlite_cookies(
                target,
                expected_root,
                CookieTableKind::Firefox,
                cookie_whitelist,
            )?;
            Ok(succeeded_outcome(
                stats.items_removed,
                stats.bytes_reclaimed,
                stats.preserved_whitelisted,
            ))
        }
        _ => {
            let stats = clean_sqlite_cookies(
                target,
                expected_root,
                CookieTableKind::Chromium,
                cookie_whitelist,
            )?;
            Ok(succeeded_outcome(
                stats.items_removed,
                stats.bytes_reclaimed,
                stats.preserved_whitelisted,
            ))
        }
    }
}

/// 清空 Safari `Downloads.plist` 中的下载历史数组并保持同目录备份回滚保护。
fn clean_safari_downloads_plist(
    plist_path: &Path,
    expected_root: &Path,
) -> Result<(u64, u64), DomainError> {
    let canonical = ensure_safe_regular_file(plist_path, expected_root)?;
    let size_before = omm_scanner::calculate_path_size_bytes(&canonical);
    let mut value =
        plist::Value::from_file(&canonical).map_err(|err| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to parse Safari Downloads.plist: {err}"),
        })?;
    let removed = if let Some(dict) = value.as_dictionary_mut() {
        let count = dict
            .get("DownloadHistory")
            .and_then(plist::Value::as_array)
            .map(|arr| arr.len() as u64)
            .unwrap_or(0);
        dict.insert(
            "DownloadHistory".to_string(),
            plist::Value::Array(Vec::new()),
        );
        count
    } else {
        0
    };
    let backup = AtomicFileBackup::create(&canonical, false)?;
    let seq = PLIST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = canonical
        .parent()
        .unwrap_or(expected_root)
        .join(format!(".omm-safari-dl-{}-{seq}", std::process::id()));
    if let Err(err) = value.to_file_binary(&temp) {
        let _ = fs::remove_file(&temp);
        let _ = backup.restore();
        backup.cleanup();
        return Err(DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to serialize Safari Downloads.plist: {err}"),
        });
    }
    if let Err(source) = fs::rename(&temp, &canonical) {
        let _ = fs::remove_file(&temp);
        let _ = backup.restore();
        backup.cleanup();
        return Err(DomainError::Io {
            path: canonical,
            source,
        });
    }
    let size_after = omm_scanner::calculate_path_size_bytes(&canonical);
    backup.cleanup();
    Ok((removed, size_before.saturating_sub(size_after)))
}

/// 解析清理某浏览器目标文件时应约束的合法根目录范围。
fn expected_browser_root(
    home_dir: &Path,
    browser: BrowserKind,
    category: PrivacyCategory,
    target: &Path,
) -> PathBuf {
    match browser {
        BrowserKind::Safari => {
            if category == PrivacyCategory::BrowserCache {
                home_dir.join("Library/Caches")
            } else if category == PrivacyCategory::BrowserCookies {
                if target.starts_with(home_dir.join("Library/Containers")) {
                    home_dir.join("Library/Containers/com.apple.Safari")
                } else {
                    home_dir.join("Library/Cookies")
                }
            } else {
                home_dir.join("Library/Safari")
            }
        }
        BrowserKind::Firefox => {
            if category == PrivacyCategory::BrowserCache
                && target.starts_with(home_dir.join("Library/Caches"))
            {
                home_dir.join("Library/Caches/Firefox")
            } else {
                home_dir.join("Library/Application Support/Firefox")
            }
        }
        _ => {
            if let Some(layout) = CHROMIUM_LAYOUTS.iter().find(|l| l.browser == browser) {
                let cache_root = home_dir.join(layout.cache_rel);
                if category == PrivacyCategory::BrowserCache && target.starts_with(&cache_root) {
                    return cache_root;
                }
                return home_dir.join(layout.data_rel);
            }
            home_dir.join("Library")
        }
    }
}

/// 将浏览器类型与隐私类别映射为底层 SQLite 清理目标枚举。
fn resolve_sqlite_trace_kind(
    browser: BrowserKind,
    category: PrivacyCategory,
) -> Result<SqliteTraceKind, DomainError> {
    match (browser, category) {
        (BrowserKind::Safari, PrivacyCategory::BrowserHistory) => {
            Ok(SqliteTraceKind::SafariHistory)
        }
        (BrowserKind::Firefox, PrivacyCategory::BrowserHistory) => {
            Ok(SqliteTraceKind::FirefoxHistory)
        }
        (BrowserKind::Firefox, PrivacyCategory::BrowserDownloads) => {
            Ok(SqliteTraceKind::FirefoxDownloads)
        }
        (BrowserKind::Firefox, PrivacyCategory::BrowserSearchHistory) => {
            Ok(SqliteTraceKind::FirefoxSearchHistory)
        }
        (BrowserKind::Firefox, PrivacyCategory::BrowserAutofill) => {
            Ok(SqliteTraceKind::FirefoxAutofill)
        }
        (_, PrivacyCategory::BrowserHistory) => Ok(SqliteTraceKind::ChromiumHistory),
        (_, PrivacyCategory::BrowserDownloads) => Ok(SqliteTraceKind::ChromiumDownloads),
        (_, PrivacyCategory::BrowserSearchHistory) => Ok(SqliteTraceKind::ChromiumSearchHistory),
        (_, PrivacyCategory::BrowserAutofill) => Ok(SqliteTraceKind::ChromiumAutofill),
        _ => Err(DomainError::InvalidArgument(format!(
            "unsupported SQLite browser trace category: {} / {}",
            browser.id(),
            category.id()
        ))),
    }
}

/// 构造统一格式的成功清理回执载体。
fn succeeded_outcome(
    items_removed: u64,
    bytes_reclaimed: u64,
    preserved_whitelisted_cookies: u64,
) -> PrivacyCleanOutcome {
    PrivacyCleanOutcome {
        finding_id: String::new(),
        succeeded: true,
        items_removed,
        bytes_reclaimed,
        preserved_whitelisted_cookies,
        skipped_reason: None,
        error: None,
    }
}

/// 构造统一格式的失败清理回执。
fn failed_outcome(finding_id: &str, reason: &str) -> PrivacyCleanOutcome {
    PrivacyCleanOutcome {
        finding_id: finding_id.to_string(),
        succeeded: false,
        items_removed: 0,
        bytes_reclaimed: 0,
        preserved_whitelisted_cookies: 0,
        skipped_reason: None,
        error: Some(reason.to_string()),
    }
}
