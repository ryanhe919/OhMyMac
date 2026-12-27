//! 实现浏览器隐私条目的逐项失败闭环运行态复核、dry-run 路径与实时白名单校验及各引擎清理执行。

use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{BrowserKind, DomainError, PrivacyCategory, PrivacyCleanOutcome, PrivacyFinding};

use crate::PrivacyScanConfig;
use crate::browser_privacy::{CHROMIUM_LAYOUTS, RUNNING_BROWSER_SKIP_REASON};
use crate::browser_sqlite::{
    CookieTableKind, SqliteTraceKind, clean_sqlite_cookies, clean_sqlite_trace,
    inspect_sqlite_cookies,
};
use crate::path_safety::{
    atomic_replace_with_backup, ensure_safe_directory, ensure_safe_regular_file,
    remove_safe_target, validate_sqlite_sidecars_no_symlink,
};
use crate::safari_cookies::{clean_binary_cookies, inspect_binary_cookies};

pub const PROCESS_GUARD_UNAVAILABLE_SKIP_REASON: &str =
    // 无法确认浏览器是否运行时执行失败闭环跳过的说明文案
    "Unable to verify whether browser is running; skipped to prevent profile corruption";

/// 执行单条浏览器隐私条目的清理或预演；每次操作前均失败闭环复核运行态、全链路径安全与实时白名单。
pub fn clean_browser_finding(
    config: &PrivacyScanConfig,
    finding: &PrivacyFinding,
    cookie_whitelist: &[String],
    dry_run: bool,
) -> PrivacyCleanOutcome {
    let Some(browser) = finding.browser else {
        return failed_outcome(&finding.id, "finding is missing browser metadata");
    };
    if let Some(skip_outcome) = check_browser_running_guard(config, browser, finding) {
        return skip_outcome;
    }
    let Some(raw_path) = finding.target_path.as_deref() else {
        return failed_outcome(&finding.id, "finding has no target file path");
    };
    let target = Path::new(raw_path);
    let expected_root = expected_browser_root(&config.home_dir, browser, finding.category, target);

    if dry_run {
        return evaluate_browser_dry_run(
            &config.home_dir,
            &expected_root,
            browser,
            finding,
            target,
            cookie_whitelist,
        );
    }

    if let Some(skip_outcome) = check_browser_running_guard(config, browser, finding) {
        return skip_outcome;
    }

    match execute_browser_clean(
        config,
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
        Err(DomainError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            PrivacyCleanOutcome {
                finding_id: finding.id.clone(),
                succeeded: true,
                items_removed: 0,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            }
        }
        Err(err) => failed_outcome(&finding.id, &err.to_string()),
    }
}

/// 以失败闭环语义实时校验目标浏览器是否处于运行态；进程查询失败或运行中均立即返回跳过回执。
fn check_browser_running_guard(
    config: &PrivacyScanConfig,
    browser: BrowserKind,
    finding: &PrivacyFinding,
) -> Option<PrivacyCleanOutcome> {
    match config.resolve_running_browsers_strict() {
        Ok(running_now) if running_now.contains(&browser) => Some(PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: false,
            items_removed: 0,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: finding.whitelisted_cookie_count,
            skipped_reason: Some(RUNNING_BROWSER_SKIP_REASON.to_string()),
            error: None,
        }),
        Ok(_) => None,
        Err(_) => Some(PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: false,
            items_removed: 0,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: finding.whitelisted_cookie_count,
            skipped_reason: Some(PROCESS_GUARD_UNAVAILABLE_SKIP_REASON.to_string()),
            error: None,
        }),
    }
}

/// 在 `dry_run` 预演模式下严格校验路径边界与符号链接，并按当前实时白名单重新统计受保护 Cookie 数量。
fn evaluate_browser_dry_run(
    home_dir: &Path,
    expected_root: &Path,
    browser: BrowserKind,
    finding: &PrivacyFinding,
    target: &Path,
    cookie_whitelist: &[String],
) -> PrivacyCleanOutcome {
    let canonical = match validate_browser_target_for_dry_run(
        home_dir,
        expected_root,
        finding.category,
        target,
    ) {
        Ok(path) => path,
        Err(DomainError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return PrivacyCleanOutcome {
                finding_id: finding.id.clone(),
                succeeded: true,
                items_removed: 0,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            };
        }
        Err(err) => return failed_outcome(&finding.id, &err.to_string()),
    };

    if finding.category == PrivacyCategory::BrowserCookies {
        let (total, preserved) =
            match inspect_live_cookie_stats(browser, &canonical, cookie_whitelist) {
                Ok(pair) => pair,
                Err(err) => return failed_outcome(&finding.id, &err.to_string()),
            };
        return PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: true,
            items_removed: total.saturating_sub(preserved),
            bytes_reclaimed: finding.size_bytes,
            preserved_whitelisted_cookies: preserved,
            skipped_reason: None,
            error: None,
        };
    }

    PrivacyCleanOutcome {
        finding_id: finding.id.clone(),
        succeeded: true,
        items_removed: finding.item_count,
        bytes_reclaimed: finding.size_bytes,
        preserved_whitelisted_cookies: 0,
        skipped_reason: None,
        error: None,
    }
}

/// 按目标文件或目录形态校验预演目标的全链路径合法性与 SQLite 附带文件安全边界。
fn validate_browser_target_for_dry_run(
    home_dir: &Path,
    expected_root: &Path,
    category: PrivacyCategory,
    target: &Path,
) -> Result<PathBuf, DomainError> {
    let meta = fs::symlink_metadata(target).map_err(|source| DomainError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    if meta.is_dir() {
        return ensure_safe_directory(home_dir, expected_root, target);
    }
    let canonical = ensure_safe_regular_file(home_dir, expected_root, target)?;
    if !matches!(
        category,
        PrivacyCategory::BrowserCache | PrivacyCategory::BrowserSession
    ) {
        validate_sqlite_sidecars_no_symlink(&canonical)?;
    }
    Ok(canonical)
}

/// 针对 `dry_run` 预演实时读取最新 Cookie 数据库或 binarycookies 并对照当前白名单计算保留条数。
fn inspect_live_cookie_stats(
    browser: BrowserKind,
    canonical: &Path,
    cookie_whitelist: &[String],
) -> Result<(u64, u64), DomainError> {
    match browser {
        BrowserKind::Safari => match inspect_binary_cookies(canonical, cookie_whitelist)? {
            Some(stats) => Ok((stats.total_count, stats.whitelisted_count)),
            None => Ok((0, 0)),
        },
        BrowserKind::Firefox => {
            let stats = inspect_sqlite_cookies(
                canonical,
                CookieTableKind::Firefox,
                cookie_whitelist,
                false,
            )?;
            Ok((stats.total_count, stats.whitelisted_count))
        }
        _ => {
            let stats = inspect_sqlite_cookies(
                canonical,
                CookieTableKind::Chromium,
                cookie_whitelist,
                false,
            )?;
            Ok((stats.total_count, stats.whitelisted_count))
        }
    }
}

/// 根据浏览器类型与隐私类别分派具体的数据库选择性清理或安全目录移除动作。
fn execute_browser_clean(
    config: &PrivacyScanConfig,
    browser: BrowserKind,
    category: PrivacyCategory,
    target: &Path,
    expected_root: &Path,
    cookie_whitelist: &[String],
) -> Result<PrivacyCleanOutcome, DomainError> {
    if category == PrivacyCategory::BrowserCookies {
        return clean_browser_cookies(
            &config.home_dir,
            browser,
            target,
            expected_root,
            cookie_whitelist,
        );
    }
    if category == PrivacyCategory::BrowserCache || category == PrivacyCategory::BrowserSession {
        let (items, bytes) = remove_safe_target(&config.home_dir, expected_root, target)?;
        return Ok(succeeded_outcome(items, bytes, 0));
    }
    if browser == BrowserKind::Safari && category == PrivacyCategory::BrowserDownloads {
        let (items, bytes) = clean_safari_downloads_plist(&config.home_dir, expected_root, target)?;
        return Ok(succeeded_outcome(items, bytes, 0));
    }
    let kind = resolve_sqlite_trace_kind(browser, category)?;
    let stats = clean_sqlite_trace(&config.home_dir, expected_root, target, kind)?;
    Ok(succeeded_outcome(
        stats.items_removed,
        stats.bytes_reclaimed,
        0,
    ))
}

/// 分派不同浏览器引擎的带白名单 Cookie 选择性清理实现。
fn clean_browser_cookies(
    home_dir: &Path,
    browser: BrowserKind,
    target: &Path,
    expected_root: &Path,
    cookie_whitelist: &[String],
) -> Result<PrivacyCleanOutcome, DomainError> {
    match browser {
        BrowserKind::Safari => {
            let outcome = clean_binary_cookies(home_dir, expected_root, target, cookie_whitelist)?;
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
                home_dir,
                expected_root,
                target,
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
                home_dir,
                expected_root,
                target,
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

/// 清空 Safari `Downloads.plist` 中的下载历史数组并通过共享 0700/0600 原子替换落盘。
fn clean_safari_downloads_plist(
    home_dir: &Path,
    expected_root: &Path,
    plist_path: &Path,
) -> Result<(u64, u64), DomainError> {
    let canonical = ensure_safe_regular_file(home_dir, expected_root, plist_path)?;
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
    let mut encoded = Vec::new();
    value
        .to_writer_binary(&mut encoded)
        .map_err(|err| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to serialize Safari Downloads.plist: {err}"),
        })?;
    let reclaimed = atomic_replace_with_backup(home_dir, expected_root, &canonical, &encoded)?;
    Ok((removed, reclaimed))
}

/// 解析清理某浏览器目标文件时应约束的合法根目录范围（含现代沙盒 Safari 缓存目录）。
fn expected_browser_root(
    home_dir: &Path,
    browser: BrowserKind,
    category: PrivacyCategory,
    target: &Path,
) -> PathBuf {
    match browser {
        BrowserKind::Safari => {
            let safari_container = home_dir.join("Library/Containers/com.apple.Safari");
            if category == PrivacyCategory::BrowserCache {
                if target.starts_with(&safari_container) {
                    safari_container
                } else {
                    home_dir.join("Library/Caches")
                }
            } else if category == PrivacyCategory::BrowserCookies {
                if target.starts_with(&safari_container) {
                    safari_container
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
