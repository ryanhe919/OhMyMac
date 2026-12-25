//! 验证运行中浏览器零写入硬保护、Cookie 白名单严格排除边界、Safari 无 FDA 优雅降级与注入拦截安全测试。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_domain::{BrowserKind, PrivacyCategory, PrivacyFinding};
use omm_protection::{
    PrivacyScanConfig, RUNNING_BROWSER_SKIP_REASON, clean_privacy_traces, scan_privacy_traces,
    validate_wifi_interface, validate_wifi_ssid,
};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

/// 安全测试 1：验证运行中的 Chrome 与 Firefox 数据库在清理前后逐字节完全一致且被安全跳过。
#[test]
fn security_running_browsers_are_never_mutated_byte_for_byte() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let chrome_dir = home.join("Library/Application Support/Google/Chrome/Default");
    let ff_dir = home.join("Library/Application Support/Firefox/Profiles/live.default");
    fs::create_dir_all(&chrome_dir)?;
    fs::create_dir_all(&ff_dir)?;

    let chrome_cookies = chrome_dir.join("Cookies");
    let conn = Connection::open(&chrome_cookies)?;
    conn.execute_batch(
        "
        CREATE TABLE cookies (host_key TEXT NOT NULL, name TEXT NOT NULL);
        INSERT INTO cookies VALUES ('tracker.ad', 't1'), ('.github.com', 'g1');
        ",
    )?;
    drop(conn);

    let ff_cookies = ff_dir.join("cookies.sqlite");
    let ff_conn = Connection::open(&ff_cookies)?;
    ff_conn.execute_batch(
        "
        CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT NOT NULL, name TEXT NOT NULL);
        INSERT INTO moz_cookies VALUES (1, 'tracker.ad', 't2'), (2, '.google.com', 'g2');
        ",
    )?;
    drop(ff_conn);

    let chrome_before = fs::read(&chrome_cookies)?;
    let ff_before = fs::read(&ff_cookies)?;

    let scan_config = PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new());
    let cancel = AtomicBool::new(false);
    let scan_report = scan_privacy_traces(&scan_config, &[], &cancel)?;
    let ids: Vec<String> = scan_report.findings.iter().map(|f| f.id.clone()).collect();
    assert_eq!(ids.len(), 2);

    let running_set = HashSet::from([BrowserKind::Chrome, BrowserKind::Firefox]);
    let clean_config = PrivacyScanConfig::for_sandbox(home, running_set);
    let clean_report = clean_privacy_traces(
        &clean_config,
        &scan_report.findings,
        &ids,
        &[],
        false,
        &cancel,
    )?;

    assert_eq!(clean_report.cleaned_count, 0);
    assert_eq!(clean_report.skipped_count, 2);
    assert_eq!(clean_report.failed_count, 0);
    for outcome in &clean_report.outcomes {
        assert!(!outcome.succeeded);
        assert_eq!(
            outcome.skipped_reason.as_deref(),
            Some(RUNNING_BROWSER_SKIP_REASON)
        );
    }

    assert_eq!(fs::read(&chrome_cookies)?, chrome_before);
    assert_eq!(fs::read(&ff_cookies)?, ff_before);
    Ok(())
}

/// 安全测试 2：验证白名单精确保留授权域名与合法子域名，同时彻底清除非白名单与后缀伪装域名。
#[test]
fn security_cookie_whitelist_strict_exclusion_and_boundary_enforcement() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let chrome_dir = home.join("Library/Application Support/Google/Chrome/Default");
    let ff_dir = home.join("Library/Application Support/Firefox/Profiles/strict.default");
    fs::create_dir_all(&chrome_dir)?;
    fs::create_dir_all(&ff_dir)?;

    let chrome_db = chrome_dir.join("Cookies");
    let c_conn = Connection::open(&chrome_db)?;
    c_conn.execute_batch(
        "
        CREATE TABLE cookies (host_key TEXT NOT NULL, name TEXT NOT NULL);
        INSERT INTO cookies VALUES ('github.com', 'gh_root');
        INSERT INTO cookies VALUES ('.google.com', 'g_dot');
        INSERT INTO cookies VALUES ('mail.google.com', 'g_sub');
        INSERT INTO cookies VALUES ('tracker.ad', 'ad_drop');
        INSERT INTO cookies VALUES ('evil-github.com', 'spoof_drop');
        ",
    )?;
    drop(c_conn);

    let ff_db = ff_dir.join("cookies.sqlite");
    let f_conn = Connection::open(&ff_db)?;
    f_conn.execute_batch(
        "
        CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT NOT NULL, name TEXT NOT NULL);
        INSERT INTO moz_cookies VALUES (1, 'github.com', 'gh_root');
        INSERT INTO moz_cookies VALUES (2, '.google.com', 'g_dot');
        INSERT INTO moz_cookies VALUES (3, 'mail.google.com', 'g_sub');
        INSERT INTO moz_cookies VALUES (4, 'tracker.ad', 'ad_drop');
        INSERT INTO moz_cookies VALUES (5, 'evil-github.com', 'spoof_drop');
        ",
    )?;
    drop(f_conn);

    let whitelist = vec!["github.com".to_string(), "google.com".to_string()];
    let config = PrivacyScanConfig::for_sandbox(home, HashSet::new());
    let cancel = AtomicBool::new(false);

    let report = scan_privacy_traces(&config, &whitelist, &cancel)?;
    let ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
    assert_eq!(ids.len(), 2);
    for finding in &report.findings {
        assert_eq!(finding.item_count, 5);
        assert_eq!(finding.whitelisted_cookie_count, 3);
    }

    let cleaned =
        clean_privacy_traces(&config, &report.findings, &ids, &whitelist, false, &cancel)?;
    assert_eq!(cleaned.cleaned_count, 2);
    assert_eq!(cleaned.failed_count, 0);
    for outcome in &cleaned.outcomes {
        assert_eq!(outcome.items_removed, 2);
        assert_eq!(outcome.preserved_whitelisted_cookies, 3);
    }

    let chrome_hosts = collect_hosts(&chrome_db, "SELECT host_key FROM cookies ORDER BY host_key")?;
    let ff_hosts = collect_hosts(&ff_db, "SELECT host FROM moz_cookies ORDER BY host")?;
    let expected = vec![
        ".google.com".to_string(),
        "github.com".to_string(),
        "mail.google.com".to_string(),
    ];
    assert_eq!(chrome_hosts, expected);
    assert_eq!(ff_hosts, expected);
    Ok(())
}

/// 安全测试 3：验证 Safari 受保护目录无读取权限（chmod 000）时优雅降级且不中断其余浏览器扫描。
#[test]
fn security_safari_chmod_000_degrades_gracefully_without_aborting_other_browsers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let safari_dir = home.join("Library/Safari");
    let chrome_dir = home.join("Library/Application Support/Google/Chrome/Default");
    fs::create_dir_all(&safari_dir)?;
    fs::create_dir_all(&chrome_dir)?;

    let chrome_history = chrome_dir.join("History");
    let conn = Connection::open(&chrome_history)?;
    conn.execute_batch(
        "
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
        INSERT INTO urls VALUES (1, 'https://example.org');
        ",
    )?;
    drop(conn);

    fs::set_permissions(&safari_dir, fs::Permissions::from_mode(0o000))?;
    let config = PrivacyScanConfig::for_sandbox(home, HashSet::new());
    let cancel = AtomicBool::new(false);
    let scan_result = scan_privacy_traces(&config, &[], &cancel);
    let _ = fs::set_permissions(&safari_dir, fs::Permissions::from_mode(0o700));

    let report = scan_result?;
    assert!(report.safari_fda_restricted);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("Full Disk Access"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.browser == Some(BrowserKind::Chrome))
    );
    Ok(())
}

/// 安全测试 4：验证 `.sfl3` 符号链接逃逸与 Wi-Fi 接口及 SSID 命令参数注入均被严格拦截。
#[test]
fn security_symlink_escape_and_wifi_flag_injection_are_strictly_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let sfl_dir = home.join("Library/Application Support/com.apple.sharedfilelist");
    fs::create_dir_all(&sfl_dir)?;

    let evil_sfl = sfl_dir.join("com.apple.LSSharedFileList.RecentDocuments.sfl3");
    symlink(Path::new("/etc/hosts"), &evil_sfl)?;

    let config = PrivacyScanConfig::for_sandbox(home, HashSet::new());
    let cancel = AtomicBool::new(false);
    let report = scan_privacy_traces(&config, &[], &cancel)?;
    assert!(report.findings.is_empty());
    assert!(report.warnings.iter().any(|w| w.contains("symlink")));

    let forged_symlink_finding = PrivacyFinding {
        id: "privacy:recent:sfl:forged".to_string(),
        category: PrivacyCategory::SystemRecentItems,
        browser: None,
        profile_name: None,
        title: "Forged Symlink".to_string(),
        subtitle: evil_sfl.to_string_lossy().to_string(),
        target_path: Some(evil_sfl.to_string_lossy().to_string()),
        ssid: None,
        wifi_interface: None,
        size_bytes: 128,
        item_count: 1,
        browser_running: false,
        requires_fda: false,
        whitelisted_cookie_count: 0,
        is_selectable: true,
    };
    let forged_wifi_flag = PrivacyFinding {
        id: "privacy:wifi:flag".to_string(),
        category: PrivacyCategory::WifiHistory,
        browser: None,
        profile_name: None,
        title: "-rf".to_string(),
        subtitle: "en0".to_string(),
        target_path: None,
        ssid: Some("-rf".to_string()),
        wifi_interface: Some("en0".to_string()),
        size_bytes: 0,
        item_count: 1,
        browser_running: false,
        requires_fda: false,
        whitelisted_cookie_count: 0,
        is_selectable: false,
    };
    let forged_wifi_cmd = PrivacyFinding {
        id: "privacy:wifi:cmd".to_string(),
        category: PrivacyCategory::WifiHistory,
        browser: None,
        profile_name: None,
        title: "; touch /tmp/x".to_string(),
        subtitle: "en0".to_string(),
        target_path: None,
        ssid: Some("; touch /tmp/x".to_string()),
        wifi_interface: Some("en0".to_string()),
        size_bytes: 0,
        item_count: 1,
        browser_running: false,
        requires_fda: false,
        whitelisted_cookie_count: 0,
        is_selectable: false,
    };

    let forged_list = vec![forged_symlink_finding, forged_wifi_flag, forged_wifi_cmd];
    let forged_ids: Vec<String> = forged_list.iter().map(|f| f.id.clone()).collect();
    let res = clean_privacy_traces(&config, &forged_list, &forged_ids, &[], false, &cancel)?;
    assert_eq!(res.cleaned_count, 0);
    assert_eq!(res.failed_count, 3);
    assert!(Path::new("/etc/hosts").exists());
    assert!(!Path::new("/tmp/x").exists());

    assert!(validate_wifi_interface("en0").is_ok());
    assert!(validate_wifi_interface("en12").is_ok());
    assert!(validate_wifi_interface("-en0").is_err());
    assert!(validate_wifi_interface("en0;id").is_err());
    assert!(validate_wifi_interface("eth0").is_err());
    assert!(validate_wifi_ssid("-rf").is_err());
    assert!(validate_wifi_ssid("; touch /tmp/x").is_err());
    assert!(validate_wifi_ssid("bad\0ssid").is_err());
    assert!(validate_wifi_ssid("line\nbreak").is_err());
    assert!(validate_wifi_ssid("Office 5G").is_ok());
    Ok(())
}

/// 从指定 SQLite 数据库读取剩余 Cookie 主机列表用于断言核对。
fn collect_hosts(db_path: &Path, sql: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}
