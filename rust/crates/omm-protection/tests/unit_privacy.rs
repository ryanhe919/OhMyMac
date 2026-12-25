//! 验证浏览器 SQLite 选择性清理、Safari 二进制 Cookie 重写、系统最近记录与 Wi-Fi 解析单元测试。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_domain::{
    BrowserKind, PrivacyCategory, cookie_host_matches_whitelist, normalize_cookie_domain,
};
use omm_protection::{
    PrivacyScanConfig, build_binary_cookies_bytes, build_wifi_findings, clean_privacy_traces,
    inspect_binary_cookies, parse_preferred_wireless_networks,
    parse_running_browsers_from_ps_output, parse_wifi_hardware_port, scan_privacy_traces,
};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

/// 创建合成 Chromium 历史、下载、搜索、自动填充与 Cookie 测试数据库。
fn seed_chromium_profile(profile_dir: &Path) -> TestResult {
    fs::create_dir_all(profile_dir.join("Network"))?;
    fs::create_dir_all(profile_dir.join("Cache"))?;
    fs::create_dir_all(profile_dir.join("Sessions"))?;
    fs::write(profile_dir.join("Cache/entry_01.bin"), vec![0xAAu8; 4_096])?;
    fs::write(profile_dir.join("Sessions/Session_1"), vec![0xBBu8; 2_048])?;

    let history = Connection::open(profile_dir.join("History"))?;
    history.execute_batch(
        "
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT);
        INSERT INTO urls VALUES (1, 'https://example.com'), (2, 'https://docs.rs');
        INSERT INTO visits VALUES (1, 1), (2, 2);
        INSERT INTO downloads VALUES (1, '/tmp/file.dmg');
        INSERT INTO keyword_search_terms VALUES (1, 1, 'ohmymac');
        ",
    )?;

    let cookies = Connection::open(profile_dir.join("Network/Cookies"))?;
    cookies.execute_batch(
        "
        CREATE TABLE cookies (host_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL);
        INSERT INTO cookies VALUES ('.github.com', 'sess', 'keep1');
        INSERT INTO cookies VALUES ('api.github.com', 'tok', 'keep2');
        INSERT INTO cookies VALUES ('ads.tracker.net', 'uid', 'drop1');
        ",
    )?;

    let web_data = Connection::open(profile_dir.join("Web Data"))?;
    web_data.execute_batch(
        "
        CREATE TABLE autofill (name TEXT, value TEXT);
        INSERT INTO autofill VALUES ('email', 'user@example.com');
        ",
    )?;
    Ok(())
}

/// 创建合成 Firefox 历史（含书签保护）、下载、表单与 Cookie 测试数据库。
fn seed_firefox_profile(profile_dir: &Path) -> TestResult {
    fs::create_dir_all(profile_dir.join("cache2"))?;
    fs::create_dir_all(profile_dir.join("sessionstore-backups"))?;
    fs::write(profile_dir.join("cache2/cached.dat"), vec![0xCCu8; 3_072])?;
    fs::write(
        profile_dir.join("sessionstore-backups/recovery.jsonlz4"),
        vec![0xDDu8; 1_024],
    )?;

    let places = Connection::open(profile_dir.join("places.sqlite"))?;
    places.execute_batch(
        "
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, foreign_count INTEGER NOT NULL);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER);
        INSERT INTO moz_places VALUES (1, 'https://bookmark.dev', 1);
        INSERT INTO moz_places VALUES (2, 'https://history-only.dev', 0);
        INSERT INTO moz_historyvisits VALUES (1, 1), (2, 2);
        INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI');
        INSERT INTO moz_annos VALUES (1, 2, 1);
        ",
    )?;

    let cookies = Connection::open(profile_dir.join("cookies.sqlite"))?;
    cookies.execute_batch(
        "
        CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT NOT NULL, name TEXT NOT NULL);
        INSERT INTO moz_cookies VALUES (1, '.google.com', 'SID');
        INSERT INTO moz_cookies VALUES (2, 'tracker.example', 'ADID');
        ",
    )?;

    let form = Connection::open(profile_dir.join("formhistory.sqlite"))?;
    form.execute_batch(
        "
        CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT);
        INSERT INTO moz_formhistory VALUES (1, 'searchbar-history', 'rust clippy');
        INSERT INTO moz_formhistory VALUES (2, 'username', 'alice');
        ",
    )?;
    Ok(())
}

/// 验证 Chromium 与 Firefox 隐私扫描、选择性清理、白名单保护与书签保留逻辑。
#[test]
fn chromium_and_firefox_scan_and_selective_cleanup_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let chrome_default = home.join("Library/Application Support/Google/Chrome/Default");
    let ff_profile = home.join("Library/Application Support/Firefox/Profiles/abc123.default");
    seed_chromium_profile(&chrome_default)?;
    seed_firefox_profile(&ff_profile)?;

    let config = PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new());
    let whitelist = vec!["github.com".to_string(), "google.com".to_string()];
    let cancel = AtomicBool::new(false);

    let report = scan_privacy_traces(&config, &whitelist, &cancel)?;
    assert!(!report.safari_fda_restricted);
    assert!(report.running_browsers.is_empty());

    let chrome_cookies = report
        .findings
        .iter()
        .find(|f| {
            f.browser == Some(BrowserKind::Chrome) && f.category == PrivacyCategory::BrowserCookies
        })
        .ok_or("missing Chrome cookies finding")?;
    assert_eq!(chrome_cookies.item_count, 3);
    assert_eq!(chrome_cookies.whitelisted_cookie_count, 2);

    let ff_cookies = report
        .findings
        .iter()
        .find(|f| {
            f.browser == Some(BrowserKind::Firefox) && f.category == PrivacyCategory::BrowserCookies
        })
        .ok_or("missing Firefox cookies finding")?;
    assert_eq!(ff_cookies.item_count, 2);
    assert_eq!(ff_cookies.whitelisted_cookie_count, 1);

    let all_ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
    let dry = clean_privacy_traces(
        &config,
        &report.findings,
        &all_ids,
        &whitelist,
        true,
        &cancel,
    )?;
    assert!(dry.dry_run);
    assert_eq!(dry.cleaned_count as usize, all_ids.len());
    assert!(chrome_default.join("Cache/entry_01.bin").exists());

    let cleaned = clean_privacy_traces(
        &config,
        &report.findings,
        &all_ids,
        &whitelist,
        false,
        &cancel,
    )?;
    assert!(!cleaned.dry_run);
    assert_eq!(cleaned.failed_count, 0);
    assert_eq!(cleaned.cleaned_count as usize, all_ids.len());
    assert!(!chrome_default.join("Cache/entry_01.bin").exists());
    assert!(!ff_profile.join("cache2/cached.dat").exists());

    let places = Connection::open(ff_profile.join("places.sqlite"))?;
    let bookmark_rows: i64 = places.query_row(
        "SELECT COUNT(*) FROM moz_places WHERE foreign_count > 0",
        [],
        |r| r.get(0),
    )?;
    let history_only_rows: i64 = places.query_row(
        "SELECT COUNT(*) FROM moz_places WHERE foreign_count = 0",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(bookmark_rows, 1);
    assert_eq!(history_only_rows, 0);

    let chrome_conn = Connection::open(chrome_default.join("Network/Cookies"))?;
    let remaining_chrome: i64 =
        chrome_conn.query_row("SELECT COUNT(*) FROM cookies", [], |r| r.get(0))?;
    assert_eq!(remaining_chrome, 2);

    let ff_conn = Connection::open(ff_profile.join("cookies.sqlite"))?;
    let remaining_ff: i64 =
        ff_conn.query_row("SELECT COUNT(*) FROM moz_cookies", [], |r| r.get(0))?;
    assert_eq!(remaining_ff, 1);
    Ok(())
}

/// 验证 Safari 二进制 Cookie 容器的选择性白名单重写以及畸形格式下的安全跳过保护。
#[test]
fn safari_binary_cookies_selective_rewrite_and_fallback_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let safari_dir = home.join("Library/Safari");
    let cookie_dir = home.join("Library/Cookies");
    fs::create_dir_all(&safari_dir)?;
    fs::create_dir_all(&cookie_dir)?;

    let binary_path = cookie_dir.join("Cookies.binarycookies");
    let payload = build_binary_cookies_bytes(&[
        (".github.com", "user_session", "keep"),
        ("ad.doubleclick.net", "track", "drop"),
        ("evil-github.com", "spoof", "drop"),
    ]);
    fs::write(&binary_path, payload)?;

    let mut dl_dict = plist::Dictionary::new();
    dl_dict.insert(
        "DownloadHistory".to_string(),
        plist::Value::Array(vec![plist::Value::String("a.dmg".to_string())]),
    );
    plist::Value::Dictionary(dl_dict).to_file_binary(safari_dir.join("Downloads.plist"))?;

    let config = PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new());
    let whitelist = vec!["github.com".to_string()];
    let cancel = AtomicBool::new(false);

    let report = scan_privacy_traces(&config, &whitelist, &cancel)?;
    let cookie_finding = report
        .findings
        .iter()
        .find(|f| {
            f.browser == Some(BrowserKind::Safari) && f.category == PrivacyCategory::BrowserCookies
        })
        .ok_or("missing Safari cookies finding")?;
    assert_eq!(cookie_finding.item_count, 3);
    assert_eq!(cookie_finding.whitelisted_cookie_count, 1);

    let ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
    let clean = clean_privacy_traces(&config, &report.findings, &ids, &whitelist, false, &cancel)?;
    assert_eq!(clean.failed_count, 0);
    let cookie_outcome = clean
        .outcomes
        .iter()
        .find(|o| o.finding_id == cookie_finding.id)
        .ok_or("missing Safari cookie outcome")?;
    assert!(cookie_outcome.succeeded);
    assert_eq!(cookie_outcome.items_removed, 2);
    assert_eq!(cookie_outcome.preserved_whitelisted_cookies, 1);

    let after_stats = inspect_binary_cookies(&binary_path, &whitelist)?
        .ok_or("rewritten binarycookies should remain valid")?;
    assert_eq!(after_stats.total_count, 1);
    assert_eq!(after_stats.whitelisted_count, 1);

    let corrupt_bytes = b"not-a-valid-binarycookies-file";
    fs::write(&binary_path, corrupt_bytes)?;
    let report_corrupt = scan_privacy_traces(&config, &whitelist, &cancel)?;
    let corrupt_finding = report_corrupt
        .findings
        .iter()
        .find(|f| {
            f.browser == Some(BrowserKind::Safari) && f.category == PrivacyCategory::BrowserCookies
        })
        .ok_or("missing corrupt Safari cookies finding")?;
    let skipped = clean_privacy_traces(
        &config,
        &report_corrupt.findings,
        std::slice::from_ref(&corrupt_finding.id),
        &whitelist,
        false,
        &cancel,
    )?;
    assert_eq!(skipped.skipped_count, 1);
    assert_eq!(skipped.cleaned_count, 0);
    assert_eq!(fs::read(&binary_path)?, corrupt_bytes);
    Ok(())
}

/// 验证系统 `.sfl3` 最近文件列表与访达 `com.apple.finder.plist` 的选择性清理。
#[test]
fn recent_items_sfl3_and_finder_plist_cleanup_preserves_other_keys() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let sfl_dir = home.join("Library/Application Support/com.apple.sharedfilelist");
    let prefs_dir = home.join("Library/Preferences");
    fs::create_dir_all(&sfl_dir)?;
    fs::create_dir_all(&prefs_dir)?;

    let sfl_file = sfl_dir.join("com.apple.LSSharedFileList.RecentDocuments.sfl3");
    fs::write(&sfl_file, vec![0x55u8; 1_024])?;

    let finder_plist = prefs_dir.join("com.apple.finder.plist");
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "FXRecentFolders".to_string(),
        plist::Value::Array(vec![
            plist::Value::String("/tmp/a".to_string()),
            plist::Value::String("/tmp/b".to_string()),
        ]),
    );
    dict.insert(
        "GoToFieldHistory".to_string(),
        plist::Value::Array(vec![plist::Value::String("/Users/demo".to_string())]),
    );
    dict.insert("ShowStatusBar".to_string(), plist::Value::Boolean(true));
    plist::Value::Dictionary(dict).to_file_binary(&finder_plist)?;

    let config = PrivacyScanConfig::for_sandbox(home, HashSet::new());
    let cancel = AtomicBool::new(false);
    let report = scan_privacy_traces(&config, &[], &cancel)?;
    assert_eq!(report.findings.len(), 2);

    let ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
    let cleaned = clean_privacy_traces(&config, &report.findings, &ids, &[], false, &cancel)?;
    assert_eq!(cleaned.cleaned_count, 2);
    assert_eq!(cleaned.failed_count, 0);
    assert!(!sfl_file.exists());

    let parsed = plist::Value::from_file(&finder_plist)?;
    let out_dict = parsed
        .as_dictionary()
        .ok_or("finder plist should remain dictionary")?;
    assert_eq!(
        out_dict
            .get("ShowStatusBar")
            .and_then(plist::Value::as_boolean),
        Some(true)
    );
    assert_eq!(
        out_dict
            .get("FXRecentFolders")
            .and_then(plist::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        out_dict
            .get("GoToFieldHistory")
            .and_then(plist::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    Ok(())
}

/// 验证 `networksetup` Wi-Fi 接口解析、历史 SSID 解析、域名边界与进程解析函数。
#[test]
fn wifi_parsers_domain_rules_and_ps_parser_work() -> TestResult {
    let hw_output = "\
Hardware Port: Ethernet Adapter (en4)
Device: en4
Ethernet Address: 00:11:22:33:44:55

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff
";
    let iface = parse_wifi_hardware_port(hw_output).ok_or("expected en0")?;
    assert_eq!(iface, "en0");

    let wifi_output = "\
Preferred networks on en0:
\tOffice-5G
\tCoffee Shop Guest
\tOffice-5G
";
    let ssids = parse_preferred_wireless_networks(wifi_output);
    assert_eq!(
        ssids,
        vec!["Office-5G".to_string(), "Coffee Shop Guest".to_string()]
    );
    let findings = build_wifi_findings(&iface, &ssids);
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f.is_selectable));

    assert_eq!(normalize_cookie_domain(".Example.ORG")?, "example.org");
    assert!(cookie_host_matches_whitelist(
        "sub.example.org",
        &["example.org".to_string()]
    ));
    assert!(!cookie_host_matches_whitelist(
        "bad-example.org",
        &["example.org".to_string()]
    ));

    let ps = "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser\n";
    let running = parse_running_browsers_from_ps_output(ps);
    assert!(running.contains(&BrowserKind::Brave));
    assert_eq!(running.len(), 1);
    Ok(())
}
