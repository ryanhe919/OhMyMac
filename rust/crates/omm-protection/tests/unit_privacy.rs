//! 验证浏览器 SQLite 选择性清理、Safari 校验和与 0600 重写、系统最近记录、Wi-Fi 与无冲突 ID 单元测试。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_domain::{
    BrowserKind, PrivacyCategory, cookie_host_matches_whitelist, normalize_cookie_domain,
};
use omm_protection::{
    PrivacyScanConfig, build_binary_cookies_bytes, build_wifi_findings, clean_privacy_traces,
    inspect_binary_cookies, parse_preferred_wireless_networks,
    parse_running_browsers_from_ps_output, parse_wifi_hardware_port, scan_privacy_traces,
    validate_wifi_ssid, verify_binary_cookies_checksum,
};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

/// 创建合成 Chromium 历史（含聚类）、下载、搜索、自动填充 PII 表与 Cookie 测试数据库。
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
        CREATE TABLE clusters (cluster_id INTEGER PRIMARY KEY);
        CREATE TABLE clusters_and_visits (cluster_id INTEGER, visit_id INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT);
        INSERT INTO urls VALUES (1, 'https://example.com'), (2, 'https://docs.rs');
        INSERT INTO visits VALUES (1, 1), (2, 2);
        INSERT INTO clusters VALUES (1);
        INSERT INTO clusters_and_visits VALUES (1, 1);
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
        CREATE TABLE autofill_profile_emails (guid TEXT, email TEXT);
        CREATE TABLE autofill_profile_phones (guid TEXT, number TEXT);
        CREATE TABLE local_addresses_type_tokens (guid TEXT, value TEXT);
        CREATE TABLE contact_info (guid TEXT);
        CREATE TABLE contact_info_type_tokens (guid TEXT, value TEXT);
        INSERT INTO autofill VALUES ('email', 'user@example.com');
        INSERT INTO autofill_profile_emails VALUES ('g1', 'user@example.com');
        INSERT INTO autofill_profile_phones VALUES ('g1', '555-0100');
        INSERT INTO local_addresses_type_tokens VALUES ('g1', 'Main St');
        INSERT INTO contact_info VALUES ('g2');
        INSERT INTO contact_info_type_tokens VALUES ('g2', 'Alice');
        ",
    )?;
    Ok(())
}

/// 创建合成 Firefox 历史（含书签保护与访问计数重置）、下载、表单、Cookie 与主会话文件。
fn seed_firefox_profile(profile_dir: &Path) -> TestResult {
    fs::create_dir_all(profile_dir.join("cache2"))?;
    fs::create_dir_all(profile_dir.join("sessionstore-backups"))?;
    fs::write(profile_dir.join("cache2/cached.dat"), vec![0xCCu8; 3_072])?;
    fs::write(
        profile_dir.join("sessionstore.jsonlz4"),
        vec![0xEEu8; 1_536],
    )?;
    fs::write(
        profile_dir.join("sessionstore-backups/recovery.jsonlz4"),
        vec![0xDDu8; 1_024],
    )?;

    let places = Connection::open(profile_dir.join("places.sqlite"))?;
    places.execute_batch(
        "
        CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY,
            url TEXT,
            foreign_count INTEGER NOT NULL,
            visit_count INTEGER NOT NULL DEFAULT 0,
            last_visit_date INTEGER
        );
        CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, fk INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER);
        INSERT INTO moz_places VALUES (1, 'https://bookmark.dev', 1, 12, 1730000000);
        INSERT INTO moz_places VALUES (2, 'https://history-only.dev', 0, 3, 1730000001);
        INSERT INTO moz_bookmarks VALUES (10, 1);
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

/// 验证 Chromium/Firefox 全面 PII 表清理、书签保护与计数清零、主会话清理及无冲突配置 ID。
#[test]
fn chromium_and_firefox_scan_and_selective_cleanup_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let chrome_default = home.join("Library/Application Support/Google/Chrome/Default");
    let ff_dot = home.join("Library/Application Support/Firefox/Profiles/abc.default");
    let ff_under = home.join("Library/Application Support/Firefox/Profiles/abc_default");
    seed_chromium_profile(&chrome_default)?;
    seed_firefox_profile(&ff_dot)?;
    seed_firefox_profile(&ff_under)?;

    let config = PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new());
    let whitelist = vec!["github.com".to_string(), "google.com".to_string()];
    let cancel = AtomicBool::new(false);

    let report = scan_privacy_traces(&config, &whitelist, &cancel)?;
    let unique_ids: HashSet<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(unique_ids.len(), report.findings.len());

    let primary_session = report.findings.iter().find(|f| {
        f.target_path
            .as_deref()
            .is_some_and(|p| p.ends_with("sessionstore.jsonlz4"))
    });
    assert!(primary_session.is_some());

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
    assert!(ff_dot.join("sessionstore.jsonlz4").exists());

    let cleaned = clean_privacy_traces(
        &config,
        &report.findings,
        &all_ids,
        &whitelist,
        false,
        &cancel,
    )?;
    assert_eq!(cleaned.failed_count, 0);
    assert_eq!(cleaned.cleaned_count as usize, all_ids.len());
    assert!(!ff_dot.join("sessionstore.jsonlz4").exists());

    let web_data = Connection::open(chrome_default.join("Web Data"))?;
    for table in [
        "autofill",
        "autofill_profile_emails",
        "autofill_profile_phones",
        "local_addresses_type_tokens",
        "contact_info",
        "contact_info_type_tokens",
    ] {
        let count: i64 =
            web_data.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
        assert_eq!(count, 0);
    }

    let history = Connection::open(chrome_default.join("History"))?;
    let cluster_count: i64 =
        history.query_row("SELECT COUNT(*) FROM clusters", [], |r| r.get(0))?;
    assert_eq!(cluster_count, 0);

    let places = Connection::open(ff_dot.join("places.sqlite"))?;
    let (bookmark_visits, last_visit): (i64, Option<i64>) = places.query_row(
        "SELECT visit_count, last_visit_date FROM moz_places WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(bookmark_visits, 0);
    assert_eq!(last_visit, None);
    let history_only_rows: i64 =
        places.query_row("SELECT COUNT(*) FROM moz_places WHERE id = 2", [], |r| {
            r.get(0)
        })?;
    assert_eq!(history_only_rows, 0);

    let chrome_conn = Connection::open(chrome_default.join("Network/Cookies"))?;
    let remaining_chrome: i64 =
        chrome_conn.query_row("SELECT COUNT(*) FROM cookies", [], |r| r.get(0))?;
    assert_eq!(remaining_chrome, 2);
    Ok(())
}

/// 验证 Safari 二进制 Cookie 校验和重算、0600 权限、现代沙盒缓存扫描、清空后零幽灵条目与畸形跳过。
#[test]
fn safari_binary_cookies_checksum_mode_cache_and_fallback_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let safari_dir = home.join("Library/Safari");
    let cookie_dir = home.join("Library/Cookies");
    let sandbox_cache =
        home.join("Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari");
    fs::create_dir_all(&safari_dir)?;
    fs::create_dir_all(&cookie_dir)?;
    fs::create_dir_all(&sandbox_cache)?;
    fs::write(sandbox_cache.join("cache_blob.bin"), vec![0x77u8; 4_096])?;

    let binary_path = cookie_dir.join("Cookies.binarycookies");
    let payload = build_binary_cookies_bytes(&[
        (".github.com", "user_session", "keep"),
        ("ad.doubleclick.net", "track", "drop"),
        ("evil-github.com", "spoof", "drop"),
    ]);
    assert!(verify_binary_cookies_checksum(&payload).is_some());
    fs::write(&binary_path, payload)?;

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
    let cache_finding = report
        .findings
        .iter()
        .find(|f| {
            f.browser == Some(BrowserKind::Safari) && f.category == PrivacyCategory::BrowserCache
        })
        .ok_or("missing sandboxed Safari cache finding")?;

    let ids = vec![cookie_finding.id.clone(), cache_finding.id.clone()];
    let clean = clean_privacy_traces(&config, &report.findings, &ids, &whitelist, false, &cancel)?;
    assert_eq!(clean.failed_count, 0);
    assert!(!sandbox_cache.join("cache_blob.bin").exists());

    let rewritten_bytes = fs::read(&binary_path)?;
    assert!(verify_binary_cookies_checksum(&rewritten_bytes).is_some());
    let mode = fs::metadata(&binary_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let after_stats = inspect_binary_cookies(&binary_path, &whitelist)?
        .ok_or("rewritten binarycookies should remain valid")?;
    assert_eq!(after_stats.total_count, 1);
    assert_eq!(after_stats.whitelisted_count, 1);

    let wipe_all = clean_privacy_traces(
        &config,
        &report.findings,
        std::slice::from_ref(&cookie_finding.id),
        &[],
        false,
        &cancel,
    )?;
    assert_eq!(wipe_all.cleaned_count, 1);
    let rescan_empty = scan_privacy_traces(&config, &[], &cancel)?;
    assert!(
        !rescan_empty
            .findings
            .iter()
            .any(|f| f.browser == Some(BrowserKind::Safari)
                && f.category == PrivacyCategory::BrowserCookies)
    );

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
    assert_eq!(fs::read(&binary_path)?, corrupt_bytes);
    Ok(())
}

/// 验证系统 `.sfl3` 最近文件列表与访达 `com.apple.finder.plist` 选择性清理及权限保护。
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
    Ok(())
}

/// 验证 `networksetup` Wi-Fi 接口解析、制表缩进保留空格、支持 `&`/`$`、32 字节上限与进程解析。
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
\tAT&T Wi-Fi
\tCafe$5G
\tTrailing Space 
\tAT&T Wi-Fi
";
    let ssids = parse_preferred_wireless_networks(wifi_output);
    assert_eq!(
        ssids,
        vec![
            "AT&T Wi-Fi".to_string(),
            "Cafe$5G".to_string(),
            "Trailing Space ".to_string(),
        ]
    );
    assert!(validate_wifi_ssid("AT&T Wi-Fi").is_ok());
    assert!(validate_wifi_ssid("Cafe$5G").is_ok());
    assert!(validate_wifi_ssid(&"a".repeat(33)).is_err());

    let findings = build_wifi_findings(&iface, &ssids);
    assert_eq!(findings.len(), 3);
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
    Ok(())
}

/// 验证共享文件列表严格白名单保护访达边栏收藏，同时识别 `.sfl4` 与真实每应用最近文档子目录。
#[test]
fn recent_items_protects_finder_favorites_and_detects_sfl4_and_app_recents() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    let sfl_root = home.join("Library/Application Support/com.apple.sharedfilelist");
    let app_recents = sfl_root.join("com.apple.LSSharedFileList.ApplicationRecentDocuments");
    fs::create_dir_all(&app_recents)?;

    for protected in [
        "com.apple.LSSharedFileList.FavoriteItems.sfl3",
        "com.apple.LSSharedFileList.FavoriteVolumes.sfl3",
        "com.apple.LSSharedFileList.FavoriteServers.sfl4",
        "com.apple.LSSharedFileList.SessionLoginItems.sfl3",
    ] {
        fs::write(sfl_root.join(protected), vec![0x11u8; 512])?;
    }
    fs::write(
        sfl_root.join("com.apple.LSSharedFileList.RecentDocuments.sfl4"),
        vec![0x22u8; 512],
    )?;
    fs::write(
        app_recents.join("com.apple.preview.sfl4"),
        vec![0x33u8; 512],
    )?;

    let cfg = PrivacyScanConfig::for_sandbox(home, HashSet::new());
    let report = scan_privacy_traces(&cfg, &[], &AtomicBool::new(false))?;
    assert_eq!(report.findings.len(), 2);
    assert!(
        report
            .findings
            .iter()
            .all(|f| !f.subtitle.contains("Favorite") && !f.subtitle.contains("SessionLoginItems"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.subtitle.ends_with("RecentDocuments.sfl4"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.subtitle.ends_with("com.apple.preview.sfl4"))
    );
    Ok(())
}
