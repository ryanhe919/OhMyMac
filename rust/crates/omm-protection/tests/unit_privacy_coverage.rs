//! 覆盖隐私扫描与清理全链（登录主目录、进程守卫、原子备份、Safari、BinaryCookies、最近记录与 SQLite 边界）。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_domain::{BrowserKind, DomainError, PrivacyCategory, PrivacyFinding};
use omm_protection::{
    AtomicFileBackup, PrivacyScanConfig, build_binary_cookies_bytes, build_wifi_findings,
    clean_privacy_traces, detect_running_browsers_strict, inspect_binary_cookies,
    is_real_login_home, parse_preferred_wireless_networks, parse_running_browsers_from_ps_output,
    parse_wifi_hardware_port, scan_privacy_traces, validate_sqlite_sidecars_no_symlink,
    validate_wifi_interface, validate_wifi_ssid, verify_binary_cookies_checksum,
};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

/// 构造最小化的测试隐私发现条目供清理错误路径与 dry-run 边界测试使用。
fn dummy_finding(
    id: &str,
    category: PrivacyCategory,
    browser: Option<BrowserKind>,
    target_path: Option<String>,
) -> PrivacyFinding {
    PrivacyFinding {
        id: id.to_string(),
        category,
        browser,
        profile_name: Some("Default".to_string()),
        title: "Test".to_string(),
        subtitle: "Sub".to_string(),
        target_path,
        ssid: None,
        wifi_interface: None,
        size_bytes: 128,
        item_count: 2,
        browser_running: false,
        requires_fda: false,
        whitelisted_cookie_count: 0,
        is_selectable: true,
    }
}

/// 验证真实登录主目录判定、进程守卫全浏览器识别与原子备份失败保留回滚行为。
#[test]
fn login_home_process_guard_and_atomic_backup_cover_edge_cases() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    assert!(!is_real_login_home(tmp.path()));
    assert!(!is_real_login_home(&tmp.path().join("nonexistent_dir")));
    if let Some(real_home) = std::env::var_os("HOME") {
        assert!(is_real_login_home(Path::new(&real_home)));
    }

    assert!(detect_running_browsers_strict().is_ok());
    let parsed = parse_running_browsers_from_ps_output(
        "\nMicrosoft Edge\nBrave Browser\nSafariTechnologyPreview\nfirefox-bin\n",
    );
    assert!(parsed.contains(&BrowserKind::Edge));
    assert!(parsed.contains(&BrowserKind::Brave));
    assert!(parsed.contains(&BrowserKind::Safari));
    assert!(parsed.contains(&BrowserKind::Firefox));

    let db = tmp.path().join("sample.sqlite");
    fs::write(&db, b"original-db")?;
    let wal = tmp.path().join("sample.sqlite-wal");
    fs::write(&wal, b"orig-wal")?;
    validate_sqlite_sidecars_no_symlink(&db)?;

    let mut backup = AtomicFileBackup::create(&db, true)?;
    let backup_dir = backup.backup_dir().to_path_buf();
    assert!(backup_dir.is_dir());
    let residual_shm = tmp.path().join("sample.sqlite-shm");
    fs::write(&residual_shm, b"temp-shm")?;
    backup.restore()?;
    assert!(!residual_shm.exists());
    backup.cleanup();
    assert!(!backup_dir.exists());

    #[cfg(unix)]
    {
        let b2 = AtomicFileBackup::create(&db, true)?;
        let b2_dir = b2.backup_dir().to_path_buf();
        let sym_shm = tmp.path().join("sample.sqlite-shm");
        symlink("/etc/hosts", &sym_shm)?;
        let err = b2.rollback_with_primary_error(DomainError::InvalidArgument("boom".to_string()));
        assert!(err.to_string().contains("backup preserved at"));
        assert!(b2_dir.exists());
        fs::remove_file(&sym_shm)?;
        fs::remove_dir_all(&b2_dir)?;

        let mut b3 = AtomicFileBackup::create(&db, false)?;
        let b3_dir = b3.backup_dir().to_path_buf();
        fs::remove_file(&db)?;
        symlink("/etc/hosts", &db)?;
        assert!(b3.restore().is_err());
        drop(b3);
        assert!(b3_dir.exists());
        fs::remove_file(&db)?;
        fs::remove_dir_all(&b3_dir)?;
    }

    assert!(AtomicFileBackup::create(&tmp.path().join("missing.db"), false).is_err());
    Ok(())
}

/// 验证 Safari 扫描与清理在完整数据、FDA 权限受限、符号链接、空/损坏 BinaryCookies 与沙盒缓存下的行为。
#[test]
fn safari_scan_clean_and_binary_cookies_cover_fda_corrupt_and_dry_run() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let safari_dir = home.join("Library/Safari");
    fs::create_dir_all(&safari_dir)?;
    let hist_db = safari_dir.join("History.db");
    let conn = Connection::open(&hist_db)?;
    conn.execute_batch(
        "CREATE TABLE history_items (id INT); INSERT INTO history_items VALUES (1);
         CREATE TABLE history_visits (id INT); INSERT INTO history_visits VALUES (1);",
    )?;
    drop(conn);

    fs::write(
        safari_dir.join("Downloads.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
          <key>DownloadHistory</key><array><dict><key>k</key><string>v</string></dict></array>
        </dict></plist>"#,
    )?;
    fs::write(safari_dir.join("LastSession.plist"), b"session-bytes")?;

    let container_cookies_dir =
        home.join("Library/Containers/com.apple.Safari/Data/Library/Cookies");
    fs::create_dir_all(&container_cookies_dir)?;
    let corrupt_cookies = container_cookies_dir.join("Cookies.binarycookies");
    fs::write(&corrupt_cookies, b"corrupt-binary-cookies")?;

    let container_cache =
        home.join("Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari");
    let legacy_cache = home.join("Library/Caches/com.apple.Safari");
    fs::create_dir_all(&container_cache)?;
    fs::create_dir_all(&legacy_cache)?;
    fs::write(container_cache.join("c1.bin"), vec![1u8; 64])?;
    fs::write(legacy_cache.join("c2.bin"), vec![2u8; 64])?;

    let cfg = PrivacyScanConfig::for_sandbox(home.to_path_buf(), HashSet::new());
    let cancel = AtomicBool::new(false);
    let report = scan_privacy_traces(&cfg, &["apple.com".to_string()], &cancel)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyCategory::BrowserHistory)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyCategory::BrowserDownloads)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyCategory::BrowserSession)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == PrivacyCategory::BrowserCookies)
    );
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.category == PrivacyCategory::BrowserCache)
            .count(),
        2
    );

    let all_ids: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
    let dry = clean_privacy_traces(
        &cfg,
        &report.findings,
        &all_ids,
        &["apple.com".to_string()],
        true,
        &cancel,
    )?;
    assert_eq!(dry.failed_count, 0);

    let cleaned_empty_wl =
        clean_privacy_traces(&cfg, &report.findings, &all_ids, &[], false, &cancel)?;
    assert!(cleaned_empty_wl.cleaned_count >= 5);
    Ok(())
}

/// 验证 Safari 目录遭遇无权限与符号链接时标记 FDA 受限并输出告警而不中断扫描。
#[cfg(unix)]
#[test]
fn safari_fda_permission_denied_and_symlink_degrade_gracefully() -> TestResult {
    let cancel = AtomicBool::new(false);
    let fda_home = tempfile::tempdir_in("/tmp")?;
    let sdir = fda_home.path().join("Library/Safari");
    fs::create_dir_all(&sdir)?;
    let hdb = sdir.join("History.db");
    fs::write(&hdb, b"locked")?;
    fs::set_permissions(&hdb, fs::Permissions::from_mode(0o000))?;
    let fda_cfg = PrivacyScanConfig::for_sandbox(fda_home.path().to_path_buf(), HashSet::new());
    let fda_rep = scan_privacy_traces(&fda_cfg, &[], &cancel)?;
    fs::set_permissions(&hdb, fs::Permissions::from_mode(0o600))?;
    assert!(fda_rep.safari_fda_restricted);

    let sym_home = tempfile::tempdir_in("/tmp")?;
    fs::create_dir_all(sym_home.path().join("Library"))?;
    symlink("/tmp", sym_home.path().join("Library/Safari"))?;
    let sym_cfg = PrivacyScanConfig::for_sandbox(sym_home.path().to_path_buf(), HashSet::new());
    let sym_rep = scan_privacy_traces(&sym_cfg, &[], &cancel)?;
    assert!(sym_rep.warnings.iter().any(|w| w.contains("symlink")));
    Ok(())
}

/// 验证 Safari BinaryCookies 校验和与解析器对空容器、截断头、非法页偏移与坏 UTF-8 的严格拦截。
#[test]
fn safari_binary_cookies_checksum_and_malformed_parser_boundaries() -> TestResult {
    let empty_bytes = build_binary_cookies_bytes(&[]);
    assert!(verify_binary_cookies_checksum(&empty_bytes).is_some());

    assert!(verify_binary_cookies_checksum(b"short").is_none());
    assert!(verify_binary_cookies_checksum(b"BAD!00000000").is_none());

    let mut huge_pages = b"cook".to_vec();
    huge_pages.extend_from_slice(&5000u32.to_be_bytes());
    huge_pages.extend_from_slice(&[0u8; 8]);
    assert!(verify_binary_cookies_checksum(&huge_pages).is_none());

    let mut truncated_page = b"cook".to_vec();
    truncated_page.extend_from_slice(&1u32.to_be_bytes());
    truncated_page.extend_from_slice(&9999u32.to_be_bytes());
    assert!(verify_binary_cookies_checksum(&truncated_page).is_none());

    let tmp = tempfile::tempdir_in("/tmp")?;
    let bad_page_magic = tmp.path().join("bad_page.binarycookies");
    let mut bad_page_data = b"cook".to_vec();
    bad_page_data.extend_from_slice(&1u32.to_be_bytes());
    bad_page_data.extend_from_slice(&12u32.to_be_bytes());
    bad_page_data.extend_from_slice(&[0xFF; 12]);
    fs::write(&bad_page_magic, &bad_page_data)?;
    assert_eq!(inspect_binary_cookies(&bad_page_magic, &[])?, None);

    let bad_offset = tmp.path().join("bad_offset.binarycookies");
    let mut page = vec![0x00, 0x00, 0x01, 0x00];
    page.extend_from_slice(&1u32.to_le_bytes());
    page.extend_from_slice(&4u32.to_le_bytes());
    page.extend_from_slice(&0u32.to_le_bytes());
    let mut bad_off_file = b"cook".to_vec();
    bad_off_file.extend_from_slice(&1u32.to_be_bytes());
    bad_off_file.extend_from_slice(&(page.len() as u32).to_be_bytes());
    bad_off_file.extend_from_slice(&page);
    fs::write(&bad_offset, &bad_off_file)?;
    assert_eq!(inspect_binary_cookies(&bad_offset, &[])?, None);
    Ok(())
}

/// 验证浏览器清理边界（缺失元数据、目标已消失、不支持 SQLite 类别、Firefox 缺表与含特殊字符路径）。
#[test]
fn browser_clean_sqlite_edge_cases_and_privacy_report_error_paths() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let cfg = PrivacyScanConfig::for_sandbox(home.to_path_buf(), HashSet::new());
    let cancel = AtomicBool::new(false);

    assert!(clean_privacy_traces(&cfg, &[], &[], &[], false, &cancel).is_err());

    let cancelled = AtomicBool::new(true);
    assert!(scan_privacy_traces(&cfg, &[], &cancelled).is_err());
    assert!(clean_privacy_traces(&cfg, &[], &["x".to_string()], &[], false, &cancelled).is_err());

    let ff_prof = home.join("Library/Application Support/Firefox/Profiles/test%20?prof#1");
    fs::create_dir_all(&ff_prof)?;
    let places_no_bm = ff_prof.join("places.sqlite");
    let conn = Connection::open(&places_no_bm)?;
    conn.execute_batch(
        "CREATE TABLE moz_historyvisits (id INT);
         CREATE TABLE moz_places (id INT, foreign_count INT);
         INSERT INTO moz_historyvisits VALUES (1);
         INSERT INTO moz_places VALUES (1, 0);",
    )?;
    drop(conn);
    let ff_cookies = ff_prof.join("cookies.sqlite");
    let c2 = Connection::open(&ff_cookies)?;
    c2.execute_batch(
        "CREATE TABLE moz_cookies (host TEXT); INSERT INTO moz_cookies VALUES ('example.com');",
    )?;
    drop(c2);

    let running_ff = HashSet::from([BrowserKind::Firefox]);
    let run_cfg = PrivacyScanConfig::for_sandbox(home.to_path_buf(), running_ff);
    let rep_run = scan_privacy_traces(&run_cfg, &[], &cancel)?;
    assert!(
        rep_run
            .findings
            .iter()
            .any(|f| f.browser == Some(BrowserKind::Firefox))
    );

    let rep_idle = scan_privacy_traces(&cfg, &[], &cancel)?;
    let ff_ids: Vec<String> = rep_idle.findings.iter().map(|f| f.id.clone()).collect();
    let ff_dry = clean_privacy_traces(&cfg, &rep_idle.findings, &ff_ids, &[], true, &cancel)?;
    assert_eq!(ff_dry.cleaned_count, ff_ids.len() as u32);
    let ff_clean = clean_privacy_traces(&cfg, &rep_idle.findings, &ff_ids, &[], false, &cancel)?;
    assert_eq!(ff_clean.cleaned_count, ff_ids.len() as u32);
    Ok(())
}

/// 验证隐私清理面对缺失元数据、目标已删除、不支持类别与重复/未知 ID 的容错统计。
#[test]
fn browser_clean_handles_missing_metadata_gone_targets_and_unknown_ids() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let cfg = PrivacyScanConfig::for_sandbox(home.to_path_buf(), HashSet::new());
    let cancel = AtomicBool::new(false);

    let synthetic = vec![
        dummy_finding(
            "no-browser",
            PrivacyCategory::BrowserHistory,
            None,
            Some("/tmp/x".to_string()),
        ),
        dummy_finding(
            "no-path",
            PrivacyCategory::BrowserHistory,
            Some(BrowserKind::Chrome),
            None,
        ),
        dummy_finding(
            "gone-file",
            PrivacyCategory::BrowserHistory,
            Some(BrowserKind::Chrome),
            Some(
                home.join("Library/Application Support/Google/Chrome/Default/History")
                    .to_string_lossy()
                    .to_string(),
            ),
        ),
        dummy_finding(
            "unsupported-cat",
            PrivacyCategory::BrowserAutofill,
            Some(BrowserKind::Safari),
            Some(
                home.join("Library/Safari/Auto.db")
                    .to_string_lossy()
                    .to_string(),
            ),
        ),
    ];
    fs::create_dir_all(home.join("Library/Safari"))?;
    fs::write(home.join("Library/Safari/Auto.db"), b"x")?;
    let ids = vec![
        "".to_string(),
        "no-browser".to_string(),
        "no-browser".to_string(),
        "no-path".to_string(),
        "gone-file".to_string(),
        "unsupported-cat".to_string(),
        "unknown-id".to_string(),
    ];
    let res_dry = clean_privacy_traces(&cfg, &synthetic, &ids, &[], true, &cancel)?;
    assert_eq!(res_dry.failed_count, 3);
    assert_eq!(res_dry.cleaned_count, 2);

    let res_live = clean_privacy_traces(&cfg, &synthetic, &ids, &[], false, &cancel)?;
    assert!(res_live.failed_count >= 3);
    assert!(PrivacyScanConfig::for_current_user().is_ok());
    Ok(())
}

/// 验证系统最近记录多种 `.sfl` 标题/异常路径以及 Wi-Fi 参数校验和 dry-run 清理分支。
#[test]
fn recent_items_and_wifi_validators_cover_all_negative_and_dry_run_branches() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let sfl = home.join("Library/Application Support/com.apple.sharedfilelist");
    fs::create_dir_all(&sfl)?;
    fs::write(
        sfl.join("com.apple.LSSharedFileList.RecentServers.sfl2"),
        b"srv",
    )?;
    fs::write(
        sfl.join("com.apple.LSSharedFileList.RecentHosts.sfl4"),
        b"hst",
    )?;
    fs::write(sfl.join("ignored.txt"), b"txt")?;
    #[cfg(unix)]
    symlink(
        "/etc/hosts",
        sfl.join("com.apple.LSSharedFileList.RecentDocuments.sfl3"),
    )?;

    let cfg = PrivacyScanConfig::for_sandbox(home.to_path_buf(), HashSet::new());
    let cancel = AtomicBool::new(false);
    let rep = scan_privacy_traces(&cfg, &[], &cancel)?;
    assert!(
        rep.findings
            .iter()
            .any(|f| f.title.contains("Recent Servers & Hosts"))
    );
    assert!(rep.warnings.iter().any(|w| w.contains("Rejected symlink")));

    let sfl_ids: Vec<String> = rep.findings.iter().map(|f| f.id.clone()).collect();
    let dry = clean_privacy_traces(&cfg, &rep.findings, &sfl_ids, &[], true, &cancel)?;
    assert_eq!(dry.cleaned_count, sfl_ids.len() as u32);

    let bad_recent = vec![
        dummy_finding("r-nopath", PrivacyCategory::SystemRecentItems, None, None),
        dummy_finding(
            "r-gone",
            PrivacyCategory::SystemRecentItems,
            None,
            Some(sfl.join("gone.sfl3").to_string_lossy().to_string()),
        ),
        dummy_finding(
            "privacy:recent:finder_plist",
            PrivacyCategory::SystemRecentItems,
            None,
            Some(
                home.join("Library/Preferences/com.apple.finder.plist")
                    .to_string_lossy()
                    .to_string(),
            ),
        ),
    ];
    fs::create_dir_all(home.join("Library/Preferences"))?;
    fs::write(
        home.join("Library/Preferences/com.apple.finder.plist"),
        b"corrupt plist",
    )?;
    let recent_res = clean_privacy_traces(
        &cfg,
        &bad_recent,
        &[
            "r-nopath".to_string(),
            "r-gone".to_string(),
            "privacy:recent:finder_plist".to_string(),
        ],
        &[],
        false,
        &cancel,
    )?;
    assert_eq!(recent_res.cleaned_count, 1);
    assert_eq!(recent_res.failed_count, 2);
    Ok(())
}

/// 验证 Wi-Fi 接口与 SSID 严格参数校验及 dry-run 清理分支。
#[test]
fn wifi_validators_and_dry_run_clean_cover_negative_cases() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let cfg = PrivacyScanConfig::for_sandbox(tmp.path().to_path_buf(), HashSet::new());
    let cancel = AtomicBool::new(false);

    assert!(validate_wifi_interface("").is_err());
    assert!(validate_wifi_interface("en1234567").is_err());
    assert!(validate_wifi_interface("eth0").is_err());
    assert!(validate_wifi_interface("en").is_err());
    assert!(validate_wifi_interface("en0a").is_err());
    assert!(validate_wifi_ssid("").is_err());
    assert!(validate_wifi_ssid(&"a".repeat(33)).is_err());
    assert!(validate_wifi_ssid("-evil").is_err());
    assert!(validate_wifi_ssid("bad\nline").is_err());
    assert!(validate_wifi_ssid("bad;cmd").is_err());
    assert_eq!(
        parse_wifi_hardware_port("Hardware Port: Wi-Fi\nDevice: baddev\n"),
        None
    );
    assert!(parse_preferred_wireless_networks("There are no preferred networks\n").is_empty());

    let mut wifi_findings = build_wifi_findings("en0", &["Guest Net".to_string()]);
    wifi_findings.push(dummy_finding(
        "w-noif",
        PrivacyCategory::WifiHistory,
        None,
        None,
    ));
    let wifi_ids: Vec<String> = wifi_findings.iter().map(|f| f.id.clone()).collect();
    let wifi_dry = clean_privacy_traces(&cfg, &wifi_findings, &wifi_ids, &[], true, &cancel)?;
    assert_eq!(wifi_dry.cleaned_count, 1);
    assert_eq!(wifi_dry.failed_count, 1);
    Ok(())
}
