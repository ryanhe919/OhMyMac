//! 补充覆盖超大稀疏文件配额守卫、Safari 多项 FDA、SQLite 缺表回滚、畸形 ZIP/Cookie 及规则降级回退的白盒测试。

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs::{self, File};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::AtomicBool;

use omm_domain::{
    BrowserKind, IncrementalScanRequest, MalwareScanMode, MalwareScanRequest, PrivacyCategory,
    PrivacyFinding,
};
use rusqlite::Connection;

use crate::browser_sqlite::{
    CookieTableKind, SqliteTraceKind, clean_sqlite_cookies, clean_sqlite_trace,
    inspect_sqlite_cookies, inspect_sqlite_trace_count,
};
use crate::malware_archive::for_each_zip_member_bounded;
use crate::malware_crypto::{hex_decode_32, hex_decode_64};
use crate::malware_scanner::{MalwareScanConfig, scan_malware};
use crate::malware_signatures::{BASELINE_RULESET_VERSION, build_baseline_ruleset_payload};
use crate::malware_targets::collect_scan_targets;
use crate::malware_updater::{load_active_ruleset, sign_rule_bundle_with_seed};
use crate::quarantine_io::read_target_regular_file_strict;
use crate::realtime::{IncrementalScanInput, scan_malware_incremental};
use crate::safari_cookies::{inspect_binary_cookies, verify_binary_cookies_checksum};
use crate::{PrivacyScanConfig, clean_privacy_traces, scan_privacy_traces};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造包含多个 DEFLATE 压缩成员且总解压体积可超配额的紧凑内存 ZIP 字节流。
fn build_deflate_multi_entry_zip(entry_count: usize, entry_uncompressed_bytes: usize) -> Vec<u8> {
    let raw = vec![b'A'; entry_uncompressed_bytes];
    let compressed = miniz_oxide::deflate::compress_to_vec(&raw, 6);
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for idx in 0..entry_count {
        let name = format!("f{idx}.bin");
        let local_off = out.len() as u32;
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&compressed);

        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&8u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    let cd_len = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entry_count as u16).to_le_bytes());
    out.extend_from_slice(&(entry_count as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// 验证 64 MiB Cookie 与 256 MiB 稀疏文件体积配额守卫在零磁盘开销下安全触发跳过和拒绝。
#[test]
fn sparse_oversized_files_trigger_dos_caps_across_cookies_quarantine_and_scanners() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let cookies_dir = home.join("Library/Cookies");
    fs::create_dir_all(&cookies_dir)?;
    let big_cookie = cookies_dir.join("Cookies.binarycookies");
    let cf = File::create(&big_cookie)?;
    cf.set_len(65 * 1024 * 1024)?;
    drop(cf);
    assert!(inspect_binary_cookies(&big_cookie, &[]).is_err());

    let p_cfg = PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new());
    let cancel = AtomicBool::new(false);
    let p_rep = scan_privacy_traces(&p_cfg, &[], &cancel)?;
    assert!(p_rep.warnings.iter().any(|w| w.contains("64 MiB")));

    let big_scan_dir = tmp.path().join("big_scan");
    fs::create_dir_all(&big_scan_dir)?;
    let huge_file = big_scan_dir.join("sparse_260m.bin");
    let hf = File::create(&huge_file)?;
    hf.set_len(260 * 1024 * 1024)?;
    drop(hf);
    assert!(read_target_regular_file_strict(&huge_file).is_err());

    let m_cfg = MalwareScanConfig::for_sandbox(home, tmp.path().join("rules"));
    let full = scan_malware(
        &m_cfg,
        &MalwareScanRequest {
            mode: MalwareScanMode::Quick,
            custom_paths: vec![big_scan_dir.to_string_lossy().to_string()],
            include_default_targets: false,
        },
        &[],
        &cancel,
        |_| {},
    )?;
    assert!(full.warnings.iter().any(|w| w.contains("oversized")));

    let inc = scan_malware_incremental(
        IncrementalScanInput {
            config: m_cfg,
            request: IncrementalScanRequest {
                custom_paths: vec![big_scan_dir.to_string_lossy().to_string()],
                include_default_targets: false,
            },
            excluded_dir_names: Vec::new(),
            whitelist: Vec::new(),
            existing_cache: HashMap::new(),
        },
        &cancel,
    )?;
    assert!(
        inc.report
            .scan_report
            .warnings
            .iter()
            .any(|w| w.contains("oversized"))
    );
    Ok(())
}

/// 验证 SQLite 缺表容错、Firefox 无书签/无列回退与损坏数据库回滚保护路径。
#[test]
fn browser_sqlite_missing_tables_columns_and_corrupt_rollback_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path();
    let root = home.join("Library/Application Support/Firefox");
    fs::create_dir_all(&root)?;

    let empty_db = root.join("empty.sqlite");
    let c = Connection::open(&empty_db)?;
    c.execute_batch("CREATE TABLE unrelated (id INT);")?;
    drop(c);

    assert_eq!(
        inspect_sqlite_cookies(&empty_db, CookieTableKind::Chromium, &[], false)?.total_count,
        0
    );
    assert_eq!(
        clean_sqlite_cookies(home, &root, &empty_db, CookieTableKind::Chromium, &[])?.items_removed,
        0
    );
    assert_eq!(
        inspect_sqlite_trace_count(&empty_db, SqliteTraceKind::FirefoxDownloads, false)?,
        0
    );

    let visits_only = root.join("visits_only.sqlite");
    let c2 = Connection::open(&visits_only)?;
    c2.execute_batch(
        "CREATE TABLE moz_historyvisits (id INT); INSERT INTO moz_historyvisits VALUES (1);",
    )?;
    drop(c2);
    assert_eq!(
        clean_sqlite_trace(home, &root, &visits_only, SqliteTraceKind::FirefoxHistory)?
            .items_removed,
        1
    );

    let no_cols = root.join("no_cols.sqlite");
    let c3 = Connection::open(&no_cols)?;
    c3.execute_batch(
        "CREATE TABLE moz_historyvisits (id INT);
         CREATE TABLE moz_places (id INT, foreign_count INT);
         CREATE TABLE moz_bookmarks (fk INT);
         INSERT INTO moz_places VALUES (1, 1);
         INSERT INTO moz_bookmarks VALUES (1);",
    )?;
    drop(c3);
    assert_eq!(
        clean_sqlite_trace(home, &root, &no_cols, SqliteTraceKind::FirefoxHistory)?.items_removed,
        0
    );

    let corrupt = root.join("corrupt.sqlite");
    fs::write(&corrupt, b"corrupt-sqlite-content")?;
    assert!(clean_sqlite_cookies(home, &root, &corrupt, CookieTableKind::Firefox, &[]).is_err());
    assert!(clean_sqlite_trace(home, &root, &corrupt, SqliteTraceKind::FirefoxHistory).is_err());
    assert_eq!(fs::read(&corrupt)?, b"corrupt-sqlite-content");
    Ok(())
}

/// 验证 Safari 多项 FDA 权限受限、最近记录异常、实时进程严格清理与缓存根路由边界。
#[test]
fn safari_fda_items_recent_corrupt_and_browser_clean_edges_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let cancel = AtomicBool::new(false);

    #[cfg(unix)]
    {
        let h_lib = tmp.path().join("h_lib");
        fs::create_dir_all(h_lib.join("Library/Safari"))?;
        fs::set_permissions(h_lib.join("Library"), fs::Permissions::from_mode(0o000))?;
        let r_lib = scan_privacy_traces(
            &PrivacyScanConfig::for_sandbox(h_lib.clone(), HashSet::new()),
            &[],
            &cancel,
        )?;
        fs::set_permissions(h_lib.join("Library"), fs::Permissions::from_mode(0o700))?;
        assert!(r_lib.safari_fda_restricted);

        let h_items = tmp.path().join("h_items");
        let sdir = h_items.join("Library/Safari");
        fs::create_dir_all(&sdir)?;
        fs::write(sdir.join("History.db"), b"bad-sqlite")?;
        let dl_p = sdir.join("Downloads.plist");
        let sess_p = sdir.join("LastSession.plist");
        fs::write(&dl_p, b"x")?;
        fs::write(&sess_p, b"x")?;
        fs::set_permissions(&dl_p, fs::Permissions::from_mode(0o000))?;
        fs::set_permissions(&sess_p, fs::Permissions::from_mode(0o000))?;
        let r_items = scan_privacy_traces(
            &PrivacyScanConfig::for_sandbox(h_items.clone(), HashSet::new()),
            &[],
            &cancel,
        )?;
        fs::set_permissions(&dl_p, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&sess_p, fs::Permissions::from_mode(0o600))?;
        assert_eq!(r_items.findings.len(), 1);
        assert_eq!(
            r_items.findings[0].category,
            PrivacyCategory::BrowserSession
        );

        let h_rec = tmp.path().join("h_rec");
        let sfl = h_rec.join("Library/Application Support/com.apple.sharedfilelist");
        fs::create_dir_all(sfl.join("com.apple.LSSharedFileList.RecentDocuments.sfl3"))?;
        fs::create_dir_all(h_rec.join("Library/Preferences"))?;
        fs::write(
            h_rec.join("Library/Preferences/com.apple.finder.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array/></plist>"#,
        )?;
        let r_rec = scan_privacy_traces(
            &PrivacyScanConfig::for_sandbox(h_rec.clone(), HashSet::new()),
            &[],
            &cancel,
        )?;
        assert!(r_rec.findings.is_empty());

        fs::set_permissions(&sfl, fs::Permissions::from_mode(0o000))?;
        let _ = scan_privacy_traces(
            &PrivacyScanConfig::for_sandbox(h_rec.clone(), HashSet::new()),
            &[],
            &cancel,
        )?;
        fs::set_permissions(&sfl, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 验证实时进程守卫严格清理、Firefox 缓存根路由、损坏 Cookie 预演与不支持类别拒绝。
#[test]
fn browser_clean_live_guard_cache_root_and_unsupported_category_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let cancel = AtomicBool::new(false);
    let h_clean = tmp.path().join("h_clean");
    let ff_cache = h_clean.join("Library/Caches/Firefox/Profiles/p1/cache2");
    fs::create_dir_all(&ff_cache)?;
    fs::write(ff_cache.join("a.bin"), b"1234")?;
    let bad_cookie = h_clean.join("Library/Application Support/Firefox/Profiles/p1/cookies.sqlite");
    fs::create_dir_all(bad_cookie.parent().ok_or("no parent")?)?;
    fs::write(&bad_cookie, b"not-sqlite")?;
    let s_dir = h_clean.join("Library/Safari");
    fs::create_dir_all(&s_dir)?;
    let s_search = s_dir.join("Search.db");
    fs::write(&s_search, b"x")?;

    let findings = vec![
        PrivacyFinding {
            id: "ff-cache".to_string(),
            category: PrivacyCategory::BrowserCache,
            browser: Some(BrowserKind::Firefox),
            profile_name: Some("p1".to_string()),
            title: "FF Cache".to_string(),
            subtitle: "sub".to_string(),
            target_path: Some(ff_cache.to_string_lossy().to_string()),
            ssid: None,
            wifi_interface: None,
            size_bytes: 4,
            item_count: 1,
            browser_running: false,
            requires_fda: false,
            whitelisted_cookie_count: 0,
            is_selectable: true,
        },
        PrivacyFinding {
            id: "ff-bad-cookie".to_string(),
            category: PrivacyCategory::BrowserCookies,
            browser: Some(BrowserKind::Firefox),
            profile_name: Some("p1".to_string()),
            title: "FF Cookie".to_string(),
            subtitle: "sub".to_string(),
            target_path: Some(bad_cookie.to_string_lossy().to_string()),
            ssid: None,
            wifi_interface: None,
            size_bytes: 10,
            item_count: 1,
            browser_running: false,
            requires_fda: false,
            whitelisted_cookie_count: 0,
            is_selectable: true,
        },
        PrivacyFinding {
            id: "safari-bad-cat".to_string(),
            category: PrivacyCategory::WifiHistory,
            browser: Some(BrowserKind::Safari),
            profile_name: Some("Default".to_string()),
            title: "Safari Unsupported".to_string(),
            subtitle: "sub".to_string(),
            target_path: Some(s_search.to_string_lossy().to_string()),
            ssid: None,
            wifi_interface: None,
            size_bytes: 1,
            item_count: 1,
            browser_running: false,
            requires_fda: true,
            whitelisted_cookie_count: 0,
            is_selectable: true,
        },
    ];
    let live_cfg = PrivacyScanConfig {
        home_dir: h_clean,
        running_browsers_override: None,
        include_wifi: false,
        refresh_daemons: false,
    };
    let dry = clean_privacy_traces(
        &live_cfg,
        &findings,
        &["ff-cache".to_string(), "ff-bad-cookie".to_string()],
        &[],
        true,
        &cancel,
    )?;
    assert_eq!(dry.cleaned_count + dry.skipped_count + dry.failed_count, 2);
    let unsup_cfg = PrivacyScanConfig::for_sandbox(live_cfg.home_dir, HashSet::new());
    let unsup_out =
        crate::browser_clean::clean_browser_finding(&unsup_cfg, &findings[2], &[], false);
    assert!(!unsup_out.succeeded);
    assert!(
        unsup_out
            .error
            .as_deref()
            .is_some_and(|e| e.contains("unsupported"))
    );
    Ok(())
}

/// 验证加密定长解码、畸形 ZIP 总解压上限、规则降级回退、畸形 Cookie 校验和及目标枚举边界。
#[test]
fn crypto_zip_total_cap_rule_downgrade_and_malformed_cookies_work() -> TestResult {
    assert!(hex_decode_32("aabb").is_err());
    assert!(hex_decode_64("aabb").is_err());

    let mut hdr_oob = b"cook".to_vec();
    hdr_oob.extend_from_slice(&3u32.to_be_bytes());
    hdr_oob.extend_from_slice(&[0u8; 4]);
    assert!(verify_binary_cookies_checksum(&hdr_oob).is_none());

    let tmp = tempfile::tempdir_in("/tmp")?;
    let many_cookies_page = [
        &[0x00u8, 0x00, 0x01, 0x00][..],
        &70_000u32.to_le_bytes(),
        &[0u8; 4],
    ]
    .concat();
    let many_cookies_file = [
        b"cook".as_slice(),
        &1u32.to_be_bytes(),
        &(many_cookies_page.len() as u32).to_be_bytes(),
        &many_cookies_page,
    ]
    .concat();
    let mc_path = tmp.path().join("many.bc");
    fs::write(&mc_path, many_cookies_file)?;
    assert_eq!(inspect_binary_cookies(&mc_path, &[])?, None);

    let total_cap_zip = build_deflate_multi_entry_zip(5, 3_500_000);
    let (inspected, truncated) = for_each_zip_member_bounded(&total_cap_zip, |_, _| Ok(true))?;
    assert_eq!(inspected, 4);
    assert!(truncated);

    let mut bad_eocd = vec![0u8; 22];
    bad_eocd[0..4].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    bad_eocd[10..12].copy_from_slice(&1u16.to_le_bytes());
    bad_eocd[12..16].copy_from_slice(&500u32.to_le_bytes());
    assert_eq!(
        for_each_zip_member_bounded(&bad_eocd, |_, _| Ok(true))?,
        (0, false)
    );

    let rules_dir = tmp.path().join("old_rules");
    fs::create_dir_all(&rules_dir)?;
    let mut old_payload = build_baseline_ruleset_payload();
    if BASELINE_RULESET_VERSION > 1 {
        old_payload.version = BASELINE_RULESET_VERSION - 1;
        let (env, key) = sign_rule_bundle_with_seed(&old_payload, "old-k", &[3u8; 32])?;
        fs::write(
            rules_dir.join("rules-active.json"),
            serde_json::to_vec(&env)?,
        )?;
        let loaded = load_active_ruleset(&rules_dir, &[key])?;
        assert_eq!(loaded.version, BASELINE_RULESET_VERSION);
    }

    let chrome_root = tmp.path().join("Library/Application Support/Google/Chrome");
    fs::create_dir_all(&chrome_root)?;
    #[cfg(unix)]
    symlink("/tmp", chrome_root.join("Profile 1"))?;
    let t_cfg = MalwareScanConfig::for_sandbox(tmp.path().to_path_buf(), tmp.path().join("r"));
    let targets = collect_scan_targets(
        &t_cfg,
        &MalwareScanRequest {
            mode: MalwareScanMode::Quick,
            custom_paths: Vec::new(),
            include_default_targets: true,
        },
    );
    assert!(!targets.is_empty());

    #[cfg(unix)]
    {
        let sym_inc = tmp.path().join("sym_inc");
        symlink(tmp.path(), &sym_inc)?;
        let cancel = AtomicBool::new(false);
        let inc = scan_malware_incremental(
            IncrementalScanInput {
                config: t_cfg,
                request: IncrementalScanRequest {
                    custom_paths: vec![sym_inc.to_string_lossy().to_string()],
                    include_default_targets: false,
                },
                excluded_dir_names: Vec::new(),
                whitelist: Vec::new(),
                existing_cache: HashMap::new(),
            },
            &cancel,
        )?;
        assert_eq!(inc.report.scan_report.scanned_file_count, 0);
    }
    Ok(())
}
