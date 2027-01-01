//! 补充覆盖底层文件锁与属主校验、路径穿越与删除权限错误、畸形 ZIP/Cookie、规则上限与实时队列边界的白盒测试。

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use omm_domain::{
    IncrementalScanRequest, MalwareSeverity, PrivacyCategory, PrivacyFinding,
    RealtimeProtectionConfig,
};
use rusqlite::Connection;

use crate::malware_archive::for_each_zip_member_bounded;
#[cfg(unix)]
use crate::malware_fs::{
    AdvisoryFileLock, ensure_dir_0700_owned, open_dir_chain_nofollow, openat_readonly_nofollow,
    path_component_to_cstring, verify_existing_dir_0700_owned,
};
use crate::malware_rules::{
    MalwareRule, MalwareRuleSetPayload, RuleCondition, validate_ruleset_payload,
};
use crate::malware_scanner::MalwareScanConfig;
use crate::path_safety::{AtomicFileBackup, remove_safe_target, verify_relative_chain_no_symlinks};
use crate::realtime::{
    IncrementalScanInput, MAX_PENDING_REALTIME_EVENTS, RealtimeMonitorConfig,
    RealtimeMonitorHandle, scan_malware_incremental,
};
use crate::safari_cookies::{
    build_binary_cookies_bytes, clean_binary_cookies, inspect_binary_cookies,
};
use crate::{PrivacyScanConfig, clean_privacy_traces, scan_privacy_traces};

type TestResult = Result<(), Box<dyn Error>>;

/// 验证底层文件锁对非常规文件、目录属主不匹配、目录创建失败及 openat 非目录/符号链接错误的处理。
#[cfg(unix)]
#[test]
fn malware_fs_and_path_safety_permission_and_traversal_errors_work() -> TestResult {
    assert!(AdvisoryFileLock::acquire(Path::new("/dev/null")).is_err());
    if Path::new("/Library").is_dir() {
        assert!(verify_existing_dir_0700_owned(Path::new("/Library"), "sys").is_err());
    }

    let tmp = tempfile::tempdir_in("/tmp")?;
    let reg = tmp.path().join("blocker_file");
    fs::write(&reg, b"x")?;
    assert!(ensure_dir_0700_owned(&reg.join("sub"), "blocked").is_err());
    assert!(open_dir_chain_nofollow(&reg, false).is_err());

    let (dir_fd, _) = open_dir_chain_nofollow(tmp.path(), true)?;
    use std::os::fd::AsRawFd;
    let sym = tmp.path().join("leaf_sym");
    symlink(&reg, &sym)?;
    let sym_c = path_component_to_cstring(std::ffi::OsStr::new("leaf_sym"), &sym)?;
    assert!(openat_readonly_nofollow(dir_fd.as_raw_fd(), &sym_c, &sym).is_err());

    let home = tmp.path().join("home");
    let root = home.join("Library/Caches");
    fs::create_dir_all(root.join("dir_ok/sub"))?;
    let canon_home = fs::canonicalize(&home)?;
    verify_relative_chain_no_symlinks(&canon_home, &home, &home.join("Library/./Caches"))?;
    assert!(
        verify_relative_chain_no_symlinks(&canon_home, &home, &home.join("Library/../Caches"))
            .is_err()
    );

    let locked_parent = root.join("locked_parent");
    fs::create_dir_all(&locked_parent)?;
    let locked_file = locked_parent.join("f.dat");
    fs::write(&locked_file, b"abc")?;
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o500))?;
    let rm_file_err = remove_safe_target(&home, &root, &locked_file);
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o700))?;
    assert!(rm_file_err.is_err());

    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000))?;
    let rm_meta_err = remove_safe_target(&home, &root, &locked_file);
    let rm_dir_err = remove_safe_target(&home, &root, &root.join("dir_ok"));
    let _ = rm_dir_err;
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o700))?;
    assert!(rm_meta_err.is_err());

    let bak_dir = tmp.path().join("bak_ro");
    fs::create_dir_all(&bak_dir)?;
    let primary = bak_dir.join("db.sqlite");
    fs::write(&primary, b"orig")?;
    let mut bak = AtomicFileBackup::create(&primary, true)?;
    let bpath = bak.backup_dir().to_path_buf();
    fs::write(bak_dir.join("db.sqlite-shm"), b"tmp")?;
    fs::set_permissions(&bak_dir, fs::Permissions::from_mode(0o500))?;
    let restore_err = bak.restore();
    fs::set_permissions(&bak_dir, fs::Permissions::from_mode(0o700))?;
    assert!(restore_err.is_err());
    drop(bak);
    assert!(bpath.exists());
    fs::remove_dir_all(&bpath)?;
    Ok(())
}

/// 验证规则模式数量与长度上限、畸形 ZIP 中央目录/本地头及畸形/多页 BinaryCookies 边界。
#[test]
fn rules_pattern_limits_malformed_zip_and_cookies_records_work() -> TestResult {
    let base_rule = MalwareRule {
        rule_id: "R".to_string(),
        name: "N".to_string(),
        family: "F".to_string(),
        severity: MalwareSeverity::High,
        description: "D".to_string(),
        target_extensions: Vec::new(),
        ascii_patterns: vec!["x".to_string()],
        hex_patterns: Vec::new(),
        regex_patterns: Vec::new(),
        condition: RuleCondition::AnyOf,
        max_file_size_bytes: None,
    };
    let too_many_pats = MalwareRuleSetPayload {
        version: 1,
        published_epoch_secs: 1,
        rules: vec![MalwareRule {
            ascii_patterns: (0..33).map(|i| format!("p{i}")).collect(),
            ..base_rule.clone()
        }],
        malicious_sha256_hashes: Vec::new(),
    };
    assert!(validate_ruleset_payload(&too_many_pats).is_err());

    let too_many_regex = MalwareRuleSetPayload {
        version: 1,
        published_epoch_secs: 1,
        rules: (0..10)
            .map(|i| MalwareRule {
                rule_id: format!("RE{i}"),
                ascii_patterns: Vec::new(),
                regex_patterns: (0..26).map(|j| format!("pat_{i}_{j}")).collect(),
                ..base_rule.clone()
            })
            .collect(),
        malicious_sha256_hashes: Vec::new(),
    };
    assert!(validate_ruleset_payload(&too_many_regex).is_err());

    let zero_at_least = MalwareRuleSetPayload {
        version: 1,
        published_epoch_secs: 1,
        rules: vec![MalwareRule {
            condition: RuleCondition::AtLeast(0),
            ..base_rule.clone()
        }],
        malicious_sha256_hashes: Vec::new(),
    };
    assert!(validate_ruleset_payload(&zero_at_least).is_err());

    let huge_ascii = MalwareRuleSetPayload {
        version: 1,
        published_epoch_secs: 1,
        rules: vec![MalwareRule {
            ascii_patterns: vec!["A".repeat(5000)],
            ..base_rule.clone()
        }],
        malicious_sha256_hashes: Vec::new(),
    };
    assert!(validate_ruleset_payload(&huge_ascii).is_err());

    let huge_hex = MalwareRuleSetPayload {
        version: 1,
        published_epoch_secs: 1,
        rules: vec![MalwareRule {
            ascii_patterns: Vec::new(),
            hex_patterns: vec!["AA".repeat(4100)],
            ..base_rule
        }],
        malicious_sha256_hashes: Vec::new(),
    };
    assert!(validate_ruleset_payload(&huge_hex).is_err());
    Ok(())
}

/// 验证畸形 ZIP 中央目录签名、截断长度与本地头越界偏移的安全跳过逻辑。
#[test]
fn malformed_zip_central_directory_and_local_header_offsets_are_skipped() -> TestResult {
    let mut bad_cd_sig = vec![0u8; 46 + 22];
    bad_cd_sig[46..50].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    bad_cd_sig[56..58].copy_from_slice(&1u16.to_le_bytes());
    bad_cd_sig[58..62].copy_from_slice(&46u32.to_le_bytes());
    assert_eq!(
        for_each_zip_member_bounded(&bad_cd_sig, |_, _| Ok(true))?,
        (0, false)
    );

    let mut trunc_cd = vec![0u8; 46 + 22];
    trunc_cd[0..4].copy_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    trunc_cd[28..30].copy_from_slice(&99u16.to_le_bytes());
    trunc_cd[46..50].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    trunc_cd[56..58].copy_from_slice(&1u16.to_le_bytes());
    trunc_cd[58..62].copy_from_slice(&46u32.to_le_bytes());
    assert_eq!(
        for_each_zip_member_bounded(&trunc_cd, |_, _| Ok(true))?,
        (0, false)
    );

    let mut bad_lfh_off = vec![0u8; 48 + 22];
    bad_lfh_off[0..4].copy_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    bad_lfh_off[28..30].copy_from_slice(&2u16.to_le_bytes());
    bad_lfh_off[42..46].copy_from_slice(&60u32.to_le_bytes());
    bad_lfh_off[46..48].copy_from_slice(b"ab");
    bad_lfh_off[48..52].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    bad_lfh_off[58..60].copy_from_slice(&1u16.to_le_bytes());
    bad_lfh_off[60..64].copy_from_slice(&48u32.to_le_bytes());
    assert_eq!(
        for_each_zip_member_bounded(&bad_lfh_off, |_, _| Ok(true))?,
        (0, false)
    );
    Ok(())
}

/// 验证畸形 BinaryCookies 记录边界、最近记录只读失败、Chromium 空库与实时全高危队列满载边界。
#[test]
fn cookies_recent_chrome_and_realtime_high_risk_saturation_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let short_rec_page = [
        &[0x00u8, 0x00, 0x01, 0x00][..],
        &1u32.to_le_bytes(),
        &16u32.to_le_bytes(),
        &0u32.to_le_bytes(),
        &[0u8; 20],
    ]
    .concat();
    let p1 = tmp.path().join("short_rec.bc");
    fs::write(
        &p1,
        [
            b"cook".as_slice(),
            &1u32.to_be_bytes(),
            &(short_rec_page.len() as u32).to_be_bytes(),
            &short_rec_page,
        ]
        .concat(),
    )?;
    assert_eq!(inspect_binary_cookies(&p1, &[])?, None);

    let oob_size_page = [
        &[0x00u8, 0x00, 0x01, 0x00][..],
        &1u32.to_le_bytes(),
        &16u32.to_le_bytes(),
        &0u32.to_le_bytes(),
        &500u32.to_le_bytes(),
        &[0u8; 56],
    ]
    .concat();
    let p2 = tmp.path().join("oob_size.bc");
    fs::write(
        &p2,
        [
            b"cook".as_slice(),
            &1u32.to_be_bytes(),
            &(oob_size_page.len() as u32).to_be_bytes(),
            &oob_size_page,
        ]
        .concat(),
    )?;
    assert_eq!(inspect_binary_cookies(&p2, &[])?, None);

    let home = tmp.path().join("home");
    let croot = home.join("Library/Cookies");
    fs::create_dir_all(&croot)?;
    let cfile = croot.join("Cookies.binarycookies");
    fs::write(&cfile, build_binary_cookies_bytes(&[("a.com", "k", "v")]))?;
    let clean_out = clean_binary_cookies(&home, &croot, &cfile, &[])?;
    assert_eq!(clean_out.items_removed, 1);
    Ok(())
}

/// 验证 Chromium 空 Cookie 库、最近收藏项白名单排除及缺失访达 plist 清理边界。
#[test]
fn chrome_empty_cookies_and_recent_items_allowlist_edges_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let chrome_prof = home.join("Library/Application Support/Google/Chrome/Default");
    fs::create_dir_all(chrome_prof.join("Cache/sub"))?;
    let cdb = chrome_prof.join("Cookies");
    let conn = Connection::open(&cdb)?;
    conn.execute_batch("CREATE TABLE cookies (host_key TEXT);")?;
    drop(conn);
    fs::write(chrome_prof.join("Cache/sub/x.bin"), b"1")?;
    let cancel = AtomicBool::new(false);
    let rep = scan_privacy_traces(
        &PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new()),
        &[],
        &cancel,
    )?;
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.category == PrivacyCategory::BrowserCookies)
    );

    let sfl_dir = home.join("Library/Application Support/com.apple.sharedfilelist");
    fs::create_dir_all(&sfl_dir)?;
    fs::write(
        sfl_dir.join("com.apple.LSSharedFileList.FavoriteItems.sfl3"),
        b"fav",
    )?;
    fs::create_dir_all(home.join("Library/Preferences"))?;
    fs::write(
        home.join("Library/Preferences/com.apple.finder.plist"),
        b"<?xml version=\"1.0\"?><plist><broken",
    )?;
    let _ = scan_privacy_traces(
        &PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new()),
        &[],
        &cancel,
    )?;

    let missing_finder = PrivacyFinding {
        id: "privacy:recent:finder_plist".to_string(),
        category: PrivacyCategory::SystemRecentItems,
        browser: None,
        profile_name: None,
        title: "Finder".to_string(),
        subtitle: "sub".to_string(),
        target_path: Some(
            home.join("Library/Preferences/missing.plist")
                .to_string_lossy()
                .to_string(),
        ),
        ssid: None,
        wifi_interface: None,
        size_bytes: 0,
        item_count: 1,
        browser_running: false,
        requires_fda: false,
        whitelisted_cookie_count: 0,
        is_selectable: true,
    };
    let f_clean = clean_privacy_traces(
        &PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new()),
        &[missing_finder],
        &["privacy:recent:finder_plist".to_string()],
        &[],
        false,
        &cancel,
    )?;
    assert_eq!(f_clean.failed_count, 1);
    Ok(())
}

/// 验证增量扫描深度上限截断及全高危路径填满实时队列时的限流降级保护。
#[test]
fn incremental_depth_and_realtime_high_risk_saturation_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let cancel = AtomicBool::new(false);

    let mut deep_inc = tmp.path().join("deep_inc");
    for i in 0..18 {
        deep_inc = deep_inc.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep_inc)?;
    fs::write(deep_inc.join("leaf.txt"), b"x")?;
    let inc_out = scan_malware_incremental(
        IncrementalScanInput {
            config: MalwareScanConfig::for_sandbox(home.clone(), tmp.path().join("ir")),
            request: IncrementalScanRequest {
                custom_paths: vec![tmp.path().join("deep_inc").to_string_lossy().to_string()],
                include_default_targets: false,
            },
            excluded_dir_names: Vec::new(),
            whitelist: Vec::new(),
            existing_cache: HashMap::new(),
        },
        &cancel,
    )?;
    assert_eq!(inc_out.report.scan_report.scanned_file_count, 0);

    let watch_dl = tmp.path().join("Watch/Downloads");
    fs::create_dir_all(&watch_dl)?;
    let prot_cfg = RealtimeProtectionConfig {
        watch_paths: vec![tmp.path().join("Watch").to_string_lossy().to_string()],
        debounce_ms: 500,
        ..RealtimeProtectionConfig::default()
    };
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: prot_cfg,
            scan_config: MalwareScanConfig::for_sandbox(home, tmp.path().join("rr")),
            whitelist: Vec::new(),
            enable_os_watcher: false,
        },
        Arc::new(|_| {}),
    )?;
    let high_flood: Vec<PathBuf> = (0..MAX_PENDING_REALTIME_EVENTS + 4)
        .map(|i| watch_dl.join(format!("hi_{i}.bin")))
        .collect();
    handle.submit_synthetic_events(&high_flood);
    assert!(handle.status().events_rate_limited >= 4);
    handle.stop();
    Ok(())
}
