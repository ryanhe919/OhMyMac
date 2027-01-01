//! 补充覆盖隔离 I/O 权限异常、畸形 Cookie UTF-8/NUL 边界、网络 URL 混淆细节与实时管线白名单跳过的白盒测试。

use std::collections::HashSet;
use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use omm_domain::{
    MalwareScanMode, MalwareWhitelistEntry, MalwareWhitelistMatchKind, PrivacyCategory,
    PrivacyFinding, RealtimeProtectionConfig,
};

use crate::malware_crypto::{hex_decode, sha256_hex};
use crate::malware_net::validate_https_update_url;
use crate::malware_scanner::MalwareScanConfig;
use crate::malware_signatures::compile_baseline_ruleset;
use crate::malware_worker::{ParallelScanShared, inspect_file_batch_parallel};
use crate::path_safety::remove_safe_target;
use crate::quarantine_io::{
    overwrite_and_unlink, read_blob_nofollow, read_target_regular_file_strict,
    write_restored_file_exclusive,
};
use crate::realtime::{
    FilterDecision, RealtimeMonitorConfig, RealtimeMonitorHandle, RealtimePathFilter,
};
use crate::safari_cookies::{
    build_binary_cookies_bytes, clean_binary_cookies, inspect_binary_cookies,
};
use crate::{PrivacyScanConfig, clean_privacy_traces, scan_privacy_traces};

type TestResult = Result<(), Box<dyn Error>>;

const EICAR_HEX: &str = "58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a"; // 标准 68 字节 EICAR 测试样本十六进制

/// 验证隔离底层读写与销毁在只读权限、不可访问父目录、根路径及 SIP 路径上的防御分支。
#[test]
fn quarantine_io_permission_and_path_defenses_cover_remaining_edges() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    assert!(read_target_regular_file_strict(Path::new("/")).is_err());
    assert!(read_target_regular_file_strict(Path::new("rel_file.bin")).is_err());
    assert!(
        write_restored_file_exclusive(Path::new("/System/Library/blocked"), b"x", 0o600).is_err()
    );

    #[cfg(unix)]
    {
        let locked_blob = tmp.path().join("locked.qbin");
        fs::write(&locked_blob, b"secret")?;
        fs::set_permissions(&locked_blob, fs::Permissions::from_mode(0o000))?;
        let r_err = read_blob_nofollow(&locked_blob, 1024);
        fs::set_permissions(&locked_blob, fs::Permissions::from_mode(0o400))?;
        let w_err = overwrite_and_unlink(&locked_blob);
        fs::set_permissions(&locked_blob, fs::Permissions::from_mode(0o600))?;
        assert!(r_err.is_err());
        assert!(w_err.is_err());

        let locked_dir = tmp.path().join("no_stat_dir");
        fs::create_dir_all(&locked_dir)?;
        let inner = locked_dir.join("inner.qbin");
        fs::write(&inner, b"x")?;
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000))?;
        let meta_err = overwrite_and_unlink(&inner);
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700))?;
        assert!(meta_err.is_err());

        let sym_parent = tmp.path().join("sym_parent");
        let real_parent = tmp.path().join("real_parent");
        fs::create_dir_all(&real_parent)?;
        symlink(&real_parent, &sym_parent)?;
        assert!(
            write_restored_file_exclusive(&sym_parent.join("restored.bin"), b"a", 0o600).is_err()
        );

        let home = tmp.path().join("rm_tree_home");
        let root = home.join("Library/Caches");
        let bad_sub = root.join("target_dir/unreadable_child");
        fs::create_dir_all(&bad_sub)?;
        fs::set_permissions(&bad_sub, fs::Permissions::from_mode(0o000))?;
        let rm_err = remove_safe_target(&home, &root, &root.join("target_dir"));
        fs::set_permissions(&bad_sub, fs::Permissions::from_mode(0o700))?;
        assert!(rm_err.is_err());
    }
    Ok(())
}

/// 验证 BinaryCookies 无 NUL 终止、非法 UTF-8 域名、多页清理及 HTTPS URL 边界矩阵。
#[test]
fn binary_cookies_utf8_nul_multipage_and_url_obfuscation_edges_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let mut rec_no_nul = vec![0u8; 64];
    rec_no_nul[0..4].copy_from_slice(&64u32.to_le_bytes());
    rec_no_nul[16..20].copy_from_slice(&56u32.to_le_bytes());
    rec_no_nul[56..64].fill(b'a');
    let page_no_nul = [
        &[0x00u8, 0x00, 0x01, 0x00][..],
        &1u32.to_le_bytes(),
        &16u32.to_le_bytes(),
        &0u32.to_le_bytes(),
        &rec_no_nul,
    ]
    .concat();
    let p_nul = tmp.path().join("no_nul.bc");
    fs::write(
        &p_nul,
        [
            b"cook".as_slice(),
            &1u32.to_be_bytes(),
            &(page_no_nul.len() as u32).to_be_bytes(),
            &page_no_nul,
        ]
        .concat(),
    )?;
    assert_eq!(inspect_binary_cookies(&p_nul, &[])?, None);

    let mut rec_bad_utf8 = rec_no_nul;
    rec_bad_utf8[56] = 0xFF;
    rec_bad_utf8[57] = 0xFE;
    rec_bad_utf8[58] = 0x00;
    let page_utf8 = [
        &[0x00u8, 0x00, 0x01, 0x00][..],
        &1u32.to_le_bytes(),
        &16u32.to_le_bytes(),
        &0u32.to_le_bytes(),
        &rec_bad_utf8,
    ]
    .concat();
    let p_utf8 = tmp.path().join("bad_utf8.bc");
    fs::write(
        &p_utf8,
        [
            b"cook".as_slice(),
            &1u32.to_be_bytes(),
            &(page_utf8.len() as u32).to_be_bytes(),
            &page_utf8,
        ]
        .concat(),
    )?;
    assert_eq!(inspect_binary_cookies(&p_utf8, &[])?, None);

    let home = tmp.path().join("h");
    let croot = home.join("Library/Cookies");
    fs::create_dir_all(&croot)?;
    let empty_bc = croot.join("Cookies.binarycookies");
    fs::write(&empty_bc, build_binary_cookies_bytes(&[]))?;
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
    let _ = clean_binary_cookies(&home, &croot, &empty_bc, &[])?;

    for bad in [
        "https://[]/a",
        "https://[2606:4700:4700::1111]:/a",
        "https://0X7f.0.0.1/a",
        "https://localhost./a",
        "https://10.0.0.1/a",
        "https://172.16.0.1/a",
        "https://192.168.1.1/a",
        "https://169.254.1.1/a",
        "https://255.255.255.255/a",
    ] {
        assert!(validate_https_update_url(bad).is_err());
    }
    assert!(validate_https_update_url("https://1.2.3.4.5.example.com/a").is_ok());
    Ok(())
}

/// 验证工作线程预算/排除分支、最近记录只读删除失败、Chromium 无权限与实时哈希白名单跳过。
#[test]
fn worker_excluded_recent_ro_chrome_denied_and_realtime_hash_wl_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let cancel = AtomicBool::new(false);
    let ruleset = compile_baseline_ruleset()?;
    let empty_set = HashSet::new();
    let noop = |_: omm_domain::ScanProgressEvent| {};
    let excl = vec![fs::canonicalize(tmp.path())?];
    let f_excl = tmp.path().join("excl.bin");
    fs::write(&f_excl, b"x")?;

    let shared_excl = ParallelScanShared {
        mode: MalwareScanMode::Quick,
        ruleset: &ruleset,
        whitelist_hashes: &empty_set,
        whitelist_paths: &empty_set,
        excluded_dirs: &excl,
        cancel_flag: &cancel,
        on_progress: &noop,
        started: Instant::now(),
        max_files_budget: None,
        max_duration_budget: None,
        budget_reached: AtomicBool::new(false),
        scanned_file_count: std::sync::atomic::AtomicU64::new(0),
        scanned_archive_entries: std::sync::atomic::AtomicU64::new(0),
        skipped_whitelisted_count: std::sync::atomic::AtomicU64::new(0),
        restricted_dir_count: std::sync::atomic::AtomicU32::new(0),
        discovered_threats_count: std::sync::atomic::AtomicU32::new(0),
    };
    inspect_file_batch_parallel(
        &shared_excl,
        &[f_excl, tmp.path().join("missing.bin")],
        0,
        1,
        &mut Vec::new(),
        &mut Vec::new(),
    )?;
    shared_excl
        .budget_reached
        .store(true, std::sync::atomic::Ordering::Relaxed);
    inspect_file_batch_parallel(
        &shared_excl,
        &[tmp.path().join("missing2.bin")],
        0,
        1,
        &mut Vec::new(),
        &mut Vec::new(),
    )?;

    #[cfg(unix)]
    {
        let home = tmp.path().join("priv_ro");
        let sfl = home.join("Library/Application Support/com.apple.sharedfilelist");
        fs::create_dir_all(&sfl)?;
        let sfl_file = sfl.join("com.apple.LSSharedFileList.RecentDocuments.sfl2");
        fs::write(&sfl_file, b"doc")?;
        let finding = PrivacyFinding {
            id: "r-sfl".to_string(),
            category: PrivacyCategory::SystemRecentItems,
            browser: None,
            profile_name: None,
            title: "Recent".to_string(),
            subtitle: "sub".to_string(),
            target_path: Some(sfl_file.to_string_lossy().to_string()),
            ssid: None,
            wifi_interface: None,
            size_bytes: 3,
            item_count: 1,
            browser_running: false,
            requires_fda: false,
            whitelisted_cookie_count: 0,
            is_selectable: true,
        };
        fs::set_permissions(&sfl, fs::Permissions::from_mode(0o500))?;
        let res = clean_privacy_traces(
            &PrivacyScanConfig::for_sandbox(home.clone(), HashSet::new()),
            &[finding],
            &["r-sfl".to_string()],
            &[],
            false,
            &cancel,
        )?;
        fs::set_permissions(&sfl, fs::Permissions::from_mode(0o700))?;
        assert_eq!(res.failed_count, 1);

        let chrome_root = home.join("Library/Application Support/Google/Chrome");
        fs::create_dir_all(&chrome_root)?;
        fs::set_permissions(&chrome_root, fs::Permissions::from_mode(0o000))?;
        let _ = scan_privacy_traces(
            &PrivacyScanConfig::for_sandbox(home, HashSet::new()),
            &[],
            &cancel,
        )?;
        fs::set_permissions(&chrome_root, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 验证实时管线 SHA-256 白名单忽略与符号链接别名落入内部/构建目录的二次过滤判定。
#[test]
fn realtime_hash_whitelist_and_canonical_alias_exclusions_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let watch = tmp.path().join("rt_watch");
    let internal = watch.join("internal");
    let target_build = watch.join("target");
    fs::create_dir_all(&internal)?;
    fs::create_dir_all(&target_build)?;
    let eicar = hex_decode(EICAR_HEX)?;
    let hash_wl_file = watch.join("hash_wl.bin");
    fs::write(&hash_wl_file, &eicar)?;
    let prot_cfg = RealtimeProtectionConfig {
        watch_paths: vec![watch.to_string_lossy().to_string()],
        debounce_ms: 50,
        ..RealtimeProtectionConfig::default()
    };
    let mut handle = RealtimeMonitorHandle::start(
        RealtimeMonitorConfig {
            protection_config: prot_cfg,
            scan_config: MalwareScanConfig::for_sandbox(
                tmp.path().to_path_buf(),
                tmp.path().join("r7"),
            ),
            whitelist: vec![MalwareWhitelistEntry {
                id: "hwl".to_string(),
                match_kind: MalwareWhitelistMatchKind::Sha256,
                value: sha256_hex(&eicar),
                note: None,
                created_at_epoch_secs: 1,
            }],
            enable_os_watcher: false,
        },
        Arc::new(|_| {}),
    )?;
    handle.submit_synthetic_events(&[hash_wl_file]);
    assert!(handle.wait_until_idle(Duration::from_secs(2)));
    assert_eq!(handle.status().threats_detected, 0);
    handle.stop();

    #[cfg(unix)]
    {
        let alias_int = tmp.path().join("alias_internal");
        let alias_bld = tmp.path().join("alias_build");
        symlink(&internal, &alias_int)?;
        symlink(&target_build, &alias_bld)?;
        let f_in = internal.join("a.bin");
        let f_bl = target_build.join("b.bin");
        fs::write(&f_in, b"a")?;
        fs::write(&f_bl, b"b")?;
        let filter = RealtimePathFilter::new(vec![watch], vec![internal], &[]);
        assert_eq!(
            filter.classify_path(&alias_int.join("a.bin")),
            FilterDecision::ExcludedInternal
        );
        assert_eq!(
            filter.classify_path(&alias_bld.join("b.bin")),
            FilterDecision::ExcludedBuildOrTemp
        );
    }
    Ok(())
}
