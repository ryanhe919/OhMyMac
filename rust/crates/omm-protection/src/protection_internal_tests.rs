//! 覆盖恶意软件网络拉取、Wi-Fi 命令封装、底层反符号链接文件系统、隔离 I/O 与 ZIP 配额解析的内部白盒测试。

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use omm_domain::{MalwareScanMode, MalwareScanRequest};

use crate::malware_archive::{for_each_zip_member_bounded, is_zip_candidate};
#[cfg(unix)]
use crate::malware_fs::{
    AdvisoryFileLock, enclosing_sealed_app_bundle, ensure_dir_0700_owned,
    evaluate_quarantine_eligibility, open_dir_chain_nofollow, openat_create_exclusive_nofollow,
    openat_readonly_nofollow, os_random_bytes, path_component_to_cstring, unlinkat_best_effort,
    unlinkat_verified_inode, verify_existing_dir_0700_owned,
};
use crate::malware_net::{
    ValidatedHttpsTarget, fetch_https_bundle_bytes_with_curl, parse_validated_https_target,
    resolve_and_pin_public_ip,
};
use crate::malware_scanner::MalwareScanConfig;
use crate::malware_targets::collect_scan_targets;
use crate::quarantine_io::{
    overwrite_and_unlink, read_blob_nofollow, read_target_regular_file_strict,
    write_restored_file_exclusive,
};
#[cfg(target_os = "macos")]
use crate::wifi_history::{remove_preferred_wifi_network_with_bin, scan_wifi_history_with_bin};

type TestResult = Result<(), Box<dyn Error>>;

/// 在临时沙盒中写入带 0755 可执行权限的模拟外部命令脚本。
#[cfg(unix)]
fn write_exec_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// 验证 DNS 公网 IP 固定与 mock curl 规则包拉取（含 IPv4/IPv6 `--resolve`、超限强杀与错误处理）。
#[test]
fn malware_net_dns_pinning_and_curl_fetch_cover_all_paths() -> TestResult {
    let v4_target = parse_validated_https_target("https://1.1.1.1/rules.json")?;
    assert_eq!(
        resolve_and_pin_public_ip(&v4_target)?,
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
    );

    let v6_target = parse_validated_https_target("https://[2606:4700:4700::1111]:8443/rules.json")?;
    assert_eq!(v6_target.port, 8443);
    assert!(resolve_and_pin_public_ip(&v6_target).is_ok());

    let bad_priv_ip = ValidatedHttpsTarget {
        url: "https://127.0.0.1/rules.json".to_string(),
        host: "127.0.0.1".to_string(),
        port: 443,
        host_is_ip: true,
    };
    assert!(resolve_and_pin_public_ip(&bad_priv_ip).is_err());

    let malformed_ip = ValidatedHttpsTarget {
        url: "https://bad/rules.json".to_string(),
        host: "not-an-ip".to_string(),
        port: 443,
        host_is_ip: true,
    };
    assert!(resolve_and_pin_public_ip(&malformed_ip).is_err());

    let ssrf_localhost = ValidatedHttpsTarget {
        url: "https://localhost/rules.json".to_string(),
        host: "localhost".to_string(),
        port: 443,
        host_is_ip: false,
    };
    assert!(resolve_and_pin_public_ip(&ssrf_localhost).is_err());

    let bad_dns = ValidatedHttpsTarget {
        url: "https://nonexistent.ohmymac.invalid/rules.json".to_string(),
        host: "nonexistent.ohmymac.invalid".to_string(),
        port: 443,
        host_is_ip: false,
    };
    assert!(resolve_and_pin_public_ip(&bad_dns).is_err());

    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir_in("/tmp")?;
        let ok_curl = write_exec_script(tmp.path(), "curl_ok", "printf '%s' '{\"ok\":true}'")?;
        let big_curl = write_exec_script(tmp.path(), "curl_big", "printf '%0200d' 0")?;
        let err_curl = write_exec_script(tmp.path(), "curl_err", "echo 'tls error' >&2; exit 22")?;

        let host_target = parse_validated_https_target("https://updates.example.com/rules.json")?;
        let bytes_v4 = fetch_https_bundle_bytes_with_curl(
            &ok_curl,
            &host_target,
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            1024,
        )?;
        assert_eq!(bytes_v4, b"{\"ok\":true}");

        let bytes_v6 = fetch_https_bundle_bytes_with_curl(
            &ok_curl,
            &host_target,
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            1024,
        )?;
        assert_eq!(bytes_v6, b"{\"ok\":true}");

        assert!(
            fetch_https_bundle_bytes_with_curl(
                &big_curl,
                &v4_target,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                32,
            )
            .is_err()
        );
        assert!(
            fetch_https_bundle_bytes_with_curl(
                &err_curl,
                &v4_target,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                1024,
            )
            .is_err()
        );
        assert!(
            fetch_https_bundle_bytes_with_curl(
                &tmp.path().join("missing_curl"),
                &v4_target,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                1024,
            )
            .is_err()
        );
    }
    Ok(())
}

/// 验证 macOS Wi-Fi 扫描与移除命令封装在正常、无网卡、提权跳过、非零失败与缺二进制场景的行为。
#[cfg(target_os = "macos")]
#[test]
fn wifi_history_with_mock_networksetup_covers_scan_and_remove_branches() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let ok_ns = write_exec_script(
        tmp.path(),
        "ns_ok",
        "if [ \"$1\" = \"-listallhardwareports\" ]; then\n\
           printf 'Hardware Port: Wi-Fi\\nDevice: en0\\n'\n\
         elif [ \"$1\" = \"-listpreferredwirelessnetworks\" ]; then\n\
           printf 'Preferred networks on en0:\\n\\tCafe WiFi\\n\\tOffice Net\\n'\n\
         else\n\
           exit 0\n\
         fi",
    )?;
    let no_wifi = write_exec_script(
        tmp.path(),
        "ns_nowifi",
        "printf 'Hardware Port: Ethernet\\nDevice: en5\\n'",
    )?;
    let list_fail = write_exec_script(
        tmp.path(),
        "ns_listfail",
        "if [ \"$1\" = \"-listallhardwareports\" ]; then\n\
           printf 'Hardware Port: AirPort\\nDevice: en1\\n'\n\
         else\n\
           echo 'list failed' >&2; exit 1\n\
         fi",
    )?;
    let ports_fail =
        write_exec_script(tmp.path(), "ns_portsfail", "echo 'ports fail' >&2; exit 1")?;
    let rm_admin = write_exec_script(
        tmp.path(),
        "ns_admin",
        "echo 'Error -3900 not authorized' >&2; exit 1",
    )?;
    let rm_err = write_exec_script(tmp.path(), "ns_rmerr", "echo 'network unknown' >&2; exit 1")?;

    let mut warnings = Vec::new();
    let findings = scan_wifi_history_with_bin(&ok_ns, &mut warnings);
    assert_eq!(findings.len(), 2);
    assert!(warnings.is_empty());

    assert!(scan_wifi_history_with_bin(&no_wifi, &mut warnings).is_empty());
    assert!(scan_wifi_history_with_bin(&list_fail, &mut warnings).is_empty());
    assert!(scan_wifi_history_with_bin(&ports_fail, &mut warnings).is_empty());
    assert!(scan_wifi_history_with_bin(&tmp.path().join("nope"), &mut warnings).is_empty());
    assert!(warnings.len() >= 4);

    let ok_rm = remove_preferred_wifi_network_with_bin(&ok_ns, "w1", "en0", "Cafe WiFi");
    assert!(ok_rm.succeeded);
    let admin_rm = remove_preferred_wifi_network_with_bin(&rm_admin, "w2", "en0", "Cafe WiFi");
    assert!(!admin_rm.succeeded);
    assert!(admin_rm.skipped_reason.is_some());
    let fail_rm = remove_preferred_wifi_network_with_bin(&rm_err, "w3", "en0", "Cafe WiFi");
    assert!(!fail_rm.succeeded);
    assert!(fail_rm.error.is_some());
    let missing_rm =
        remove_preferred_wifi_network_with_bin(&tmp.path().join("nope"), "w4", "en0", "Cafe WiFi");
    assert!(missing_rm.error.is_some());
    Ok(())
}

/// 验证底层反符号链接文件系统原语（flock、0700 目录收敛、getentropy、openat 与 inode 校验删除）。
#[cfg(unix)]
#[test]
fn malware_fs_primitives_cover_locks_0700_openat_sealed_app_and_inode_checks() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    assert!(AdvisoryFileLock::acquire(tmp.path()).is_err());
    let sym_lock = tmp.path().join("sym.lock");
    symlink("/etc/hosts", &sym_lock)?;
    assert!(AdvisoryFileLock::acquire(&sym_lock).is_err());

    let loose_dir = tmp.path().join("vault_dir");
    fs::create_dir_all(&loose_dir)?;
    fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755))?;
    verify_existing_dir_0700_owned(&loose_dir, "test")?;
    assert_eq!(
        fs::metadata(&loose_dir)?.permissions().mode() & 0o7777,
        0o700
    );
    let reg_file = tmp.path().join("not_a_dir");
    fs::write(&reg_file, b"x")?;
    assert!(verify_existing_dir_0700_owned(&reg_file, "test").is_err());
    let sym_dir = tmp.path().join("sym_dir");
    symlink(&loose_dir, &sym_dir)?;
    assert!(verify_existing_dir_0700_owned(&sym_dir, "test").is_err());
    assert!(verify_existing_dir_0700_owned(&tmp.path().join("missing"), "test").is_err());
    ensure_dir_0700_owned(&tmp.path().join("fresh_dir"), "fresh")?;

    assert!(os_random_bytes::<300>().is_err());
    let rnd = os_random_bytes::<32>()?;
    assert!(rnd.iter().any(|&b| b != 0));
    assert!(
        path_component_to_cstring(std::ffi::OsStr::new("bad\0name"), Path::new("/bad")).is_err()
    );

    assert!(open_dir_chain_nofollow(Path::new("rel/dir"), false).is_err());
    assert!(open_dir_chain_nofollow(&tmp.path().join(".."), false).is_err());
    assert!(open_dir_chain_nofollow(&sym_dir, false).is_err());
    #[cfg(target_os = "macos")]
    {
        assert!(open_dir_chain_nofollow(Path::new("/tmp"), true).is_ok());
        assert!(open_dir_chain_nofollow(Path::new("/tmp"), false).is_err());
    }

    let (dir_fd, _) = open_dir_chain_nofollow(&loose_dir, true)?;
    use std::os::fd::AsRawFd;
    let leaf = path_component_to_cstring(std::ffi::OsStr::new("f.bin"), &loose_dir.join("f.bin"))?;
    assert!(openat_readonly_nofollow(dir_fd.as_raw_fd(), &leaf, &loose_dir.join("f.bin")).is_err());
    let created = openat_create_exclusive_nofollow(
        dir_fd.as_raw_fd(),
        &leaf,
        0o600,
        &loose_dir.join("f.bin"),
    )?;
    let meta = created.metadata()?;
    drop(created);
    assert!(
        openat_create_exclusive_nofollow(
            dir_fd.as_raw_fd(),
            &leaf,
            0o600,
            &loose_dir.join("f.bin")
        )
        .is_err()
    );
    assert!(
        unlinkat_verified_inode(
            dir_fd.as_raw_fd(),
            &leaf,
            meta.dev(),
            meta.ino().wrapping_add(1),
            &loose_dir.join("f.bin"),
        )
        .is_err()
    );
    unlinkat_best_effort(dir_fd.as_raw_fd(), &leaf);
    assert!(
        unlinkat_verified_inode(
            dir_fd.as_raw_fd(),
            &leaf,
            meta.dev(),
            meta.ino(),
            &loose_dir.join("f.bin"),
        )
        .is_err()
    );
    Ok(())
}

/// 验证已封签与未封签 `.app` 应用包的隔离资格判定与系统安全守卫联动。
#[cfg(unix)]
#[test]
fn sealed_app_bundle_and_quarantine_eligibility_checks_work() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let unsealed_res = tmp.path().join("Plain.app/Contents/Resources/a.txt");
    fs::create_dir_all(unsealed_res.parent().ok_or("no parent")?)?;
    fs::write(&unsealed_res, b"a")?;
    assert!(enclosing_sealed_app_bundle(&unsealed_res).is_none());
    let (elig_ok, _) = evaluate_quarantine_eligibility(&unsealed_res);
    assert!(elig_ok);

    let seal = tmp
        .path()
        .join("Plain.app/Contents/_CodeSignature/CodeResources");
    fs::create_dir_all(seal.parent().ok_or("no parent")?)?;
    fs::write(&seal, b"seal")?;
    assert!(enclosing_sealed_app_bundle(&unsealed_res).is_some());
    let (elig_sealed, reason) = evaluate_quarantine_eligibility(&unsealed_res);
    assert!(!elig_sealed);
    assert!(reason.is_some());
    let (elig_sys, _) =
        evaluate_quarantine_eligibility(Path::new("/System/Library/CoreServices/x"));
    assert!(!elig_sys);
    Ok(())
}

/// 验证隔离底层 I/O、多块零覆盖销毁、畸形 ZIP 成员配额截断与全模式扫描目标构建。
#[test]
fn quarantine_io_zip_archive_and_target_collector_cover_boundaries() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    assert!(read_target_regular_file_strict(tmp.path()).is_err());
    assert!(write_restored_file_exclusive(Path::new("rel.bin"), b"x", 0o600).is_err());
    assert!(write_restored_file_exclusive(&tmp.path().join("../x"), b"x", 0o600).is_err());

    let canon_tmp = fs::canonicalize(tmp.path())?;
    let existing = canon_tmp.join("exists.bin");
    fs::write(&existing, b"keep")?;
    assert!(write_restored_file_exclusive(&existing, b"new", 0o600).is_err());

    let restored = canon_tmp.join("restored_suid.bin");
    write_restored_file_exclusive(&restored, b"hello", 0o4755)?;
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&restored)?.permissions().mode() & 0o7777,
        0o0755
    );

    assert!(read_blob_nofollow(tmp.path(), 1024).is_err());
    assert!(read_blob_nofollow(&existing, 2).is_err());
    #[cfg(unix)]
    {
        let sym = tmp.path().join("sym.qbin");
        symlink(&existing, &sym)?;
        assert!(read_blob_nofollow(&sym, 1024).is_err());
        assert!(overwrite_and_unlink(&sym).is_err());
    }
    assert!(overwrite_and_unlink(tmp.path()).is_err());
    overwrite_and_unlink(&tmp.path().join("already_missing.qbin"))?;

    let multi_chunk = tmp.path().join("multi_chunk.qbin");
    fs::write(&multi_chunk, vec![0xABu8; 100_000])?;
    overwrite_and_unlink(&multi_chunk)?;
    assert!(!multi_chunk.exists());

    assert!(!is_zip_candidate(
        Path::new("a.txt"),
        b"PK\x03\x0401234567890123456789"
    ));
    let (n_over, trunc_over) =
        for_each_zip_member_bounded(&vec![0u8; 16 * 1024 * 1024 + 1], |_, _| Ok(true))?;
    assert_eq!(n_over, 0);
    assert!(trunc_over);
    let (n_bad, trunc_bad) = for_each_zip_member_bounded(b"not a zip", |_, _| Ok(true))?;
    assert_eq!((n_bad, trunc_bad), (0, false));

    let mut cfg =
        MalwareScanConfig::for_sandbox(tmp.path().to_path_buf(), tmp.path().join("rules"));
    cfg.include_host_system_targets = true;
    let chrome_p1 = tmp
        .path()
        .join("Library/Application Support/Google/Chrome/Profile 1/Extensions");
    fs::create_dir_all(&chrome_p1)?;
    let req = MalwareScanRequest {
        mode: MalwareScanMode::Deep,
        custom_paths: vec!["   ".to_string(), tmp.path().to_string_lossy().to_string()],
        include_default_targets: true,
    };
    let targets = collect_scan_targets(&cfg, &req);
    assert!(targets.contains(&chrome_p1));
    assert!(targets.iter().any(|p| p.ends_with("Library/Scripts")));
    Ok(())
}
