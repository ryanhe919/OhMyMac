//! 系统化覆盖下载杂乱归类、照片/iMovie 媒体缓存与外置卷安全边界的正负例与异常场景。

use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_cleanup::downloads_clutter::{
    classify_download_item_kind, classify_download_source, parse_quarantine_xattr,
    parse_where_froms_plist, scan_custom_root_downloads_in_with_cancel, scan_downloads_clutter,
    scan_downloads_clutter_in, scan_downloads_clutter_in_with_cancel,
};
use omm_cleanup::external_volumes::{
    discover_external_volumes, discover_external_volumes_under, validate_clutter_scan_root,
    validate_clutter_scan_root_with_volumes_root, validate_external_volume_path_under,
};
use omm_cleanup::media_versions::{scan_media_and_versions, scan_media_and_versions_in};
use omm_domain::{
    CleanupActionKind, CleanupConfig, CleanupRiskLevel, DomainError, DownloadItemKind,
    DownloadSourceKind, MacOsSafetyGuard,
};

type TestResult = Result<(), Box<dyn Error>>;

/// 创建父目录并写入指定字节长度的测试文件。
fn write_bytes(path: &Path, size: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, vec![0x5Au8; size])?;
    Ok(())
}

/// 验证下载来源分类覆盖全部浏览器/聊天/邮件代理名称、URL 域名、协议与兜底标签。
#[test]
fn downloads_source_and_kind_classifiers_cover_all_agents_and_urls() {
    assert!(parse_where_froms_plist(&[]).is_empty());
    assert!(parse_where_froms_plist(b"not-a-plist").is_empty());
    assert!(
        parse_where_froms_plist(b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>")
            .is_empty()
    );

    assert!(parse_quarantine_xattr("").is_none());
    assert!(parse_quarantine_xattr("0083;1234").is_none());
    let parsed_q = parse_quarantine_xattr("0083;65f0a000;Google Chrome\0;UUID");
    assert!(parsed_q.is_some());
    if let Some(meta) = parsed_q {
        assert_eq!(meta.flags, "0083");
        assert!(meta.timestamp_secs.is_some());
        assert_eq!(meta.agent_name.as_deref(), Some("Google Chrome"));
    }

    let agent_cases = [
        ("Safari", DownloadSourceKind::Safari),
        ("Google Chrome", DownloadSourceKind::Chrome),
        ("Brave Browser", DownloadSourceKind::Chrome),
        ("Arc", DownloadSourceKind::Arc),
        ("Microsoft Edge", DownloadSourceKind::Edge),
        ("Firefox", DownloadSourceKind::Firefox),
        ("Slack", DownloadSourceKind::Slack),
        ("微信", DownloadSourceKind::WeChat),
        ("Spark Mail", DownloadSourceKind::Mail),
        ("sharingd", DownloadSourceKind::AirDrop),
        ("storedownloadd", DownloadSourceKind::AppStoreOrInstaller),
    ];
    for (agent, expected) in agent_cases {
        let (kind, _) = classify_download_source(Some(agent), &[]);
        assert_eq!(kind, expected, "agent mismatch: {agent}");
    }

    let url_cases = [
        ("airdrop://peer/item", DownloadSourceKind::AirDrop),
        ("mailto:user@example.com", DownloadSourceKind::Mail),
        (
            "https://files.slack.com/t1/doc.pdf",
            DownloadSourceKind::Slack,
        ),
        (
            "https://weixin.qq.com/dl/file.zip",
            DownloadSourceKind::WeChat,
        ),
        (
            "https://mail.google.com/mail/u/0/att",
            DownloadSourceKind::Mail,
        ),
        (
            "https://updates.cdn-apple.com/pkg.dmg",
            DownloadSourceKind::AppStoreOrInstaller,
        ),
    ];
    for (url, expected) in url_cases {
        let (kind, _) = classify_download_source(None, &[url.to_string()]);
        assert_eq!(kind, expected, "url mismatch: {url}");
    }

    let (custom_agent_kind, custom_agent_label) = classify_download_source(Some("curl"), &[]);
    assert_eq!(custom_agent_kind, DownloadSourceKind::DirectOrUnknown);
    assert_eq!(custom_agent_label, "curl");

    let (host_kind, host_label) = classify_download_source(
        None,
        &["https://user@downloads.example.org:8443/a.bin".into()],
    );
    assert_eq!(host_kind, DownloadSourceKind::DirectOrUnknown);
    assert_eq!(host_label, "downloads.example.org");

    let (empty_kind, _) = classify_download_source(None, &["invalid-no-scheme".into()]);
    assert_eq!(empty_kind, DownloadSourceKind::DirectOrUnknown);

    assert_eq!(
        classify_download_item_kind(Path::new("a.dmg")),
        DownloadItemKind::Installer
    );
    assert_eq!(
        classify_download_item_kind(Path::new("a.zip")),
        DownloadItemKind::Archive
    );
    assert_eq!(
        classify_download_item_kind(Path::new("a.pdf")),
        DownloadItemKind::Document
    );
    assert_eq!(
        classify_download_item_kind(Path::new("a.mp4")),
        DownloadItemKind::Media
    );
    assert_eq!(
        classify_download_item_kind(Path::new("a.bin")),
        DownloadItemKind::Other
    );
}

/// 验证下载杂乱目录扫描处理取消信号、子目录包、跳过项、忽略规则与自定义 Downloads 子目录。
#[test]
fn downloads_clutter_scan_handles_cancel_subdirs_ignores_and_custom_downloads() -> TestResult {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let root = fs::canonicalize(tmp.path())?;
    let downloads = root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    write_bytes(&downloads.join("report.pdf"), 8_192)?;
    write_bytes(&downloads.join("PlainFolder/inner.txt"), 4_096)?;
    write_bytes(&downloads.join("Setup.pkg/Contents/Info.plist"), 2_048)?;
    write_bytes(&downloads.join("ignored.zip"), 4_096)?;
    write_bytes(&downloads.join(".DS_Store"), 128)?;
    write_bytes(&downloads.join("partial.crdownload"), 128)?;
    symlink(downloads.join("report.pdf"), downloads.join("link.pdf"))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths
        .push(downloads.join("ignored.zip").to_string_lossy().to_string());

    let cancelled = AtomicBool::new(true);
    assert!(
        scan_downloads_clutter_in_with_cancel(
            &downloads,
            &cfg,
            &MacOsSafetyGuard,
            Some(&cancelled)
        )
        .is_empty()
    );
    assert!(scan_downloads_clutter_in(&root.join("NoSuchDir"), &cfg, &MacOsSafetyGuard).is_empty());

    let items = scan_downloads_clutter_in(&downloads, &cfg, &MacOsSafetyGuard);
    assert_eq!(items.len(), 3);
    assert!(
        items
            .iter()
            .any(|i| i.title == "PlainFolder" && i.item_kind == DownloadItemKind::Other)
    );
    assert!(
        items
            .iter()
            .any(|i| i.title == "Setup.pkg" && i.item_kind == DownloadItemKind::Installer)
    );
    assert!(items.iter().all(|i| i.title != "ignored.zip"));
    assert!(items.iter().all(|i| i.title != "partial.crdownload"));

    let custom_items =
        scan_custom_root_downloads_in_with_cancel(&root, &cfg, &MacOsSafetyGuard, None);
    assert_eq!(custom_items.len(), 3);
    let prev_home = std::env::var_os("HOME");
    unsafe { std::env::set_var("HOME", &root) };
    let default_items = scan_downloads_clutter(&cfg);
    unsafe {
        if let Some(prev) = prev_home {
            std::env::set_var("HOME", prev);
        } else {
            std::env::remove_var("HOME");
        }
    }
    assert_eq!(default_items.len(), 3);
    Ok(())
}

/// 在 macOS 上写入真实扩展属性验证 `getxattr` 读取与来源时间戳解析。
#[cfg(target_os = "macos")]
#[test]
fn downloads_clutter_reads_real_macos_xattrs_from_temp_file() -> TestResult {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir_in("/tmp")?;
    let downloads = fs::canonicalize(tmp.path())?.join("Downloads");
    fs::create_dir_all(&downloads)?;
    let target = downloads.join("archive.zip");
    write_bytes(&target, 4_096)?;

    let mut plist_bytes = Vec::new();
    plist::to_writer_binary(
        &mut plist_bytes,
        &plist::Value::Array(vec![plist::Value::String(
            "https://files.slack.com/t1/archive.zip".to_string(),
        )]),
    )?;
    let quarantine_val = b"0083;65f0a000;Safari;11111111-2222-3333-4444-555555555555";

    let c_path = CString::new(target.as_os_str().as_bytes())?;
    let c_wf = CString::new("com.apple.metadata:kMDItemWhereFroms")?;
    let c_q = CString::new("com.apple.quarantine")?;
    unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_wf.as_ptr(),
            plist_bytes.as_ptr().cast(),
            plist_bytes.len(),
            0,
            0,
        );
        libc::setxattr(
            c_path.as_ptr(),
            c_q.as_ptr(),
            quarantine_val.as_ptr().cast(),
            quarantine_val.len(),
            0,
            0,
        );
    }

    let cfg = CleanupConfig::default_macos();
    let items = scan_downloads_clutter_in(&downloads, &cfg, &MacOsSafetyGuard);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].source_kind, DownloadSourceKind::Safari);
    assert_eq!(
        items[0].where_from_url.as_deref(),
        Some("https://files.slack.com/t1/archive.zip")
    );
    Ok(())
}

/// 验证照片权限受限、iMovie 渲染缓存只读提示及文档版本忽略/不可读/符号链接边界。
#[test]
fn media_versions_covers_imovie_render_advisories_photos_sub_fda_and_doc_edges() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;

    let photos_lib = home.join("Pictures/Photos Library.photoslibrary");
    let locked_cache = photos_lib.join("resources/caches");
    let small_analysis = photos_lib.join("private/com.apple.photoanalysisd/caches");
    let ignored_libd = photos_lib.join("private/com.apple.photolibraryd/caches");
    write_bytes(&locked_cache.join("a.bin"), 16_384)?;
    write_bytes(&small_analysis.join("tiny.bin"), 64)?;
    write_bytes(&ignored_libd.join("b.bin"), 16_384)?;
    fs::set_permissions(&locked_cache, fs::Permissions::from_mode(0o000))?;

    let imovie = home.join("Movies/iMovie Library.imovielibrary");
    write_bytes(&imovie.join("Trip2025/Render Files/r1.mov"), 16_384)?;
    write_bytes(&imovie.join("IgnoredEvent/Render Files/r2.mov"), 16_384)?;
    write_bytes(&imovie.join("TinyEvent/Render Files/r3.mov"), 64)?;
    fs::create_dir_all(imovie.join("LinkEvent"))?;
    symlink(
        imovie.join("Trip2025/Render Files"),
        imovie.join("LinkEvent/Render Files"),
    )?;

    let doc_link = home.join("DocRevLink");
    let doc_unreadable = home.join("DocRevLocked");
    let doc_small = home.join("DocRevSmall");
    write_bytes(&doc_unreadable.join("d.bin"), 16_384)?;
    write_bytes(&doc_small.join("s.bin"), 64)?;
    symlink(&doc_small, &doc_link)?;
    fs::set_permissions(&doc_unreadable, fs::Permissions::from_mode(0o000))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths
        .push(ignored_libd.to_string_lossy().to_string());
    cfg.ignored_paths
        .push("advisory:imovie_render:IgnoredEvent".to_string());

    let output = scan_media_and_versions_in(
        &home,
        &[
            home.join("DocRevMissing"),
            doc_link,
            doc_unreadable.clone(),
            doc_small,
        ],
        &cfg,
        12_000,
        12_000,
    );

    fs::set_permissions(&locked_cache, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&doc_unreadable, fs::Permissions::from_mode(0o755))?;

    assert!(!output.warnings.is_empty());
    assert!(
        output
            .items
            .iter()
            .any(|i| i.id == "media:photos_fda_required")
    );
    assert!(output.items.iter().any(|i| {
        i.title == "iMovie 渲染缓存 · Trip2025"
            && i.risk == CleanupRiskLevel::Protected
            && i.action == CleanupActionKind::AdvisoryOnly
    }));
    assert!(
        output
            .items
            .iter()
            .all(|i| !i.title.contains("IgnoredEvent") && !i.title.contains("TinyEvent"))
    );

    let mut ignored_doc_cfg = CleanupConfig::default_macos();
    ignored_doc_cfg
        .ignored_paths
        .push("advisory:document_revisions".to_string());
    let suppressed_doc = scan_media_and_versions_in(&home, &[], &ignored_doc_cfg, 1, 1);
    assert!(
        suppressed_doc
            .items
            .iter()
            .all(|i| i.id != "advisory:document_revisions")
    );
    let _ = scan_media_and_versions(&cfg);
    Ok(())
}

/// 验证外置卷发现与单个卷路径安全校验拦截空路径、根目录、非目录与越界父路径。
#[test]
fn external_volume_discovery_and_direct_path_validation_enforce_bounds() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let fake_vols = root.join("Volumes");
    let ext_vol = fake_vols.join("MySSD");
    let outside = root.join("OutsideTarget");
    fs::create_dir_all(&ext_vol)?;
    fs::create_dir_all(&outside)?;
    fs::write(fake_vols.join("plain_file"), b"not-a-dir")?;

    assert!(discover_external_volumes_under(&root.join("NoSuchVolumes"), false).is_empty());
    assert!(discover_external_volumes_under(&fake_vols, true).is_empty());
    let discovered = discover_external_volumes_under(&fake_vols, false);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "MySSD");
    let _ = discover_external_volumes();

    assert!(matches!(
        validate_external_volume_path_under("   ", &fake_vols),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        validate_external_volume_path_under("/", &fake_vols),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        validate_external_volume_path_under("///", &fake_vols),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        validate_external_volume_path_under(
            &fake_vols.join("Missing").to_string_lossy(),
            &fake_vols
        ),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        validate_external_volume_path_under(
            &fake_vols.join("plain_file").to_string_lossy(),
            &fake_vols
        ),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        validate_external_volume_path_under(&outside.to_string_lossy(), &fake_vols),
        Err(DomainError::ProtectedPath { .. })
    ));
    Ok(())
}

/// 验证杂乱整理扫描根目录校验拦截外置卷根、同挂载设备、非目录与符号链接跨卷逃逸。
#[test]
fn clutter_scan_root_validation_rejects_symlinks_same_mount_and_escapes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let fake_vols = root.join("Volumes");
    let ext_vol = fake_vols.join("MySSD");
    let outside = root.join("OutsideTarget");
    fs::create_dir_all(&ext_vol)?;
    fs::create_dir_all(&outside)?;
    fs::write(fake_vols.join("plain_file"), b"not-a-dir")?;
    symlink(&outside, ext_vol.join("escape_dir"))?;
    symlink(&outside, root.join("sym_scan_root"))?;

    assert!(matches!(
        validate_clutter_scan_root_with_volumes_root(
            &fake_vols.to_string_lossy(),
            &fake_vols,
            false,
            &MacOsSafetyGuard
        ),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        validate_clutter_scan_root_with_volumes_root(
            &ext_vol.to_string_lossy(),
            &fake_vols,
            true,
            &MacOsSafetyGuard
        ),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        validate_clutter_scan_root_with_volumes_root(
            &ext_vol.join("escape_dir").to_string_lossy(),
            &fake_vols,
            false,
            &MacOsSafetyGuard
        ),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(matches!(
        validate_clutter_scan_root_with_volumes_root(
            &root.join("NoSuchRoot").to_string_lossy(),
            &fake_vols,
            false,
            &MacOsSafetyGuard
        ),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        validate_clutter_scan_root_with_volumes_root(
            &fake_vols.join("plain_file").to_string_lossy(),
            &fake_vols,
            false,
            &MacOsSafetyGuard
        ),
        Err(DomainError::InvalidArgument(_))
    ));
    assert!(matches!(
        validate_clutter_scan_root_with_volumes_root(
            &root.join("sym_scan_root").to_string_lossy(),
            &fake_vols,
            false,
            &MacOsSafetyGuard
        ),
        Err(DomainError::ProtectedPath { .. })
    ));

    let valid_root = validate_clutter_scan_root(&outside.to_string_lossy(), &MacOsSafetyGuard)?;
    assert_eq!(valid_root, outside);
    Ok(())
}
