//! 补充验证 omm-cloud 本地挂载发现、云端 JSON 解析、OAuth 安全边界与远端分析的完整正负例覆盖。

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use omm_cloud::{
    MAX_REMOTE_JSON_BYTES, all_oauth_provider_descriptors, analyze_remote_cloud_files,
    classify_file_provider_mount, compute_age_days, parse_remote_cloud_files_page_json,
    parse_remote_cloud_quota_json, parse_rfc3339_epoch_secs, redact_sensitive_text,
    scan_cloud_storage_default, scan_cloud_storage_in_home, validate_oauth_client_id,
    validate_pkce_verifier, validate_provider_endpoint_url, validate_redirect_uri,
    validate_remote_file_id,
};
use omm_domain::{
    CloudProviderKind, CloudScanRequest, RemoteCloudDuplicateMatchKind, RemoteCloudFile,
    RemoteCloudProvider, RemoteCloudQuota, RemoteCloudScanConfig,
};

type TestResult = Result<(), Box<dyn Error>>;

const REFERENCE_NOW_SECS: i64 = 1_766_550_000; // 远端云盘解析与闲置天数测试固定基准时间戳

/// 向测试临时目录中的目标文件写入固定字节载荷以确保物理磁盘块分配。
fn write_payload(path: &Path, byte_len: usize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(&vec![0x3Cu8; byte_len])?;
    file.sync_all()?;
    Ok(())
}

/// 验证 Google Drive、OneDrive 与 Dropbox 配额与分页解析的正负例及容错回退分支。
#[test]
fn unit_remote_parsers_quota_and_page_fallbacks_and_errors() -> TestResult {
    assert!(parse_remote_cloud_quota_json(RemoteCloudProvider::GoogleDrive, "   ").is_err());
    assert!(
        parse_remote_cloud_quota_json(RemoteCloudProvider::GoogleDrive, "{invalid json").is_err()
    );
    assert!(
        parse_remote_cloud_quota_json(RemoteCloudProvider::GoogleDrive, r#"{"user":{}}"#).is_err()
    );

    let g_quota = parse_remote_cloud_quota_json(
        RemoteCloudProvider::GoogleDrive,
        r#"{
            "user": {"emailAddress": "alice@example.com", "displayName": "   "},
            "storageQuota": {"usage": true, "usageInDrive": 4096, "limit": "8192", "usageInDriveTrash": 512}
        }"#,
    )?;
    assert_eq!(g_quota.account_display_name, "alice@example.com");
    assert_eq!(g_quota.used_bytes, 4096);
    assert_eq!(g_quota.total_bytes, 8192);
    assert_eq!(g_quota.trash_bytes, 512);

    assert!(
        parse_remote_cloud_files_page_json(
            RemoteCloudProvider::GoogleDrive,
            "{bad",
            REFERENCE_NOW_SECS
        )
        .is_err()
    );
    let g_page = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::GoogleDrive,
        r#"{
            "files": [
                {"id": "folder1", "name": "Docs", "mimeType": "application/vnd.google-apps.folder"},
                {"id": "   ", "name": "missing-id.bin", "size": "10"},
                {"id": "g1", "name": "   ", "size": 100, "sha256Checksum": "AABB", "md5Checksum": "1122"},
                {"id": "g2", "name": "md5.bin", "size": "200", "md5Checksum": "CCDD"}
            ],
            "nextPageToken": "  "
        }"#,
        REFERENCE_NOW_SECS,
    )?;
    assert_eq!(g_page.warnings.len(), 1);
    assert!(!g_page.has_more);
    assert_eq!(g_page.files.len(), 2);
    assert_eq!(g_page.files[0].name, "g1");
    assert_eq!(g_page.files[0].content_hash.as_deref(), Some("sha256:aabb"));
    assert_eq!(g_page.files[1].content_hash.as_deref(), Some("md5:ccdd"));

    assert!(parse_remote_cloud_quota_json(RemoteCloudProvider::OneDrive, "{bad").is_err());
    assert!(parse_remote_cloud_quota_json(RemoteCloudProvider::OneDrive, r#"{}"#).is_err());
    let od_quota = parse_remote_cloud_quota_json(
        RemoteCloudProvider::OneDrive,
        r#"{
            "owner": {"user": {"userPrincipalName": "upn@contoso.com", "displayName": ""}},
            "quota": {"used": 100, "total": 500, "deleted": 20}
        }"#,
    )?;
    assert_eq!(od_quota.account_email, "upn@contoso.com");
    assert_eq!(od_quota.account_display_name, "upn@contoso.com");

    assert!(
        parse_remote_cloud_files_page_json(
            RemoteCloudProvider::OneDrive,
            "{bad",
            REFERENCE_NOW_SECS
        )
        .is_err()
    );
    let od_page = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::OneDrive,
        r#"{
            "value": [
                {"id": "d1", "deleted": {}},
                {"id": "", "name": "no-id.txt", "size": 10},
                {"id": "od1", "name": "sha256.bin", "size": 50, "file": {"hashes": {"sha256Hash": "ABCD"}}},
                {"id": "od2", "name": "sha1.bin", "size": 60, "parentReference": {"path": "/drive/root:"}, "file": {"hashes": {"sha1Hash": "EF01"}}},
                {"id": "od3", "name": "nohash.bin", "size": 70, "parentReference": {"path": "/drive/root:/Work/"}, "file": {"hashes": {}}}
            ]
        }"#,
        REFERENCE_NOW_SECS,
    )?;
    assert_eq!(od_page.warnings.len(), 1);
    assert_eq!(od_page.files.len(), 3);
    assert_eq!(od_page.files[0].path_display, "/sha256.bin");
    assert_eq!(
        od_page.files[0].content_hash.as_deref(),
        Some("sha256:abcd")
    );
    assert_eq!(od_page.files[1].path_display, "/sha1.bin");
    assert_eq!(od_page.files[1].content_hash.as_deref(), Some("sha1:ef01"));
    assert_eq!(od_page.files[2].path_display, "/Work/nohash.bin");
    assert_eq!(od_page.files[2].content_hash, None);
    Ok(())
}

/// 验证 Dropbox 配额与分页解析对平铺格式、缺失标识、路径回退及游标边界的处理。
#[test]
fn unit_dropbox_parsers_edge_cases_and_rfc3339_boundaries() -> TestResult {
    assert!(parse_remote_cloud_quota_json(RemoteCloudProvider::Dropbox, "{bad").is_err());
    assert!(parse_remote_cloud_quota_json(RemoteCloudProvider::Dropbox, r#"{}"#).is_err());
    let dbx_quota = parse_remote_cloud_quota_json(
        RemoteCloudProvider::Dropbox,
        r#"{
            "used": 1024,
            "allocation": {"allocated": 8192},
            "email": "flat@dropbox.test",
            "name": {"display_name": "   "}
        }"#,
    )?;
    assert_eq!(dbx_quota.used_bytes, 1024);
    assert_eq!(dbx_quota.total_bytes, 8192);
    assert_eq!(dbx_quota.account_display_name, "flat@dropbox.test");

    assert!(
        parse_remote_cloud_files_page_json(
            RemoteCloudProvider::Dropbox,
            "{bad",
            REFERENCE_NOW_SECS
        )
        .is_err()
    );
    let dbx_page = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::Dropbox,
        r#"{
            "entries": [
                {".tag": "folder", "id": "id:dir1", "name": "Dir"},
                {".tag": "file"},
                {".tag": "file", "id": "id:only-id", "name": "Raw.bin", "size": 12, "client_modified": "2024-02-29T12:30:45.123456+02:00"},
                {".tag": "deleted", "path_lower": "/archive/old.zip", "size": 25}
            ],
            "cursor": "cur-ignored",
            "has_more": false
        }"#,
        REFERENCE_NOW_SECS,
    )?;
    assert_eq!(dbx_page.warnings.len(), 1);
    assert!(!dbx_page.has_more);
    assert_eq!(dbx_page.next_cursor, None);
    assert_eq!(dbx_page.files.len(), 2);
    assert_eq!(dbx_page.files[0].path_display, "/Raw.bin");
    assert!(dbx_page.files[0].modified_epoch_secs > 0);
    assert_eq!(dbx_page.files[1].remote_id, "/archive/old.zip");
    assert_eq!(dbx_page.files[1].name, "old.zip");
    assert!(dbx_page.files[1].is_trashed);

    assert!(parse_rfc3339_epoch_secs("2024-02-29t23:59:60z").is_some());
    assert!(parse_rfc3339_epoch_secs("2024-06-15 10:00:00-05:30").is_some());
    assert!(parse_rfc3339_epoch_secs("0000-01-15T00:00:00Z").is_some());
    for invalid in [
        "short",
        "2024/01/01T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-00T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T00:00:61Z",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:00+0800",
        "2024-01-01T00:00:00*08:00",
        "2024-01-01T00:00:00+25:00",
        "2024-01-01T00:00:00+08:60",
        "+024-01-01T00:00:00Z",
    ] {
        assert_eq!(
            parse_rfc3339_epoch_secs(invalid),
            None,
            "expected None for {invalid}"
        );
    }
    assert_eq!(compute_age_days(REFERENCE_NOW_SECS, 0), 0);
    assert_eq!(compute_age_days(100, 200), 0);
    assert_eq!(compute_age_days(86_400 * 5, 86_400 * 2), 3);
    assert!(
        parse_remote_cloud_quota_json(
            RemoteCloudProvider::Dropbox,
            &" ".repeat(MAX_REMOTE_JSON_BYTES + 1)
        )
        .is_err()
    );
    Ok(())
}

/// 验证 OAuth 描述符、端点白名单、Client ID、PKCE、回调地址、远端 ID 与脱敏全边界分支。
#[test]
fn unit_remote_oauth_validators_and_redaction_edges() -> TestResult {
    let descriptors = all_oauth_provider_descriptors();
    assert_eq!(descriptors.len(), 3);
    assert!(descriptors.iter().all(|d| d.pkce_required));

    assert!(
        validate_provider_endpoint_url(
            RemoteCloudProvider::GoogleDrive,
            "https://www.googleapis.com:443/drive/v3/files"
        )
        .is_ok()
    );
    for bad_url in [
        "",
        "https://www.googleapis.com",
        "https:///drive/v3/files",
        "https://user@www.googleapis.com/drive/v3/files",
        "https://[::1]/drive/v3/files",
        "https://www.googleapis.com:8443/drive/v3/files",
        "https://www.googleapis.com./drive/v3/files",
        "https://www..googleapis.com/drive/v3/files",
        "https://0x7f.0.0.1/drive/v3/files",
        "https://2130706433/drive/v3/files",
        "https://www.googleapis.com/drive/v3/files#frag",
        "https://www.googleapis.com/drive/v3/files\\evil",
        "https://www.googleapis.com/drive/v3/测试",
    ] {
        assert!(
            validate_provider_endpoint_url(RemoteCloudProvider::GoogleDrive, bad_url).is_err(),
            "expected URL rejection for {bad_url}"
        );
    }

    assert!(validate_oauth_client_id(RemoteCloudProvider::Dropbox, "short").is_err());
    assert!(validate_oauth_client_id(RemoteCloudProvider::Dropbox, &"a".repeat(257)).is_err());
    assert!(validate_oauth_client_id(RemoteCloudProvider::Dropbox, "bad client!@#").is_err());
    assert!(
        validate_oauth_client_id(RemoteCloudProvider::GoogleDrive, "gocspx-secret123").is_err()
    );
    assert_eq!(
        validate_oauth_client_id(RemoteCloudProvider::Dropbox, "  valid_client-1:ok  ")?,
        "valid_client-1:ok"
    );

    assert!(validate_pkce_verifier("too-short").is_err());
    assert!(validate_pkce_verifier(&"a".repeat(129)).is_err());
    assert!(validate_pkce_verifier(&format!("{}!", "a".repeat(43))).is_err());
    assert!(validate_pkce_verifier(&"A-z0_9.~".repeat(6)).is_ok());
    Ok(())
}

/// 验证 OAuth 回调地址、远端文件 ID 防穿越及日志令牌全量脱敏边界。
#[test]
fn unit_remote_oauth_redirect_file_id_and_redaction_edges() -> TestResult {
    assert!(validate_redirect_uri(RemoteCloudProvider::GoogleDrive, "").is_err());
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::GoogleDrive,
            "http://127.0.0.1:80/oauth/callback"
        )
        .is_err()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::GoogleDrive,
            "http://127.0.0.1:08080/oauth/callback"
        )
        .is_err()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::GoogleDrive,
            "http://127.0.0.1:49152/oauth/callback"
        )
        .is_ok()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::OneDrive,
            "ohmymac://oauth/callback/onedrive"
        )
        .is_ok()
    );
    assert!(
        validate_redirect_uri(
            RemoteCloudProvider::Dropbox,
            "ohmymac://oauth/callback/wrong"
        )
        .is_err()
    );

    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "/").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "/a/./b").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "relative/path").is_err());
    assert!(validate_remote_file_id(RemoteCloudProvider::Dropbox, "/Docs/Report 1.pdf").is_ok());
    assert!(validate_remote_file_id(RemoteCloudProvider::OneDrive, "has space").is_err());

    let raw = r#"{"access_token": "tok\"escaped", "token": 123, "code" "nocolon"} my_token=keep ?token=drop eyJshort.only eyJaaa.bbb.ccc sl.xy sl.longsecretvalue"#;
    let redacted = redact_sensitive_text(raw, &[String::new(), "custom_secret".to_string()]);
    assert!(!redacted.contains("escaped"));
    assert!(!redacted.contains("?token=drop"));
    assert!(redacted.contains("my_token=keep"));
    assert!(redacted.contains("eyJshort.only"));
    assert!(!redacted.contains("eyJaaa.bbb.ccc"));
    assert!(redacted.contains("sl.xy"));
    assert!(!redacted.contains("sl.longsecretvalue"));
    Ok(())
}

/// 验证本地云盘挂载分类、权限受限目录、容器回退、多卷公平限流与预取消扫描。
#[test]
fn unit_local_cloud_discovery_fair_quota_and_filters() -> TestResult {
    assert_eq!(
        classify_file_provider_mount("My Google Drive"),
        (CloudProviderKind::GoogleDrive, "Google Drive".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("GoogleDrive"),
        (CloudProviderKind::GoogleDrive, "Google Drive".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("box"),
        (CloudProviderKind::Box, "Box".to_string())
    );
    assert_eq!(
        classify_file_provider_mount("Box (Team)"),
        (CloudProviderKind::Box, "Box (Team)".to_string())
    );

    let cancel_true = AtomicBool::new(true);
    let cancelled = scan_cloud_storage_default(&CloudScanRequest::default(), &cancel_true);
    assert!(cancelled.is_err());

    let temp = tempfile::tempdir()?;
    let home = temp.path();
    let mobile_docs = home.join("Library/Mobile Documents");
    let cloud_storage = home.join("Library/CloudStorage");
    fs::create_dir_all(mobile_docs.join("com~apple~system~spotlight"))?;
    fs::create_dir_all(mobile_docs.join(".hidden-container"))?;
    fs::create_dir_all(mobile_docs.join("iCloud~com~apple~Pages"))?;
    write_payload(&mobile_docs.join("stray.txt"), 128)?;
    write_payload(
        &mobile_docs.join("iCloud~com~apple~Pages/Deck.pages.bin"),
        16_384,
    )?;
    write_payload(&mobile_docs.join("iCloud~com~apple~Pages/.DS_Store"), 4096)?;
    write_payload(&mobile_docs.join("iCloud~com~apple~Pages/._Deck"), 4096)?;

    let gd_root = cloud_storage.join("GoogleDrive-a@example.com");
    let od_root = cloud_storage.join("OneDrive-Personal");
    fs::create_dir_all(&gd_root)?;
    fs::create_dir_all(&od_root)?;
    fs::create_dir_all(cloud_storage.join(".hidden-provider"))?;
    write_payload(&cloud_storage.join("not-a-dir.txt"), 128)?;
    write_payload(&gd_root.join("big_a.bin"), 32_768)?;
    write_payload(&gd_root.join("small_a.bin"), 8_192)?;
    write_payload(&od_root.join("big_b.bin"), 24_576)?;

    let cancel = AtomicBool::new(false);
    let capped_report = scan_cloud_storage_in_home(
        home,
        &CloudScanRequest {
            max_items: 2,
            min_size_bytes: 0,
            min_age_days: 0,
            include_dataless: true,
            provider_filter: None,
        },
        &cancel,
    )?;
    assert_eq!(capped_report.providers.len(), 3);
    assert_eq!(capped_report.items.len(), 2);

    let filtered_empty = scan_cloud_storage_in_home(
        home,
        &CloudScanRequest {
            max_items: 0,
            min_size_bytes: 0,
            min_age_days: 3650,
            include_dataless: false,
            provider_filter: Some(CloudProviderKind::GoogleDrive),
        },
        &cancel,
    )?;
    assert_eq!(filtered_empty.providers.len(), 1);
    assert!(filtered_empty.items.is_empty());
    Ok(())
}

/// 验证权限受限的 Mobile Documents 与 CloudStorage 根目录能优雅降级并计入受限告警。
#[cfg(unix)]
#[test]
fn unit_restricted_cloud_roots_degrade_gracefully() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let home = temp.path();
    let mobile_docs = home.join("Library/Mobile Documents");
    let cloud_storage = home.join("Library/CloudStorage");
    fs::create_dir_all(&mobile_docs)?;
    fs::create_dir_all(&cloud_storage)?;

    let locked = fs::Permissions::from_mode(0o000);
    let unlocked = fs::Permissions::from_mode(0o755);
    fs::set_permissions(&mobile_docs, locked.clone())?;
    fs::set_permissions(&cloud_storage, locked)?;

    let cancel = AtomicBool::new(false);
    let report = scan_cloud_storage_in_home(home, &CloudScanRequest::default(), &cancel);

    let _ = fs::set_permissions(&mobile_docs, unlocked.clone());
    let _ = fs::set_permissions(&cloud_storage, unlocked);

    let report = report?;
    assert!(report.restricted_dir_count >= 2);
    assert!(report.warnings.len() >= 2);
    Ok(())
}

/// 验证远端云盘文件分析的默认配置、空 ID 跳过、零字节排除与同名同大小重复归并。
#[test]
fn unit_remote_analysis_defaults_overwrite_and_name_size_duplicates() {
    let quota = RemoteCloudQuota {
        provider: RemoteCloudProvider::GoogleDrive,
        account_email: "dev@example.com".to_string(),
        account_display_name: "Dev".to_string(),
        used_bytes: 1_000_000,
        total_bytes: 5_000_000,
        trash_bytes: 0,
    };
    let files = vec![
        RemoteCloudFile {
            remote_id: "   ".to_string(),
            provider: RemoteCloudProvider::GoogleDrive,
            name: "ignored.bin".to_string(),
            path_display: "/ignored.bin".to_string(),
            size_bytes: 100,
            modified_epoch_secs: REFERENCE_NOW_SECS,
            age_days: 0,
            content_hash: None,
            mime_type: None,
            is_trashed: false,
            web_url: None,
        },
        RemoteCloudFile {
            remote_id: "zero1".to_string(),
            provider: RemoteCloudProvider::GoogleDrive,
            name: "empty.txt".to_string(),
            path_display: "/empty.txt".to_string(),
            size_bytes: 0,
            modified_epoch_secs: REFERENCE_NOW_SECS,
            age_days: 0,
            content_hash: None,
            mime_type: None,
            is_trashed: false,
            web_url: None,
        },
        RemoteCloudFile {
            remote_id: "f1".to_string(),
            provider: RemoteCloudProvider::GoogleDrive,
            name: "Report.PDF".to_string(),
            path_display: "/A/Report.PDF".to_string(),
            size_bytes: 2048,
            modified_epoch_secs: 1_700_000_000,
            age_days: 0,
            content_hash: None,
            mime_type: None,
            is_trashed: false,
            web_url: None,
        },
        RemoteCloudFile {
            remote_id: "f2".to_string(),
            provider: RemoteCloudProvider::GoogleDrive,
            name: "report.pdf".to_string(),
            path_display: "/B/report.pdf".to_string(),
            size_bytes: 2048,
            modified_epoch_secs: 1_700_100_000,
            age_days: 0,
            content_hash: None,
            mime_type: None,
            is_trashed: false,
            web_url: None,
        },
    ];

    let report = analyze_remote_cloud_files(
        RemoteCloudProvider::GoogleDrive,
        quota,
        files,
        &RemoteCloudScanConfig {
            large_file_min_bytes: 1024,
            stale_min_age_days: 30,
            max_items: 0,
            now_epoch_secs: 0,
        },
    );
    assert_eq!(report.total_scanned_files, 3);
    assert_eq!(report.duplicate_groups.len(), 1);
    assert_eq!(
        report.duplicate_groups[0].match_kind,
        RemoteCloudDuplicateMatchKind::NameAndSize
    );
    assert_eq!(report.duplicate_groups[0].files[0].remote_id, "f2");
    assert_eq!(report.reclaimable_duplicate_bytes, 2048);
}
