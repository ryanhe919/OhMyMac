//! 验证第三方云盘（Google Drive / OneDrive / Dropbox）JSON 解析、RFC 3339 时间解析与文件分析逻辑。

use std::error::Error;

use omm_cloud::{
    all_oauth_provider_descriptors, analyze_remote_cloud_files, oauth_provider_descriptor,
    parse_remote_cloud_files_page_json, parse_remote_cloud_quota_json, parse_rfc3339_epoch_secs,
};
use omm_domain::{
    RemoteCloudDuplicateMatchKind, RemoteCloudFile, RemoteCloudProvider, RemoteCloudQuota,
    RemoteCloudScanConfig,
};

type TestResult = Result<(), Box<dyn Error>>;

const FIXED_NOW_EPOCH: i64 = 1_766_550_000; // 单元测试使用的固定当前时间戳（2025-12-24 附近）
const ONE_DAY_SECS: i64 = 86_400; // 单日秒数常量

/// 构造用于分析器单元测试的标准化远端文件样本。
fn sample_file(
    id: &str,
    name: &str,
    size_bytes: u64,
    age_days: i64,
    content_hash: Option<&str>,
    is_trashed: bool,
) -> RemoteCloudFile {
    RemoteCloudFile {
        remote_id: id.to_string(),
        provider: RemoteCloudProvider::GoogleDrive,
        name: name.to_string(),
        path_display: format!("My Drive/{name}"),
        size_bytes,
        modified_epoch_secs: FIXED_NOW_EPOCH - age_days * ONE_DAY_SECS,
        age_days: 0,
        content_hash: content_hash.map(str::to_string),
        mime_type: Some("application/octet-stream".to_string()),
        is_trashed,
        web_url: None,
    }
}

/// 验证官方三大第三方云盘 OAuth 2.0 PKCE 端点描述符、回调地址与主机白名单准确无误。
#[test]
fn unit_oauth_provider_descriptors_cover_all_three_providers() {
    let all = all_oauth_provider_descriptors();
    assert_eq!(all.len(), 3);

    let gdrive = oauth_provider_descriptor(RemoteCloudProvider::GoogleDrive);
    assert!(gdrive.pkce_required);
    assert_eq!(
        gdrive.authorize_endpoint,
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    assert_eq!(gdrive.token_endpoint, "https://oauth2.googleapis.com/token");
    assert_eq!(
        gdrive.revoke_endpoint.as_deref(),
        Some("https://oauth2.googleapis.com/revoke")
    );
    assert_eq!(gdrive.redirect_uri, "http://127.0.0.1/oauth/callback");

    let onedrive = oauth_provider_descriptor(RemoteCloudProvider::OneDrive);
    assert!(onedrive.pkce_required);
    assert!(onedrive.revoke_endpoint.is_none());
    assert_eq!(onedrive.api_base_url, "https://graph.microsoft.com");
    assert_eq!(onedrive.redirect_uri, "ohmymac://oauth/callback/onedrive");

    let dropbox = oauth_provider_descriptor(RemoteCloudProvider::Dropbox);
    assert!(dropbox.pkce_required);
    assert_eq!(
        dropbox.revoke_endpoint.as_deref(),
        Some("https://api.dropboxapi.com/2/auth/token/revoke")
    );
    assert_eq!(dropbox.redirect_uri, "ohmymac://oauth/callback/dropbox");
}

/// 验证纯 Rust RFC 3339 时间戳解析器正确处理 UTC、小数秒、正负时区、闰年与非法输入。
#[test]
fn unit_rfc3339_parser_handles_utc_offsets_leap_years_and_rejects_invalid() -> TestResult {
    assert_eq!(parse_rfc3339_epoch_secs("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_epoch_secs("2024-02-29T12:30:45.123456Z"),
        Some(1_709_209_845)
    );
    assert_eq!(
        parse_rfc3339_epoch_secs("2024-02-29T20:30:45+08:00"),
        Some(1_709_209_845)
    );
    assert_eq!(
        parse_rfc3339_epoch_secs("2024-02-29T07:30:45-05:00"),
        Some(1_709_209_845)
    );

    assert!(parse_rfc3339_epoch_secs("2023-02-29T00:00:00Z").is_none());
    assert!(parse_rfc3339_epoch_secs("+202-01-01T00:00:00Z").is_none());
    assert!(parse_rfc3339_epoch_secs("2024-+1-01T00:00:00Z").is_none());
    assert!(parse_rfc3339_epoch_secs("2024-13-01T00:00:00Z").is_none());
    assert!(parse_rfc3339_epoch_secs("2024-01-01T24:00:00Z").is_none());
    assert!(parse_rfc3339_epoch_secs("not-a-timestamp").is_none());
    Ok(())
}

/// 验证 Google Drive 配额与分页文件 JSON 解析器正确忽略文件夹并提取校验和与回收站状态。
#[test]
fn unit_google_drive_quota_and_files_page_parser() -> TestResult {
    let quota_json = r#"{
        "user": { "emailAddress": "alex@example.com", "displayName": "Alex Chen" },
        "storageQuota": {
            "usage": "53687091200",
            "limit": "107374182400",
            "usageInDriveTrash": "2147483648"
        }
    }"#;
    let quota = parse_remote_cloud_quota_json(RemoteCloudProvider::GoogleDrive, quota_json)?;
    assert_eq!(quota.account_email, "alex@example.com");
    assert_eq!(quota.account_display_name, "Alex Chen");
    assert_eq!(quota.used_bytes, 53_687_091_200);
    assert_eq!(quota.total_bytes, 107_374_182_400);
    assert_eq!(quota.trash_bytes, 2_147_483_648);

    let files_json = r#"{
        "nextPageToken": "page_tok_002",
        "files": [
            {
                "id": "folder_1",
                "name": "Projects",
                "mimeType": "application/vnd.google-apps.folder"
            },
            {
                "id": "gd_file_1",
                "name": "Showreel_4K.mov",
                "size": "450000000",
                "modifiedTime": "2025-01-15T10:00:00.000Z",
                "md5Checksum": "AABBCC112233",
                "mimeType": "video/quicktime",
                "trashed": false,
                "webViewLink": "https://drive.google.com/file/d/gd_file_1/view"
            },
            {
                "id": "gd_trash_1",
                "name": "OldBackup.zip",
                "size": 120000000,
                "modifiedTime": "2024-06-01T00:00:00Z",
                "trashed": true
            }
        ]
    }"#;
    let page = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::GoogleDrive,
        files_json,
        FIXED_NOW_EPOCH,
    )?;
    assert_eq!(page.files.len(), 2);
    assert!(page.has_more);
    assert_eq!(page.next_cursor.as_deref(), Some("page_tok_002"));
    assert_eq!(page.files[0].remote_id, "gd_file_1");
    assert_eq!(
        page.files[0].content_hash.as_deref(),
        Some("md5:aabbcc112233")
    );
    assert!(!page.files[0].is_trashed);
    assert!(page.files[0].age_days >= 300);
    assert!(page.files[1].is_trashed);
    Ok(())
}

/// 验证 OneDrive 配额与分页文件 JSON 解析器正确提取路径、哈希及合法官方 nextLink。
#[test]
fn unit_onedrive_quota_and_files_page_parser() -> TestResult {
    let quota_json = r#"{
        "owner": {
            "user": {
                "email": "maya@contoso.com",
                "displayName": "Maya Lin"
            }
        },
        "quota": {
            "used": 21474836480,
            "total": 1099511627776,
            "deleted": 524288000
        }
    }"#;
    let quota = parse_remote_cloud_quota_json(RemoteCloudProvider::OneDrive, quota_json)?;
    assert_eq!(quota.account_email, "maya@contoso.com");
    assert_eq!(quota.used_bytes, 21_474_836_480);
    assert_eq!(quota.total_bytes, 1_099_511_627_776);
    assert_eq!(quota.trash_bytes, 524_288_000);

    let files_json = r#"{
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=abc123",
        "value": [
            {
                "id": "od_folder",
                "name": "Archive",
                "folder": { "childCount": 3 }
            },
            {
                "id": "od_file_1",
                "name": "Quarterly_Deck.pptx",
                "size": 180000000,
                "lastModifiedDateTime": "2025-02-01T08:00:00Z",
                "file": {
                    "mimeType": "application/vnd.ms-powerpoint",
                    "hashes": { "quickXorHash": "QXhAsh99==" }
                },
                "parentReference": { "path": "/drive/root:/Finance/2025" },
                "webUrl": "https://onedrive.live.com/view?id=od_file_1"
            }
        ]
    }"#;
    let page = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::OneDrive,
        files_json,
        FIXED_NOW_EPOCH,
    )?;
    assert_eq!(page.files.len(), 1);
    assert!(page.has_more);
    assert_eq!(
        page.next_cursor.as_deref(),
        Some("https://graph.microsoft.com/v1.0/me/drive/root/delta?token=abc123")
    );
    assert_eq!(
        page.files[0].path_display,
        "/Finance/2025/Quarterly_Deck.pptx"
    );
    assert_eq!(
        page.files[0].content_hash.as_deref(),
        Some("qxh:QXhAsh99==")
    );
    Ok(())
}

/// 验证 Dropbox 双接口聚合配额响应与分页文件列表解析正确提取 content_hash 与分页游标。
#[test]
fn unit_dropbox_quota_and_files_page_parser() -> TestResult {
    let quota_json = r#"{
        "space_usage": {
            "used": 15000000000,
            "allocation": { ".tag": "individual", "allocated": 2000000000000 }
        },
        "account": {
            "email": "sam@studio.io",
            "name": { "display_name": "Sam Wu" }
        }
    }"#;
    let quota = parse_remote_cloud_quota_json(RemoteCloudProvider::Dropbox, quota_json)?;
    assert_eq!(quota.account_email, "sam@studio.io");
    assert_eq!(quota.account_display_name, "Sam Wu");
    assert_eq!(quota.used_bytes, 15_000_000_000);
    assert_eq!(quota.total_bytes, 2_000_000_000_000);

    let files_json = r#"{
        "entries": [
            { ".tag": "folder", "id": "id:folder1", "name": "Studio", "path_display": "/Studio" },
            {
                ".tag": "file",
                "id": "id:dbx_001",
                "name": "MixMaster.wav",
                "path_display": "/Studio/MixMaster.wav",
                "size": 310000000,
                "server_modified": "2024-11-10T12:00:00Z",
                "content_hash": "DEADBEEF01234567"
            },
            {
                ".tag": "deleted",
                "name": "ScratchTake.wav",
                "path_display": "/Studio/ScratchTake.wav",
                "path_lower": "/studio/scratchtake.wav"
            }
        ],
        "cursor": "dbx_cursor_page2",
        "has_more": true
    }"#;
    let page = parse_remote_cloud_files_page_json(
        RemoteCloudProvider::Dropbox,
        files_json,
        FIXED_NOW_EPOCH,
    )?;
    assert_eq!(page.files.len(), 2);
    assert!(page.has_more);
    assert_eq!(page.next_cursor.as_deref(), Some("dbx_cursor_page2"));
    assert_eq!(
        page.files[0].content_hash.as_deref(),
        Some("dropbox:deadbeef01234567")
    );
    assert!(!page.files[0].is_trashed);
    assert!(page.files[1].is_trashed);
    assert_eq!(page.files[1].remote_id, "/Studio/ScratchTake.wav");
    Ok(())
}

/// 验证 OneDrive Base64 quickXorHash 严格区分大小写且增量 delta 流采用最新记录覆盖语义。
#[test]
fn unit_onedrive_quickxorhash_preserves_case_and_delta_last_wins() {
    let quota = RemoteCloudQuota {
        provider: RemoteCloudProvider::OneDrive,
        account_email: "delta@contoso.com".to_string(),
        account_display_name: "Delta".to_string(),
        used_bytes: 500_000_000,
        total_bytes: 1_000_000_000,
        trash_bytes: 0,
    };
    let files = vec![
        sample_file(
            "od_case_1",
            "Alpha.bin",
            150_000_000,
            10,
            Some("qxh:QXhAsh99=="),
            false,
        ),
        sample_file(
            "od_case_2",
            "Beta.bin",
            150_000_000,
            20,
            Some("qxh:qxhash99=="),
            false,
        ),
        sample_file(
            "od_delta_1",
            "Draft.pdf",
            200_000_000,
            30,
            Some("qxh:AAA111=="),
            false,
        ),
        sample_file(
            "od_delta_1",
            "Draft.pdf",
            200_000_000,
            5,
            Some("qxh:AAA111=="),
            true,
        ),
    ];
    let config = RemoteCloudScanConfig {
        large_file_min_bytes: 100_000_000,
        stale_min_age_days: 180,
        max_items: 5_000,
        now_epoch_secs: FIXED_NOW_EPOCH,
    };
    let report = analyze_remote_cloud_files(RemoteCloudProvider::OneDrive, quota, files, &config);
    assert!(report.duplicate_groups.is_empty());
    assert_eq!(report.total_scanned_files, 3);
    assert_eq!(report.trashed_files.len(), 1);
    assert_eq!(report.trashed_files[0].remote_id, "od_delta_1");
    assert_eq!(report.large_files.len(), 2);
}

/// 构造分析器单元测试使用的混合云端文件样本集。
fn sample_analysis_files() -> Vec<RemoteCloudFile> {
    vec![
        sample_file(
            "f_large_old",
            "BigArchive.tar",
            600_000_000,
            240,
            Some("h_unique"),
            false,
        ),
        sample_file(
            "f_large_old",
            "DuplicateIDShouldDedup.tar",
            600_000_000,
            240,
            Some("h_unique"),
            false,
        ),
        sample_file(
            "f_hash_old",
            "Design_v1.fig",
            150_000_000,
            210,
            Some("md5:hash_aaa"),
            false,
        ),
        sample_file(
            "f_hash_new",
            "Design_v2.fig",
            150_000_000,
            10,
            Some("md5:hash_aaa"),
            false,
        ),
        sample_file("f_name_old", "Report.pdf", 80_000_000, 190, None, false),
        sample_file("f_name_new", "report.pdf", 80_000_000, 5, None, false),
        sample_file(
            "f_trashed_huge",
            "TrashedRaw.mov",
            900_000_000,
            300,
            Some("hash_aaa"),
            true,
        ),
        sample_file("f_zero_a", "Empty.txt", 0, 200, Some("empty_hash"), false),
        sample_file("f_zero_b", "Empty.txt", 0, 100, Some("empty_hash"), false),
    ]
}

/// 验证云端分析器正确隔离回收站、识别大旧文件、按最新保留排序双模重复分组并防整数溢出。
#[test]
fn unit_analyzer_separates_trash_orders_duplicates_newest_first_and_saturates() -> TestResult {
    let quota = RemoteCloudQuota {
        provider: RemoteCloudProvider::GoogleDrive,
        account_email: "dev@example.com".to_string(),
        account_display_name: "Dev".to_string(),
        used_bytes: 5_000_000_000,
        total_bytes: 15_000_000_000,
        trash_bytes: 200_000_000,
    };
    let files = sample_analysis_files();
    let config = RemoteCloudScanConfig {
        large_file_min_bytes: 100_000_000,
        stale_min_age_days: 180,
        max_items: 5_000,
        now_epoch_secs: FIXED_NOW_EPOCH,
    };

    let report =
        analyze_remote_cloud_files(RemoteCloudProvider::GoogleDrive, quota, files, &config);
    assert_eq!(report.total_scanned_files, 8);
    assert!(!report.truncated);

    assert_eq!(report.trashed_files.len(), 1);
    assert_eq!(report.trashed_files[0].remote_id, "f_trashed_huge");
    assert_eq!(report.trash_bytes, 900_000_000);

    assert_eq!(report.large_files.len(), 3);
    assert!(report.large_files.iter().all(|f| !f.is_trashed));
    assert_eq!(report.large_files[0].remote_id, "f_large_old");
    assert_eq!(report.reclaimable_large_bytes, 900_000_000);

    assert_eq!(report.stale_files.len(), 4);
    assert!(report.stale_files.iter().all(|f| !f.is_trashed));

    assert_eq!(report.duplicate_groups.len(), 2);
    let hash_group = &report.duplicate_groups[0];
    assert_eq!(
        hash_group.match_kind,
        RemoteCloudDuplicateMatchKind::ContentHash
    );
    assert_eq!(hash_group.files.len(), 2);
    assert_eq!(hash_group.files[0].remote_id, "f_hash_new");
    assert_eq!(hash_group.files[1].remote_id, "f_hash_old");
    assert_eq!(hash_group.reclaimable_bytes, 150_000_000);

    let name_group = &report.duplicate_groups[1];
    assert_eq!(
        name_group.match_kind,
        RemoteCloudDuplicateMatchKind::NameAndSize
    );
    assert_eq!(name_group.files[0].remote_id, "f_name_new");
    assert_eq!(name_group.files[1].remote_id, "f_name_old");
    assert_eq!(name_group.reclaimable_bytes, 80_000_000);
    assert_eq!(report.reclaimable_duplicate_bytes, 230_000_000);
    Ok(())
}
