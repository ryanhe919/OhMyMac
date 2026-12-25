//! 验证 FFI 句柄的第三方云盘 OAuth 描述符、SSRF 校验、JSON 解析、脱敏与异步分析往返契约。

use std::error::Error;

use omm_ffi::{
    FfiRemoteCloudDuplicateMatchKind, FfiRemoteCloudProvider, FfiRemoteCloudScanConfig,
    OhMyMacCoreHandle,
};

type TestResult = Result<(), Box<dyn Error>>;

const FIXED_FFI_NOW: i64 = 1_766_550_000; // FFI 测试使用的固定基准时间戳
const SAMPLE_QUOTA_JSON: &str = r#"{
    "user": { "emailAddress": "ffi@example.com", "displayName": "FFI User" },
    "storageQuota": { "usage": "400000000", "limit": "15000000000", "usageInDriveTrash": "50000000" }
}"#; // FFI 测试使用的 Google Drive 配额 JSON 样本
const SAMPLE_FILES_JSON: &str = r#"{
    "files": [
        {
            "id": "gd1",
            "name": "Master.mov",
            "size": "200000000",
            "modifiedTime": "2024-01-01T00:00:00Z",
            "md5Checksum": "deadbeef"
        },
        {
            "id": "gd2",
            "name": "Master_copy.mov",
            "size": "200000000",
            "modifiedTime": "2025-12-01T00:00:00Z",
            "md5Checksum": "deadbeef"
        }
    ]
}"#; // FFI 测试使用的 Google Drive 文件分页 JSON 样本

/// 验证 FFI 句柄的第三方云盘描述符、SSRF URL、Client ID、远端文件 ID 校验与脱敏接口。
#[test]
fn unit_ffi_remote_cloud_validation_and_redaction() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let desc = handle.get_remote_cloud_oauth_descriptor(FfiRemoteCloudProvider::GoogleDrive);
    assert!(desc.pkce_required);
    assert_eq!(desc.redirect_uri, "http://127.0.0.1/oauth/callback");

    assert!(
        handle
            .validate_remote_cloud_redirect_uri(
                FfiRemoteCloudProvider::GoogleDrive,
                "http://127.0.0.1:51234/oauth/callback".to_string()
            )
            .is_ok()
    );
    assert!(
        handle
            .validate_remote_cloud_redirect_uri(
                FfiRemoteCloudProvider::OneDrive,
                "ohmymac://oauth/callback/onedrive".to_string()
            )
            .is_ok()
    );
    assert!(
        handle
            .validate_remote_cloud_pkce_verifier(
                "aB3_~-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZx".to_string()
            )
            .is_ok()
    );
    assert!(
        handle
            .validate_remote_cloud_pkce_verifier("short".to_string())
            .is_err()
    );

    assert!(
        handle
            .validate_remote_cloud_url(
                FfiRemoteCloudProvider::GoogleDrive,
                "https://www.googleapis.com/drive/v3/files".to_string()
            )
            .is_ok()
    );
    assert!(
        handle
            .validate_remote_cloud_url(
                FfiRemoteCloudProvider::GoogleDrive,
                "https://evil.example.com/drive/v3/files".to_string()
            )
            .is_err()
    );
    assert!(
        handle
            .validate_remote_cloud_client_id(
                FfiRemoteCloudProvider::OneDrive,
                "12345678-1234-1234-1234-1234567890ab".to_string()
            )
            .is_ok()
    );
    assert!(
        handle
            .validate_remote_cloud_file_id(
                FfiRemoteCloudProvider::GoogleDrive,
                "../escape".to_string()
            )
            .is_err()
    );

    let redacted = handle.redact_remote_cloud_text(
        "Bearer ya29.secret_tok_abc".to_string(),
        vec!["extra_sec".to_string()],
    );
    assert!(!redacted.contains("ya29.secret_tok_abc"));
    Ok(())
}

/// 验证 FFI 句柄完整打通配额解析、文件分页解析与异步云端重复及大旧文件分析。
#[tokio::test]
async fn unit_ffi_remote_cloud_parse_and_analyze_roundtrip() -> TestResult {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let quota = handle.parse_remote_cloud_quota_json(
        FfiRemoteCloudProvider::GoogleDrive,
        SAMPLE_QUOTA_JSON.to_string(),
    )?;
    let page = handle.parse_remote_cloud_files_page_json(
        FfiRemoteCloudProvider::GoogleDrive,
        SAMPLE_FILES_JSON.to_string(),
        FIXED_FFI_NOW,
    )?;

    let report = handle
        .analyze_remote_cloud_files(
            FfiRemoteCloudProvider::GoogleDrive,
            quota,
            page.files,
            FfiRemoteCloudScanConfig {
                large_file_min_bytes: 100_000_000,
                stale_min_age_days: 180,
                max_items: 5_000,
                now_epoch_secs: FIXED_FFI_NOW,
            },
        )
        .await?;

    assert_eq!(report.total_scanned_files, 2);
    assert_eq!(report.large_files.len(), 2);
    assert_eq!(report.stale_files.len(), 1);
    assert_eq!(report.duplicate_groups.len(), 1);
    assert_eq!(
        report.duplicate_groups[0].match_kind,
        FfiRemoteCloudDuplicateMatchKind::ContentHash
    );
    assert_eq!(report.duplicate_groups[0].files[0].remote_id, "gd2");
    Ok(())
}
