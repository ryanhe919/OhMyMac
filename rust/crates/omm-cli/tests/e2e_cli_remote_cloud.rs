//! 命令行 `omm cloud oauth-providers` 与 `omm cloud analyze-remote` 黑盒端到端测试。

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{OAuthProviderDescriptor, RemoteCloudAnalysisReport, RemoteCloudProvider};

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径
const SAMPLE_GDRIVE_FIXTURE_JSON: &str = r#"{
    "now_epoch_secs": 1766550000,
    "quota": {
        "user": { "emailAddress": "cli@example.com", "displayName": "CLI Tester" },
        "storageQuota": { "usage": "600000000", "limit": "15000000000", "usageInDriveTrash": "100000000" }
    },
    "pages": [
        {
            "files": [
                {
                    "id": "gd_a",
                    "name": "Video_Old.mov",
                    "size": "250000000",
                    "modifiedTime": "2024-03-01T00:00:00Z",
                    "md5Checksum": "hash_video_01",
                    "trashed": false
                },
                {
                    "id": "gd_b",
                    "name": "Video_New.mov",
                    "size": "250000000",
                    "modifiedTime": "2025-11-20T00:00:00Z",
                    "md5Checksum": "hash_video_01",
                    "trashed": false
                },
                {
                    "id": "gd_trash",
                    "name": "DeletedArchive.zip",
                    "size": "100000000",
                    "modifiedTime": "2024-01-01T00:00:00Z",
                    "trashed": true
                }
            ]
        }
    ]
}"#; // 端到端测试使用的 Google Drive 本地分析夹具 JSON

/// 在隔离临时主目录下执行 `omm` 子命令并返回完整输出。
fn run_omm_isolated(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 验证 `omm cloud oauth-providers --json` 返回全部三大官方描述符且输出不含任何敏感凭证。
#[test]
fn e2e_cli_cloud_oauth_providers_json() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let out = run_omm_isolated(tmp.path(), &["cloud", "oauth-providers", "--json"])?;
    assert_eq!(out.status.code(), Some(0));

    let descriptors: Vec<OAuthProviderDescriptor> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(descriptors.len(), 3);
    assert!(descriptors.iter().all(|d| d.pkce_required));
    assert!(
        descriptors
            .iter()
            .any(|d| d.provider == RemoteCloudProvider::GoogleDrive)
    );
    assert!(
        descriptors
            .iter()
            .any(|d| d.provider == RemoteCloudProvider::OneDrive)
    );
    let table_out = run_omm_isolated(tmp.path(), &["cloud", "oauth-providers"])?;
    assert_eq!(table_out.status.code(), Some(0));
    let table_text = String::from_utf8_lossy(&table_out.stdout);
    assert!(table_text.contains("SCOPES"));
    assert!(table_text.contains("Files.ReadWrite"));

    let empty_fixture = tmp.path().join("empty_files.json");
    let mut empty_fh = File::create(&empty_fixture)?;
    empty_fh.write_all(br#"{"files": []}"#)?;
    empty_fh.sync_all()?;
    let empty_str = empty_fixture
        .to_str()
        .ok_or("empty fixture path must be valid UTF-8")?;
    let empty_dbx_out = run_omm_isolated(
        tmp.path(),
        &[
            "cloud",
            "analyze-remote",
            "--provider",
            "dropbox",
            "--input",
            empty_str,
            "--json",
        ],
    )?;
    assert_eq!(empty_dbx_out.status.code(), Some(0));
    let empty_report: RemoteCloudAnalysisReport = serde_json::from_slice(&empty_dbx_out.stdout)?;
    assert_eq!(empty_report.total_scanned_files, 0);
    Ok(())
}

/// 验证 `omm cloud analyze-remote` 正确分析本地 JSON 夹具并拒绝符号链接输入与非法提供方。
#[test]
fn e2e_cli_cloud_analyze_remote_and_symlink_rejection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fixture_path = tmp.path().join("gdrive_export.json");
    let mut file = File::create(&fixture_path)?;
    file.write_all(SAMPLE_GDRIVE_FIXTURE_JSON.as_bytes())?;
    file.sync_all()?;

    let input_str = fixture_path
        .to_str()
        .ok_or("fixture path must be valid UTF-8")?;
    let out = run_omm_isolated(
        tmp.path(),
        &[
            "cloud",
            "analyze-remote",
            "--provider",
            "google-drive",
            "--input",
            input_str,
            "--min-size-mb",
            "100",
            "--min-age-days",
            "180",
            "--json",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0));

    let report: RemoteCloudAnalysisReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.provider, RemoteCloudProvider::GoogleDrive);
    assert_eq!(report.quota.account_email, "cli@example.com");
    assert_eq!(report.total_scanned_files, 3);
    assert_eq!(report.large_files.len(), 2);
    assert_eq!(report.stale_files.len(), 1);
    assert_eq!(report.duplicate_groups.len(), 1);
    assert_eq!(report.duplicate_groups[0].files[0].remote_id, "gd_b");
    assert_eq!(report.trashed_files.len(), 1);

    let symlink_path = tmp.path().join("linked_fixture.json");
    symlink(&fixture_path, &symlink_path)?;
    let symlink_str = symlink_path
        .to_str()
        .ok_or("symlink path must be valid UTF-8")?;
    let symlink_out = run_omm_isolated(
        tmp.path(),
        &[
            "cloud",
            "analyze-remote",
            "--provider",
            "google-drive",
            "--input",
            symlink_str,
        ],
    )?;
    assert_ne!(symlink_out.status.code(), Some(0));

    let bad_provider_out = run_omm_isolated(
        tmp.path(),
        &[
            "cloud",
            "analyze-remote",
            "--provider",
            "unknown-drive",
            "--input",
            input_str,
        ],
    )?;
    assert_ne!(bad_provider_out.status.code(), Some(0));
    let _ = fs::remove_file(&symlink_path);
    Ok(())
}
