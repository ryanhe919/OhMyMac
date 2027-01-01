//! 覆盖隐私、浏览器管家、云盘、邮件、维护、指标、杂乱整理与粉碎机子命令测试。

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::ExitCode;

use clap::Parser;
use omm_domain::{MailHeaderEnvelope, RemoteCloudProvider};
use omm_engine::OhMyMacEngine;
use tempfile::tempdir_in;

use crate::args::Cli;
use crate::commands_browser_care::{parse_browser_list, resolve_overview};
use crate::commands_mail::read_bounded_no_follow as read_mail_bounded;
use crate::commands_metrics::parse_sampling_mode;
use crate::commands_remote_cloud::{decode_remote_fixture, read_bounded_no_follow};
use crate::dispatch_command;
use crate::output::EXIT_CODE_REJECTED;

/// 验证隐私白名单与预演清理在文本与 JSON 输出下的完整行为。
#[tokio::test]
async fn privacy_commands_cover_whitelist_and_dry_run_clean()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    for argv in [
        vec!["omm", "privacy", "whitelist", "list"],
        vec!["omm", "--json", "privacy", "whitelist", "list"],
        vec!["omm", "privacy", "whitelist", "add", "github.com"],
        vec!["omm", "--json", "privacy", "whitelist", "add", "google.com"],
        vec!["omm", "privacy", "whitelist", "list"],
        vec!["omm", "privacy", "whitelist", "remove", "github.com"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }
    for fail_argv in [
        vec!["omm", "privacy", "whitelist", "add", "   "],
        vec![
            "omm",
            "privacy",
            "clean",
            "--ids",
            "nonexistent-finding",
            "--dry-run",
        ],
        vec![
            "omm",
            "--json",
            "privacy",
            "clean",
            "--ids",
            "nonexistent-finding",
            "--dry-run",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(fail_argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 验证浏览器管家状态查询、清单安装卸载、浏览器列表解析与离线动作拒绝路径。
#[tokio::test]
async fn browser_care_commands_cover_install_uninstall_and_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let bridge = tmp.path().join("bridge");
    let support = tmp.path().join("support");
    let host_bin = tmp.path().join("omm-host-bin");
    fs::create_dir_all(&bridge)?;
    fs::set_permissions(&bridge, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(&support)?;
    fs::write(&host_bin, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&host_bin, fs::Permissions::from_mode(0o755))?;
    let bridge_s = bridge.to_string_lossy().to_string();
    let support_s = support.to_string_lossy().to_string();
    let host_s = host_bin.to_string_lossy().to_string();
    let ext_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    for argv in [
        vec![
            "omm",
            "browser-care",
            "status",
            "--bridge-dir",
            &bridge_s,
            "--app-support-dir",
            &support_s,
        ],
        vec![
            "omm",
            "--json",
            "browser-care",
            "status",
            "--bridge-dir",
            &bridge_s,
            "--app-support-dir",
            &support_s,
        ],
        vec![
            "omm",
            "browser-care",
            "install-host",
            "--extension-id",
            ext_id,
            "--browser",
            "chrome,arc",
            "--host-path",
            &host_s,
            "--app-support-dir",
            &support_s,
        ],
        vec![
            "omm",
            "--json",
            "browser-care",
            "install-host",
            "--extension-id",
            ext_id,
            "--browser",
            "all",
            "--host-path",
            &host_s,
            "--app-support-dir",
            &support_s,
        ],
        vec![
            "omm",
            "browser-care",
            "uninstall-host",
            "--browser",
            "chrome",
            "--app-support-dir",
            &support_s,
        ],
        vec![
            "omm",
            "--json",
            "browser-care",
            "uninstall-host",
            "--browser",
            "all",
            "--app-support-dir",
            &support_s,
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    assert!(parse_browser_list(&[]).is_ok());
    assert!(parse_browser_list(&["bad".to_string()]).is_err());
    let _ov1 = resolve_overview(&engine, None, None);
    let _ov2 = resolve_overview(&engine, Some(bridge.clone()), None);
    let _ov3 = resolve_overview(&engine, Some(bridge), Some(support));
    Ok(())
}

/// 验证浏览器管家命令在不支持浏览器、非法动作与离线状态下的拒绝路径。
#[tokio::test]
async fn browser_care_commands_reject_invalid_and_offline_requests()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let bridge = tmp.path().join("bridge");
    fs::create_dir_all(&bridge)?;
    fs::set_permissions(&bridge, fs::Permissions::from_mode(0o700))?;
    let bridge_s = bridge.to_string_lossy().to_string();

    for rejected_argv in [
        vec!["omm", "browser-care", "host", "--browser", "safari"],
        vec![
            "omm",
            "browser-care",
            "install-host",
            "--extension-id",
            "bad",
            "--browser",
            "safari",
        ],
        vec![
            "omm",
            "browser-care",
            "uninstall-host",
            "--browser",
            "safari",
        ],
        vec!["omm", "browser-care", "action", "bad-opcode"],
        vec![
            "omm",
            "browser-care",
            "action",
            "close-duplicates",
            "--browser",
            "safari",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(rejected_argv)?).await,
            ExitCode::from(EXIT_CODE_REJECTED)
        );
    }
    let offline = Cli::try_parse_from([
        "omm",
        "browser-care",
        "action",
        "close-duplicates",
        "--bridge-dir",
        &bridge_s,
    ])?;
    assert_eq!(dispatch_command(&engine, offline).await, ExitCode::FAILURE);
    let offline_json = Cli::try_parse_from([
        "omm",
        "--json",
        "browser-care",
        "action",
        "close-duplicates",
        "--browser",
        "chrome",
        "--bridge-dir",
        &bridge_s,
    ])?;
    assert_eq!(
        dispatch_command(&engine, offline_json).await,
        ExitCode::FAILURE
    );
    let bad_bridge = tmp.path().join("wide_perms");
    fs::create_dir_all(&bad_bridge)?;
    fs::set_permissions(&bad_bridge, fs::Permissions::from_mode(0o755))?;
    let rejected_bridge = Cli::try_parse_from([
        "omm",
        "browser-care",
        "action",
        "close-duplicates",
        "--bridge-dir",
        &bad_bridge.to_string_lossy(),
    ])?;
    assert_eq!(
        dispatch_command(&engine, rejected_bridge).await,
        ExitCode::from(EXIT_CODE_REJECTED)
    );
    Ok(())
}

/// 验证第三方云盘夹具解码、防符号链接读取与非法 JSON 拦截边界。
#[test]
fn cloud_fixture_decoder_and_symlink_guards_cover_edges() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let raw_page = tmp.path().join("gdrive_raw.json");
    fs::write(&raw_page, r#"{"files":[]}"#)?;
    let link_path = tmp.path().join("sym.json");
    symlink(&raw_page, &link_path)?;
    assert!(read_bounded_no_follow(&link_path).is_err());
    assert!(read_bounded_no_follow(tmp.path()).is_err());
    assert!(decode_remote_fixture(&engine, RemoteCloudProvider::GoogleDrive, "{}", 0).is_err());
    for bad_json in [
        r#"{"quota":{}}"#,
        r#"{"pages":"bad"}"#,
        r#"{"pages":["not-an-object"]}"#,
    ] {
        assert!(
            decode_remote_fixture(&engine, RemoteCloudProvider::GoogleDrive, bad_json, 0).is_err()
        );
    }
    assert!(
        decode_remote_fixture(
            &engine,
            RemoteCloudProvider::GoogleDrive,
            r#"{"files":[],"quota":{"provider":"google_drive","account_email":"a@b.c","account_display_name":"A","used_bytes":1,"total_bytes":2,"trash_bytes":0}}"#,
            0
        )
        .is_ok()
    );
    Ok(())
}

/// 验证云盘直连与离线夹具分析命令的正反例分支。
#[tokio::test]
async fn cloud_commands_cover_fixtures_and_security_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let remote_fixture = tmp.path().join("gdrive_pages.json");
    fs::write(
        &remote_fixture,
        r#"{"now_epoch_secs":1760000000,"quota":{"user":{"emailAddress":"demo@example.com","displayName":"Demo"},"storageQuota":{"usage":"200000000","limit":"15000000000","usageInDriveTrash":"0"}},"pages":[{"files":[{"id":"f1","name":"huge.zip","size":"150000000","modifiedTime":"2024-01-01T00:00:00Z","mimeType":"application/zip","trashed":false}]}]}"#,
    )?;
    let raw_page = tmp.path().join("gdrive_raw.json");
    fs::write(
        &raw_page,
        r#"{"files":[{"id":"f2","name":"doc.pdf","size":"2000","modifiedTime":"2025-01-01T00:00:00Z"}]}"#,
    )?;
    let bad_json_file = tmp.path().join("broken.json");
    fs::write(&bad_json_file, b"{not valid json")?;
    let remote_s = remote_fixture.to_string_lossy().to_string();
    let raw_s = raw_page.to_string_lossy().to_string();
    let bad_json_s = bad_json_file.to_string_lossy().to_string();
    for argv in [
        vec!["omm", "cloud", "oauth-providers"],
        vec!["omm", "--json", "cloud", "oauth-providers"],
        vec![
            "omm",
            "cloud",
            "analyze-remote",
            "--provider",
            "google-drive",
            "--input",
            &remote_s,
        ],
        vec![
            "omm",
            "--json",
            "cloud",
            "analyze-remote",
            "--provider",
            "google-drive",
            "--input",
            &raw_s,
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }
    for fail_argv in [
        vec!["omm", "cloud", "scan", "--provider", "bad_cloud"],
        vec![
            "omm",
            "cloud",
            "analyze-remote",
            "--provider",
            "bad_cloud",
            "--input",
            &remote_s,
        ],
        vec![
            "omm",
            "cloud",
            "analyze-remote",
            "--provider",
            "google-drive",
            "--input",
            &bad_json_s,
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(fail_argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 构造用于命令行邮箱分析测试的单条零正文邮件头样本。
fn sample_mail_envelope() -> MailHeaderEnvelope {
    MailHeaderEnvelope {
        uid: 1,
        mailbox: "INBOX".to_string(),
        message_id: "<msg-1@shop.example>".to_string(),
        sender_email: "promo@shop.example".to_string(),
        sender_name: "Shop Promo".to_string(),
        subject: "Big Sale".to_string(),
        received_epoch_secs: 1_700_000_000,
        size_bytes: 50_000,
        is_seen: true,
        is_draft: false,
        is_in_trash: false,
        is_flagged: false,
        has_attachments: false,
        attachments: Vec::new(),
        list_unsubscribe_raw: Some("<https://shop.example/unsub>".to_string()),
        list_unsubscribe_post_raw: Some("List-Unsubscribe=One-Click".to_string()),
        auto_submitted: None,
        precedence: None,
        x_auto_response_suppress: None,
    }
}

/// 验证邮箱预设、零正文本地分析、防符号链接读取与退订 URL 防 SSRF 校验边界。
#[tokio::test]
async fn mail_commands_cover_presets_analysis_and_unsubscribe_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let mail_fixture = tmp.path().join("mail_headers.json");
    let mut non_one_click = sample_mail_envelope();
    non_one_click.uid = 2;
    non_one_click.sender_email = "noreply@alerts.example".to_string();
    non_one_click.list_unsubscribe_raw = None;
    non_one_click.list_unsubscribe_post_raw = None;
    non_one_click.auto_submitted = Some("auto-generated".to_string());
    fs::write(
        &mail_fixture,
        serde_json::to_string(&vec![sample_mail_envelope(), non_one_click])?,
    )?;
    let broken_mail = tmp.path().join("broken_mail.json");
    fs::write(&broken_mail, b"{invalid")?;
    let broken_mail_s = broken_mail.to_string_lossy().to_string();
    let link_path = tmp.path().join("sym_mail.json");
    symlink(&mail_fixture, &link_path)?;
    assert!(read_mail_bounded(&link_path).is_err());
    assert!(read_mail_bounded(tmp.path()).is_err());

    let mail_s = mail_fixture.to_string_lossy().to_string();
    for argv in [
        vec!["omm", "mail", "presets"],
        vec!["omm", "--json", "mail", "presets"],
        vec![
            "omm",
            "mail",
            "analyze",
            "--provider",
            "icloud",
            "--input",
            &mail_s,
            "--now-epoch-secs",
            "1760000000",
        ],
        vec![
            "omm",
            "--json",
            "mail",
            "analyze",
            "--provider",
            "icloud",
            "--input",
            &mail_s,
            "--now-epoch-secs",
            "1760000000",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }
    for fail_argv in [
        vec![
            "omm",
            "mail",
            "analyze",
            "--provider",
            "bad_mail",
            "--input",
            &mail_s,
        ],
        vec![
            "omm",
            "mail",
            "analyze",
            "--provider",
            "icloud",
            "--input",
            &broken_mail_s,
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(fail_argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 验证邮箱退订 URL 校验子命令在公网 HTTPS 与 SSRF 拒绝场景下的文本与 JSON 输出。
#[tokio::test]
async fn mail_validate_unsubscribe_command_covers_allow_and_reject()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    for ok_argv in [
        vec![
            "omm",
            "mail",
            "validate-unsubscribe",
            "--url",
            "https://unsubscribe.example.com/optout",
        ],
        vec![
            "omm",
            "--json",
            "mail",
            "validate-unsubscribe",
            "--url",
            "https://unsubscribe.example.com/optout",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(ok_argv)?).await,
            ExitCode::SUCCESS
        );
    }
    for bad_argv in [
        vec![
            "omm",
            "mail",
            "validate-unsubscribe",
            "--url",
            "http://127.0.0.1/ssrf",
        ],
        vec![
            "omm",
            "--json",
            "mail",
            "validate-unsubscribe",
            "--url",
            "http://127.0.0.1/ssrf",
        ],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(bad_argv)?).await,
            ExitCode::FAILURE
        );
    }
    Ok(())
}

/// 验证性能维护、硬件指标、杂乱整理与粉碎机命令的正例与参数校验失败路径。
#[tokio::test]
async fn perf_metrics_clutter_and_shred_commands_cover_all_branches()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let shred_target = tmp.path().join("secret.txt");
    fs::write(&shred_target, b"top secret content")?;
    let shred_s = shred_target.to_string_lossy().to_string();
    let clutter_dir = tmp.path().join("clutter");
    fs::create_dir_all(&clutter_dir)?;
    fs::write(clutter_dir.join("a.bin"), vec![9_u8; 4096])?;
    fs::write(clutter_dir.join("b.bin"), vec![9_u8; 4096])?;
    let clutter_s = clutter_dir.to_string_lossy().to_string();

    for argv in [
        vec!["omm", "perf", "list"],
        vec!["omm", "--json", "perf", "list"],
        vec![
            "omm",
            "perf",
            "run",
            "reindex_spotlight",
            "--volume",
            "/System/Volumes/VM",
        ],
        vec!["omm", "metrics", "--mode", "background"],
        vec!["omm", "clutter", "--path", &clutter_s, "--policy", "newest"],
        vec!["omm", "shred", &shred_s, &format!("{shred_s}/")],
        vec!["omm", "--json", "shred", &shred_s, "--force"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(argv)?).await,
            ExitCode::SUCCESS
        );
    }

    assert!(parse_sampling_mode("background").is_some());
    assert!(parse_sampling_mode("active_popover").is_some());
    assert!(parse_sampling_mode("bogus").is_none());

    for fail_argv in [
        vec!["omm", "metrics", "--mode", "unknown"],
        vec!["omm", "clutter", "--policy", "invalid_policy"],
        vec!["omm", "shred", &shred_s, "--passes", "9"],
        vec!["omm", "shred", "/System/Library"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(fail_argv)?).await,
            ExitCode::FAILURE
        );
    }
    for rejected in [
        vec!["omm", "perf", "run", "unknown_task"],
        vec!["omm", "extensions", "list", "--category", "invalid_cat"],
    ] {
        assert_eq!(
            dispatch_command(&engine, Cli::try_parse_from(rejected)?).await,
            ExitCode::from(EXIT_CODE_REJECTED)
        );
    }
    Ok(())
}
