//! Apple Mail 附件、全卷废纸篓清倒与 Time Machine 快照瘦身专项安全集成测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use omm_cleanup::DeepCleanupService;
use omm_cleanup::mail_attachments::scan_mail_attachments_in;
use omm_cleanup::timemachine::{is_valid_snapshot_date, parse_timemachine_resource_id};
use omm_cleanup::trash_bins::empty_trash_dir_checked;
use omm_domain::{CleanupActionKind, CleanupActionRequest, CleanupConfig, MacOsSafetyGuard};

type TestResult = Result<(), Box<dyn Error>>;

/// 构造用于存储回收安全测试的单条清理动作请求。
fn build_request(
    item_id: &str,
    action: CleanupActionKind,
    resource_id: &str,
    target_path: &str,
) -> CleanupActionRequest {
    CleanupActionRequest {
        item_id: item_id.to_string(),
        action,
        resource_id: resource_id.to_string(),
        target_path: target_path.to_string(),
    }
}

/// 验证全卷废纸篓清倒严格拦截任意目录、路径穿越及指向废纸篓外部的符号链接逃逸。
#[tokio::test]
async fn empty_trash_volume_rejects_arbitrary_paths_traversal_and_symlink_escapes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let valid_trash = home.join(".Trash");
    let desktop = home.join("Desktop");
    let canary = desktop.join("important.txt");
    fs::create_dir_all(&valid_trash)?;
    fs::create_dir_all(&desktop)?;
    fs::write(&canary, b"do-not-delete")?;

    let fake_trash_link = root.join("symlink_to_desktop");
    symlink(&desktop, &fake_trash_link)?;
    let link_inside_trash = valid_trash.join("escape_to_desktop");
    symlink(&desktop, &link_inside_trash)?;
    let nested_dir = valid_trash.join("nested_folder");
    fs::create_dir_all(&nested_dir)?;
    let nested_link = nested_dir.join("escape_nested");
    symlink(&desktop, &nested_link)?;
    let trash_file = valid_trash.join("disposable.tmp");
    fs::write(&trash_file, vec![0xAAu8; 4096])?;

    let allowed = vec![valid_trash.clone()];
    let traversal = valid_trash.join("../Desktop");
    let dot_segment = PathBuf::from(format!("{}/.", valid_trash.display()));
    let nul_path = PathBuf::from(format!("{}\0evil", valid_trash.display()));

    for rejected in [
        &desktop,
        &fake_trash_link,
        &traversal,
        &dot_segment,
        &nul_path,
        &PathBuf::from("relative/.Trash"),
        &PathBuf::from("/"),
        &PathBuf::from("/etc"),
    ] {
        assert!(
            empty_trash_dir_checked(rejected, &allowed).is_err(),
            "empty_trash_dir_checked must reject {}",
            rejected.display()
        );
    }

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    let home_env = std::env::var("HOME").unwrap_or_else(|_| "/Users/demo".to_string());
    let home_traversal = format!("{home_env}/.Trash/../Desktop");
    for bad_target in [
        "",
        "   ",
        "/",
        "/tmp",
        "/Volumes/USB/.Trashes/0",
        "/Volumes/USB/Data",
        &home_traversal,
        &desktop.to_string_lossy(),
    ] {
        let req = build_request(
            "trash-sec",
            CleanupActionKind::EmptyTrashVolume,
            bad_target,
            bad_target,
        );
        let outcome = service.execute_cli_action(&req).await;
        assert!(
            !outcome.succeeded,
            "execute_cli_action must reject EmptyTrashVolume target {bad_target:?}"
        );
        assert_eq!(outcome.reclaimed_bytes, 0);
    }

    let cleaned = empty_trash_dir_checked(&valid_trash, &allowed)?;
    assert!(valid_trash.is_dir());
    assert!(cleaned.failed_entries.is_empty());
    assert_eq!(cleaned.removed_count, 4);
    assert!(!trash_file.exists());
    assert!(!nested_dir.exists());
    assert!(fs::symlink_metadata(&link_inside_trash).is_err());
    assert!(desktop.is_dir());
    assert!(canary.is_file());
    Ok(())
}

/// 验证 Time Machine 快照参数校验与执行器严格拦截命令注入、标志注入、路径穿越与空字节。
#[tokio::test]
async fn timemachine_validator_and_executor_reject_command_injection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let canary = root.join("tmutil_injection_canary");
    let semicolon_canary = format!("2026-01-01-000000; touch {}", canary.display());
    let subshell_canary = format!("$(touch {})", canary.display());

    let bad_dates = [
        "",
        "   ",
        "2026-01-01-000000; rm -rf /",
        &semicolon_canary,
        "$(whoami)",
        &subshell_canary,
        "--flag",
        "-a",
        "../..",
        "2026-01-01-000000\0evil",
        "2026-01-01-000000\nwhoami",
        "2026-01-01-000000 | id",
        "2026-13-01-000000",
    ];

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), CleanupConfig::default());
    for (idx, bad_date) in bad_dates.iter().enumerate() {
        assert!(!is_valid_snapshot_date(bad_date));
        let resource_id = format!("tm:delete:{bad_date}");
        assert!(parse_timemachine_resource_id(&resource_id).is_err());

        let req = build_request(
            &format!("tm-sec-{idx}"),
            CleanupActionKind::TimeMachineThinSnapshots,
            &resource_id,
            "timemachine://snapshot/invalid",
        );
        let outcome = service.execute_cli_action(&req).await;
        assert!(
            !outcome.succeeded,
            "tmutil action must reject payload {bad_date:?}, got: {}",
            outcome.message
        );
        assert_eq!(outcome.reclaimed_bytes, 0);
        assert!(!outcome.message.is_empty());
        assert!(!canary.exists());
    }

    for bad_resource in [
        "",
        "   ",
        "--force",
        "tm:thin:default; rm -rf /",
        "tm:other",
    ] {
        assert!(parse_timemachine_resource_id(bad_resource).is_err());
        let req = build_request(
            "tm-sec-res",
            CleanupActionKind::TimeMachineThinSnapshots,
            bad_resource,
            "timemachine://invalid",
        );
        let outcome = service.execute_cli_action(&req).await;
        assert!(!outcome.succeeded);
        assert_eq!(outcome.reclaimed_bytes, 0);
    }
    Ok(())
}

/// 验证 Apple Mail 附件扫描绝不返回邮件正文、索引数据库或指向外部的符号链接。
#[test]
fn mail_attachments_never_returns_emlx_envelope_index_or_symlinks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let home = root.join("home");
    let external = root.join("external_secret.pdf");
    fs::write(&external, vec![0x55u8; 8192])?;

    let downloads = home.join("Library/Containers/com.apple.mail/Data/Library/Mail Downloads/D1");
    let mail_data = home.join("Library/Mail/V11/MailData/Attachments");
    let messages = home.join("Library/Mail/V11/Acc/INBOX.mbox/Guid/Data/0/Messages");
    let attachments = home.join("Library/Mail/V11/Acc/INBOX.mbox/Guid/Data/0/Attachments/4/2");
    fs::create_dir_all(&downloads)?;
    fs::create_dir_all(&mail_data)?;
    fs::create_dir_all(&messages)?;
    fs::create_dir_all(&attachments)?;

    fs::write(downloads.join("safe.pdf"), vec![1u8; 4096])?;
    fs::write(downloads.join("injected.emlx"), vec![2u8; 4096])?;
    fs::write(downloads.join("Envelope Index"), vec![3u8; 4096])?;
    symlink(&external, downloads.join("link_external.pdf"))?;
    symlink(Path::new("/etc/hosts"), downloads.join("link_hosts.pdf"))?;

    fs::write(mail_data.join("trap.pdf"), vec![4u8; 4096])?;
    fs::write(messages.join("42.emlx"), vec![5u8; 4096])?;
    fs::write(attachments.join("receipt.pdf"), vec![6u8; 4096])?;
    fs::write(attachments.join("99.partial.emlx"), vec![7u8; 4096])?;
    fs::write(attachments.join("100.emlxpart"), vec![8u8; 4096])?;
    fs::write(attachments.join("Envelope Index-wal"), vec![9u8; 4096])?;
    symlink(&external, attachments.join("link_mailbox.pdf"))?;

    let cfg = CleanupConfig::default_macos();
    let result = scan_mail_attachments_in(&home, &cfg, 0);
    let paths: Vec<&str> = result
        .items
        .iter()
        .map(|i| i.target_path.as_str())
        .collect();

    assert_eq!(result.items.len(), 2);
    assert!(paths.iter().any(|p| p.ends_with("safe.pdf")));
    assert!(paths.iter().any(|p| p.ends_with("receipt.pdf")));
    for path in paths {
        assert!(!path.contains(".emlx"));
        assert!(!path.contains("Envelope Index"));
        assert!(!path.contains("MailData"));
        assert!(!path.contains("Messages"));
        assert!(!path.contains("link_"));
        assert!(!path.contains("external_secret"));
    }
    Ok(())
}
