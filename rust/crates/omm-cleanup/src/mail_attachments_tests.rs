//! Apple Mail 本地附件扫描与权限受限降级单元测试。

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use omm_domain::{CleanupActionKind, CleanupConfig, CleanupRiskLevel};

use crate::mail_attachments::scan_mail_attachments_in;

type TestResult = Result<(), Box<dyn Error>>;

const MAIL_DOWNLOADS_FIXTURE_REL: &str =
    "Library/Containers/com.apple.mail/Data/Library/Mail Downloads"; // 测试夹具使用的 Mail 下载缓存相对路径

/// 验证扫描可区分 Mail Downloads 安全缓存与邮箱需复核附件并严格排除正文与索引文件。
#[test]
fn scans_downloads_and_mailbox_attachments_without_touching_emlx_or_envelope_index() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home_buf = fs::canonicalize(tmp.path())?;
    let home = home_buf.as_path();

    let downloads = home.join(MAIL_DOWNLOADS_FIXTURE_REL).join("UUID-001");
    fs::create_dir_all(&downloads)?;
    fs::write(downloads.join("slides.pdf"), vec![1u8; 8192])?;
    fs::write(downloads.join("stray.emlx"), vec![2u8; 4096])?;
    fs::write(downloads.join("Envelope Index"), vec![3u8; 4096])?;

    let mail_data = home.join("Library/Mail/V10/MailData");
    fs::create_dir_all(&mail_data)?;
    fs::write(mail_data.join("Envelope Index"), vec![4u8; 8192])?;
    fs::write(mail_data.join("Envelope Index-wal"), vec![5u8; 4096])?;
    let mail_data_att = mail_data.join("Attachments");
    fs::create_dir_all(&mail_data_att)?;
    fs::write(mail_data_att.join("trap.pdf"), vec![6u8; 4096])?;

    let messages = home.join("Library/Mail/V10/Acc1/INBOX.mbox/Hash/Data/0/Messages");
    fs::create_dir_all(&messages)?;
    fs::write(messages.join("1001.emlx"), vec![7u8; 8192])?;
    fs::write(messages.join("1002.partial.emlx"), vec![8u8; 8192])?;

    let attachments = home.join("Library/Mail/V10/Acc1/INBOX.mbox/Hash/Data/0/Attachments/1/2");
    fs::create_dir_all(&attachments)?;
    fs::write(attachments.join("invoice.zip"), vec![9u8; 16384])?;
    fs::write(attachments.join("1003.emlx"), vec![10u8; 4096])?;
    fs::write(attachments.join("Envelope Index-shm"), vec![11u8; 4096])?;
    fs::write(attachments.join(".DS_Store"), vec![12u8; 4096])?;

    let cfg = CleanupConfig::default_macos();
    let result = scan_mail_attachments_in(home, &cfg, 0);

    assert_eq!(result.restricted_dirs, 0);
    assert!(result.warnings.is_empty());
    assert_eq!(result.items.len(), 2);

    let dl_item = result
        .items
        .iter()
        .find(|i| i.title.contains("slides.pdf"))
        .ok_or("missing download attachment")?;
    assert_eq!(dl_item.risk, CleanupRiskLevel::Safe);
    assert!(dl_item.recommended_selected);
    assert_eq!(dl_item.action, CleanupActionKind::MoveToTrash);

    let mb_item = result
        .items
        .iter()
        .find(|i| i.title.contains("invoice.zip"))
        .ok_or("missing mailbox attachment")?;
    assert_eq!(mb_item.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!mb_item.recommended_selected);
    assert_eq!(mb_item.action, CleanupActionKind::MoveToTrash);

    for item in &result.items {
        assert!(!item.target_path.contains(".emlx"));
        assert!(!item.target_path.contains("Envelope Index"));
        assert!(!item.target_path.contains("MailData"));
    }
    Ok(())
}

/// 验证遇到无读取权限的邮件目录时不会崩溃并返回清晰的完全磁盘访问权限提示。
#[test]
fn handles_permission_denied_gracefully_with_fda_warning() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home_buf = fs::canonicalize(tmp.path())?;
    let home = home_buf.as_path();
    let locked_dir = home.join(MAIL_DOWNLOADS_FIXTURE_REL);
    fs::create_dir_all(&locked_dir)?;
    fs::write(locked_dir.join("hidden.pdf"), vec![1u8; 4096])?;
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000))?;

    let cfg = CleanupConfig::default_macos();
    let result = scan_mail_attachments_in(home, &cfg, 0);
    let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700));

    assert!(result.restricted_dirs >= 1);
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("完全磁盘访问权限"))
    );
    assert!(result.items.iter().any(|i| {
        i.id == "advisory:mail_fda_restricted"
            && i.action == CleanupActionKind::AdvisoryOnly
            && i.risk == CleanupRiskLevel::Protected
            && !i.target_path.starts_with('/')
    }));
    Ok(())
}

/// 验证忽略邮件权限提示条目仅隐藏该提示本身，不会前缀屏蔽真实邮件附件的后续扫描。
#[test]
fn ignoring_mail_fda_advisory_does_not_suppress_real_mailbox_attachments() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home_buf = fs::canonicalize(tmp.path())?;
    let home = home_buf.as_path();
    let locked_downloads = home.join(MAIL_DOWNLOADS_FIXTURE_REL);
    let attachments = home.join("Library/Mail/V10/Acc1/INBOX.mbox/Hash/Data/0/Attachments/1/2");
    fs::create_dir_all(&locked_downloads)?;
    fs::create_dir_all(&attachments)?;
    fs::write(attachments.join("contract.pdf"), vec![7u8; 8192])?;
    fs::set_permissions(&locked_downloads, fs::Permissions::from_mode(0o000))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.ignored_paths
        .push("advisory:mail_fda_restricted".to_string());
    let result = scan_mail_attachments_in(home, &cfg, 0);
    let _ = fs::set_permissions(&locked_downloads, fs::Permissions::from_mode(0o700));

    assert!(
        !result
            .items
            .iter()
            .any(|i| i.id == "advisory:mail_fda_restricted")
    );
    assert!(
        result
            .items
            .iter()
            .any(|i| i.title.contains("contract.pdf"))
    );
    Ok(())
}
