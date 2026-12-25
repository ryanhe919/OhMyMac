//! 命令行 `omm mail presets`、`omm mail analyze` 与 `omm mail validate-unsubscribe` 隔离主目录黑盒端到端测试。

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{MailAnalysisReport, MailCategory, MailServerPreset};

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径
const SAMPLE_MAIL_FIXTURE_JSON: &str = r#"[
    {
        "uid": 10,
        "mailbox": "INBOX",
        "flags": ["\\Seen"],
        "size_bytes": 8200000,
        "raw_headers": "From: \"Media Team\" <media@studio.example.com>\r\nSubject: Q4 Demo Reel\r\nDate: Mon, 01 Dec 2025 10:00:00 +0000\r\nMessage-ID: <m10@studio.example.com>\r\n",
        "bodystructure": "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 400 8)(\"VIDEO\" \"MP4\" (\"NAME\" \"DemoReel.mp4\") NIL NIL \"BASE64\" 10000000 NIL (\"ATTACHMENT\" (\"FILENAME\" \"DemoReel.mp4\"))) \"MIXED\")"
    },
    {
        "uid": 11,
        "mailbox": "INBOX",
        "flags": [],
        "size_bytes": 210000,
        "raw_headers": "From: \"Deal Club\" <promo@deals.example.com>\r\nSubject: Flash Sale 40% off\r\nDate: Mon, 01 Sep 2025 10:00:00 +0000\r\nMessage-ID: <m11@deals.example.com>\r\nList-Unsubscribe: <https://unsub.deals.example.com/u/11>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    }
]"#; // 端到端测试使用的零正文邮箱头部夹具 JSON

/// 在完全隔离的临时 `HOME` 目录下运行 `omm` 子命令并返回完整输出。
fn run_omm_isolated(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 验证 `omm mail presets --json` 与表格输出返回全部 7 组纯 TLS 993 预设。
#[test]
fn e2e_cli_mail_presets_and_validate_unsubscribe() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let presets_json = run_omm_isolated(tmp.path(), &["mail", "presets", "--json"])?;
    assert_eq!(presets_json.status.code(), Some(0));
    let presets: Vec<MailServerPreset> = serde_json::from_slice(&presets_json.stdout)?;
    assert_eq!(presets.len(), 7);
    assert!(presets.iter().all(|p| p.tls_required && p.imap_port == 993));

    let presets_table = run_omm_isolated(tmp.path(), &["mail", "presets"])?;
    assert_eq!(presets_table.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&presets_table.stdout).contains("imap.mail.me.com"));

    let valid_unsub = run_omm_isolated(
        tmp.path(),
        &[
            "mail",
            "validate-unsubscribe",
            "--url",
            "https://unsub.example.com/one-click?id=9",
            "--json",
        ],
    )?;
    assert_eq!(valid_unsub.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&valid_unsub.stdout).contains("\"valid\": true"));

    let ssrf_unsub = run_omm_isolated(
        tmp.path(),
        &[
            "mail",
            "validate-unsubscribe",
            "--url",
            "https://169.254.169.254/latest/meta-data/",
            "--json",
        ],
    )?;
    assert_ne!(ssrf_unsub.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ssrf_unsub.stdout).contains("\"valid\": false"));
    Ok(())
}

/// 验证 `omm mail analyze` 准确分类零正文邮件头夹具并拒绝符号链接文件输入。
#[test]
fn e2e_cli_mail_analyze_and_symlink_rejection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fixture_path = tmp.path().join("mail_headers.json");
    let mut fh = File::create(&fixture_path)?;
    fh.write_all(SAMPLE_MAIL_FIXTURE_JSON.as_bytes())?;
    fh.sync_all()?;

    let input_str = fixture_path
        .to_str()
        .ok_or("fixture path must be valid UTF-8")?;
    let out = run_omm_isolated(
        tmp.path(),
        &[
            "mail",
            "analyze",
            "--input",
            input_str,
            "--promo-days",
            "30",
            "--forgotten-days",
            "90",
            "--min-attachment-mb",
            "5",
            "--now-epoch-secs",
            "1766550000",
            "--json",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0));

    let report: MailAnalysisReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.total_scanned_messages, 2);
    assert_eq!(report.sender_groups.len(), 2);
    assert_eq!(
        report.sender_groups[0].primary_category,
        MailCategory::LargeAttachments
    );
    assert_eq!(report.unsubscribable_sender_count, 1);

    let symlink_path = tmp.path().join("mail_link.json");
    symlink(&fixture_path, &symlink_path)?;
    let symlink_str = symlink_path
        .to_str()
        .ok_or("symlink path must be valid UTF-8")?;
    let symlink_out = run_omm_isolated(tmp.path(), &["mail", "analyze", "--input", symlink_str])?;
    assert_ne!(symlink_out.status.code(), Some(0));
    let _ = fs::remove_file(&symlink_path);
    Ok(())
}
