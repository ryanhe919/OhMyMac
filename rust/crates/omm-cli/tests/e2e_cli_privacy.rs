//! 命令行 `omm privacy` 黑盒端到端契约测试：在隔离 HOME 沙盒验证白名单、扫描、dry-run 与真实清理。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use omm_domain::{
    ActivityEvent, ActivityStatus, BrowserKind, PrivacyCategory, PrivacyCleanReport,
    PrivacyScanReport,
};
use rusqlite::Connection;
use serde::Deserialize;

type TestResult = Result<(), Box<dyn Error>>;

const OMM_BIN: &str = env!("CARGO_BIN_EXE_omm"); // 编译产物命令行二进制可执行文件路径

/// 反序列化 `omm privacy whitelist --json` 输出结果的测试结构体。
#[derive(Debug, Deserialize)]
struct CliWhitelistPayload {
    domains: Vec<String>,
}

/// 在隔离临时主目录下执行 `omm` 命令行子进程并返回输出。
fn run_omm_in_home(home: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(OMM_BIN)
        .env("HOME", home)
        .args(args)
        .output()?)
}

/// 在隔离沙盒主目录中构造 Brave 浏览器 Cookie 数据库与系统 `.sfl3` 最近文件夹具。
fn seed_sandbox_home(home: &Path) -> TestResult {
    let brave_dir = home.join("Library/Application Support/BraveSoftware/Brave-Browser/Default");
    fs::create_dir_all(&brave_dir)?;
    let cookie_db = brave_dir.join("Cookies");
    let conn = Connection::open(&cookie_db)?;
    conn.execute_batch(
        "
        CREATE TABLE cookies (host_key TEXT NOT NULL, name TEXT NOT NULL);
        INSERT INTO cookies VALUES ('.github.com', 'sess');
        INSERT INTO cookies VALUES ('api.github.com', 'tok');
        INSERT INTO cookies VALUES ('evil-github.com', 'spoof');
        INSERT INTO cookies VALUES ('tracker.ad', 'uid');
        ",
    )?;
    drop(conn);

    let sfl_dir = home.join("Library/Application Support/com.apple.sharedfilelist");
    fs::create_dir_all(&sfl_dir)?;
    fs::write(
        sfl_dir.join("com.apple.LSSharedFileList.RecentDocuments.sfl3"),
        vec![0x33u8; 512],
    )?;
    Ok(())
}

/// 验证 `omm privacy whitelist/scan/clean` 完整黑盒闭环，包括白名单保留与操作历史记录。
#[test]
fn e2e_privacy_cli_whitelist_scan_dry_run_clean_and_history() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = fs::canonicalize(tmp.path())?;
    seed_sandbox_home(&home)?;

    let add_out = run_omm_in_home(
        &home,
        &["privacy", "whitelist", "add", ".GitHub.com", "--json"],
    )?;
    assert_eq!(add_out.status.code(), Some(0));
    let wl: CliWhitelistPayload = serde_json::from_slice(&add_out.stdout)?;
    assert_eq!(wl.domains, vec!["github.com".to_string()]);

    let list_out = run_omm_in_home(&home, &["privacy", "whitelist", "list", "--json"])?;
    assert_eq!(list_out.status.code(), Some(0));
    let wl_list: CliWhitelistPayload = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(wl_list.domains, vec!["github.com".to_string()]);

    let scan_out = run_omm_in_home(&home, &["privacy", "scan", "--json"])?;
    assert_eq!(scan_out.status.code(), Some(0));
    let scan: PrivacyScanReport = serde_json::from_slice(&scan_out.stdout)?;
    assert_eq!(scan.cookie_whitelist, vec!["github.com".to_string()]);

    let sfl_finding = scan
        .findings
        .iter()
        .find(|f| f.category == PrivacyCategory::SystemRecentItems)
        .ok_or("expected .sfl3 recent items finding")?;
    let brave_cookie = scan
        .findings
        .iter()
        .find(|f| {
            f.browser == Some(BrowserKind::Brave) && f.category == PrivacyCategory::BrowserCookies
        })
        .ok_or("expected Brave cookies finding")?;
    assert_eq!(brave_cookie.item_count, 4);
    assert_eq!(brave_cookie.whitelisted_cookie_count, 2);

    let joined_ids = format!("{},{}", sfl_finding.id, brave_cookie.id);
    let dry_out = run_omm_in_home(
        &home,
        &[
            "privacy",
            "clean",
            "--ids",
            &joined_ids,
            "--dry-run",
            "--json",
        ],
    )?;
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_report: PrivacyCleanReport = serde_json::from_slice(&dry_out.stdout)?;
    assert!(dry_report.dry_run);
    let sfl_path = home.join(
        "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
    );
    assert!(sfl_path.exists());

    let clean_out = run_omm_in_home(&home, &["privacy", "clean", "--ids", &joined_ids, "--json"])?;
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_report: PrivacyCleanReport = serde_json::from_slice(&clean_out.stdout)?;
    assert!(!clean_report.dry_run);
    assert_eq!(clean_report.failed_count, 0);
    assert!(!sfl_path.exists());

    if !scan.running_browsers.contains(&BrowserKind::Brave) {
        let cookie_db =
            home.join("Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies");
        let conn = Connection::open(&cookie_db)?;
        let mut stmt = conn.prepare("SELECT host_key FROM cookies ORDER BY host_key")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut remaining = Vec::new();
        for row in rows {
            remaining.push(row?);
        }
        assert_eq!(
            remaining,
            vec![".github.com".to_string(), "api.github.com".to_string()]
        );
    }

    let hist_out = run_omm_in_home(&home, &["history", "--module", "protection", "--json"])?;
    assert_eq!(hist_out.status.code(), Some(0));
    let activities: Vec<ActivityEvent> = serde_json::from_slice(&hist_out.stdout)?;
    assert_eq!(activities.len(), 1);
    assert_eq!(activities[0].action, "clean_privacy_traces");
    assert!(matches!(
        activities[0].status,
        ActivityStatus::Succeeded | ActivityStatus::Partial
    ));

    let rm_out = run_omm_in_home(
        &home,
        &["privacy", "whitelist", "remove", "github.com", "--json"],
    )?;
    assert_eq!(rm_out.status.code(), Some(0));
    let wl_after: CliWhitelistPayload = serde_json::from_slice(&rm_out.stdout)?;
    assert!(wl_after.domains.is_empty());
    Ok(())
}
