//! 重复文件扫描器与四种主副本保留策略（含亚秒级创建时间与文稿目录边界）的单元测试套件。

use super::*;
use std::thread;
use std::time::{Duration, SystemTime};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 验证重复文件扫描可准确分组并保留唯一受保护主副本。
#[test]
fn finds_exact_duplicates_and_keeps_primary_copy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0xABu8; 32_768];
    fs::write(docs.join("report.pdf"), &payload)?;
    fs::write(downloads.join("report (1).pdf"), &payload)?;
    fs::write(downloads.join("different.pdf"), vec![0xCDu8; 32_768])?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.duplicate_min_bytes = 1024;

    let items = scan_duplicate_files(&[docs, downloads], &cfg);
    assert_eq!(items.len(), 2);

    let primary = items
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing primary duplicate")?;
    let dup = items
        .iter()
        .find(|i| !i.is_group_primary)
        .ok_or("missing non-primary duplicate")?;

    assert_eq!(primary.title, "report.pdf");
    assert!(!primary.recommended_selected);
    assert_eq!(primary.risk, CleanupRiskLevel::Protected);
    assert_eq!(dup.title, "report (1).pdf");
    assert!(dup.recommended_selected);
    assert_eq!(primary.group_id, dup.group_id);
    Ok(())
}

/// 验证全部四种重复文件保留策略（含 OldestCreated 亚秒级最早创建）均精确选定预期主副本。
#[test]
fn supports_all_four_duplicate_retention_policies() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs_deep = root.join("Documents/archive/2026");
    let short_dir = root.join("a");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs_deep)?;
    fs::create_dir_all(&short_dir)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x5Au8; 16_384];
    let oldest_created = root.join("sub/earliest_origin.bin");
    fs::create_dir_all(root.join("sub"))?;
    fs::write(&oldest_created, &payload)?;
    thread::sleep(Duration::from_millis(25));

    let short_file = short_dir.join("x.bin");
    fs::write(&short_file, &payload)?;
    thread::sleep(Duration::from_millis(25));

    let docs_file = docs_deep.join("deck.bin");
    fs::write(&docs_file, &payload)?;
    thread::sleep(Duration::from_millis(25));

    let newest_file = downloads.join("deck_latest.bin");
    fs::write(&newest_file, &payload)?;

    let now = SystemTime::now();
    fs::OpenOptions::new()
        .write(true)
        .open(&oldest_created)?
        .set_modified(now - Duration::from_secs(120 * 86_400))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&short_file)?
        .set_modified(now - Duration::from_secs(60 * 86_400))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&docs_file)?
        .set_modified(now - Duration::from_secs(10 * 86_400))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&newest_file)?
        .set_modified(now - Duration::from_secs(60))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.duplicate_min_bytes = 1024;
    let roots = vec![root];

    let checks = [
        (DuplicateRetentionPolicy::NewestModified, "deck_latest.bin"),
        (
            DuplicateRetentionPolicy::OldestCreated,
            "earliest_origin.bin",
        ),
        (DuplicateRetentionPolicy::ShortestPath, "x.bin"),
        (DuplicateRetentionPolicy::PreferDocuments, "deck.bin"),
    ];
    for (policy, expected_title) in checks {
        let items = scan_duplicate_files_with_policy(&roots, &cfg, policy);
        let primaries: Vec<_> = items.iter().filter(|i| i.is_group_primary).collect();
        assert_eq!(primaries.len(), 1);
        assert_eq!(
            primaries[0].title, expected_title,
            "unexpected primary for policy {policy:?}"
        );
        assert!(!primaries[0].recommended_selected);
        assert_eq!(primaries[0].risk, CleanupRiskLevel::Protected);
    }
    Ok(())
}

/// 验证优先文稿策略仅匹配父目录中的精确 Documents 目录段，不被伪目录名或同名文件误导。
#[test]
fn prefer_documents_rejects_false_positive_names_and_filenames() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let real_docs = root.join("Documents/nested/deep");
    let fake_not_docs = root.join("NotDocuments");
    let fake_my_docs = root.join("my_documents");
    let literal_file_dir = root.join("z");
    fs::create_dir_all(&real_docs)?;
    fs::create_dir_all(&fake_not_docs)?;
    fs::create_dir_all(&fake_my_docs)?;
    fs::create_dir_all(&literal_file_dir)?;

    let payload = vec![0x3Cu8; 12_288];
    fs::write(real_docs.join("budget.pdf"), &payload)?;
    fs::write(fake_not_docs.join("budget.pdf"), &payload)?;
    fs::write(fake_my_docs.join("budget.pdf"), &payload)?;
    fs::write(literal_file_dir.join("Documents"), &payload)?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.duplicate_min_bytes = 1024;

    let items = scan_duplicate_files_with_policy(
        std::slice::from_ref(&root),
        &cfg,
        DuplicateRetentionPolicy::PreferDocuments,
    );
    let primary = items
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing primary")?;
    assert_eq!(primary.title, "budget.pdf");
    assert!(
        primary
            .target_path
            .contains("/Documents/nested/deep/budget.pdf")
    );
    Ok(())
}
