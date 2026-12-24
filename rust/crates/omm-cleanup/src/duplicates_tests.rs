//! 重复文件扫描器与四种主副本保留策略的单元测试套件。

use super::*;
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

/// 验证四种重复文件保留策略均准确选定预期主副本且每组严格仅保护一份主副本。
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
    let oldest_file = short_dir.join("x.bin");
    let docs_file = docs_deep.join("deck.bin");
    let newest_file = downloads.join("deck_latest.bin");

    fs::write(&oldest_file, &payload)?;
    fs::write(&docs_file, &payload)?;
    fs::write(&newest_file, &payload)?;

    let now = SystemTime::now();
    fs::OpenOptions::new()
        .write(true)
        .open(&oldest_file)?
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

    let newest_items =
        scan_duplicate_files_with_policy(&roots, &cfg, DuplicateRetentionPolicy::NewestModified);
    assert_eq!(
        newest_items.iter().filter(|i| i.is_group_primary).count(),
        1
    );
    let newest_primary = newest_items
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing newest primary")?;
    assert_eq!(newest_primary.title, "deck_latest.bin");
    assert!(!newest_primary.recommended_selected);

    let shortest_items =
        scan_duplicate_files_with_policy(&roots, &cfg, DuplicateRetentionPolicy::ShortestPath);
    let shortest_primary = shortest_items
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing shortest primary")?;
    assert_eq!(shortest_primary.title, "x.bin");

    let docs_items =
        scan_duplicate_files_with_policy(&roots, &cfg, DuplicateRetentionPolicy::PreferDocuments);
    let docs_primary = docs_items
        .iter()
        .find(|i| i.is_group_primary)
        .ok_or("missing documents primary")?;
    assert_eq!(docs_primary.title, "deck.bin");

    let oldest_items =
        scan_duplicate_files_with_policy(&roots, &cfg, DuplicateRetentionPolicy::OldestCreated);
    assert_eq!(
        oldest_items.iter().filter(|i| i.is_group_primary).count(),
        1
    );
    assert!(
        oldest_items
            .iter()
            .filter(|i| i.is_group_primary)
            .all(|i| !i.recommended_selected && i.risk == CleanupRiskLevel::Protected)
    );
    Ok(())
}
