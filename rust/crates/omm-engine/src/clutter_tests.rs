//! 个人杂乱文件整理引擎编排的作用域隔离忽略、跨标签主副本保护、路径去重汇总与取消控制测试套件。

use super::*;
use omm_domain::{DuplicateRetentionPolicy, IgnoreMatchKind, NewIgnoreRule};
use std::time::{Duration, SystemTime};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 验证杂乱扫描隔离 Cleanup 专属忽略项、执行跨标签主副本保护、去重统计字节并支持取消。
#[tokio::test]
async fn scan_clutter_enforces_scope_isolation_primary_protection_and_path_dedup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x42u8; 2_097_152];
    let keep_doc = docs.join("brief.pdf");
    let dup_dl = downloads.join("brief_copy.pdf");
    let ignored_clutter = downloads.join("ignored_clutter.dmg");
    let ignored_cleanup_only = downloads.join("cleanup_only.dmg");
    fs::write(&keep_doc, &payload)?;
    fs::write(&dup_dl, &payload)?;
    fs::write(&ignored_clutter, vec![0x11u8; 4096])?;
    fs::write(&ignored_cleanup_only, vec![0x22u8; 4096])?;

    let old_time = SystemTime::now() - Duration::from_secs(200 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&keep_doc)?
        .set_modified(old_time)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&dup_dl)?
        .set_modified(old_time)?;

    let engine = OhMyMacEngine::new_in_memory()?;
    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Clutter,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: ignored_clutter.to_string_lossy().to_string(),
        note: None,
    })?;
    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Cleanup,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: ignored_cleanup_only.to_string_lossy().to_string(),
        note: None,
    })?;

    let req = ClutterScanRequest {
        scan_roots: vec![root.to_string_lossy().to_string()],
        include_downloads: true,
        include_duplicates: true,
        include_large_old: true,
        include_ai_clutter: false,
        duplicate_policy: DuplicateRetentionPolicy::PreferDocuments,
        large_file_min_bytes: 1_048_576,
        large_file_min_days: 30,
        operation_id: Some("test-clutter-op".to_string()),
    };

    let report = engine.scan_clutter(req.clone(), |_| {}).await?;
    assert!(
        !report
            .downloads
            .iter()
            .any(|d| d.title == "ignored_clutter.dmg")
    );
    assert!(
        report
            .downloads
            .iter()
            .any(|d| d.title == "cleanup_only.dmg")
    );

    let large_primary = report
        .large_old_files
        .iter()
        .find(|item| item.title == "brief.pdf")
        .ok_or("missing primary in large_old_files")?;
    assert_eq!(large_primary.risk, CleanupRiskLevel::Protected);
    assert_eq!(large_primary.action, CleanupActionKind::AdvisoryOnly);

    let dup_redundant = report
        .duplicates
        .iter()
        .find(|item| !item.is_group_primary)
        .ok_or("missing redundant dup")?;
    let cleanup_only_dl = report
        .downloads
        .iter()
        .find(|d| d.title == "cleanup_only.dmg")
        .ok_or("missing cleanup_only.dmg")?;
    assert_eq!(
        report.total_reclaimable_bytes,
        dup_redundant.size_bytes + cleanup_only_dl.size_bytes
    );

    let _ = engine.cancel_operation("test-clutter-cancelled");
    let cancelled_req = ClutterScanRequest {
        operation_id: Some("test-clutter-cancelled".to_string()),
        ..req
    };
    assert!(engine.scan_clutter(cancelled_req, |_| {}).await.is_err());
    Ok(())
}

/// 验证杂乱扫描忽略主副本时提升幸存副本、丢弃单元素组，且不对普通重复与大旧文件误用 AI 数据守卫。
#[tokio::test]
async fn scan_clutter_promotes_primary_on_ignore_and_preserves_ordinary_chat_named_files()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&downloads)?;

    let dup_payload = vec![0x6Au8; 2_097_152];
    let p_doc = docs.join("chat_report.pdf");
    let p_dl1 = downloads.join("chat_report_copy1.pdf");
    let p_dl2 = downloads.join("chat_report_copy2.pdf");
    fs::write(&p_doc, &dup_payload)?;
    fs::write(&p_dl1, &dup_payload)?;
    fs::write(&p_dl2, &dup_payload)?;

    let pair_payload = vec![0x7Bu8; 1_572_864];
    let pair_a = docs.join("pair_a.bin");
    let pair_b = downloads.join("pair_b.bin");
    fs::write(&pair_a, &pair_payload)?;
    fs::write(&pair_b, &pair_payload)?;

    let large_ordinary = downloads.join("session_recording.db");
    fs::write(&large_ordinary, vec![0x8Cu8; 1_572_864])?;
    let old_time = SystemTime::now() - Duration::from_secs(120 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&large_ordinary)?
        .set_modified(old_time)?;

    let engine = OhMyMacEngine::new_in_memory()?;
    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Clutter,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: p_doc.to_string_lossy().to_string(),
        note: None,
    })?;
    let _ = engine.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Clutter,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: pair_b.to_string_lossy().to_string(),
        note: None,
    })?;

    let req = ClutterScanRequest {
        scan_roots: vec![root.to_string_lossy().to_string()],
        include_downloads: false,
        include_duplicates: true,
        include_large_old: true,
        include_ai_clutter: false,
        duplicate_policy: DuplicateRetentionPolicy::PreferDocuments,
        large_file_min_bytes: 1_048_576,
        large_file_min_days: 30,
        operation_id: None,
    };

    let report = engine.scan_clutter(req, |_| {}).await?;
    assert!(
        report
            .large_old_files
            .iter()
            .any(|item| item.title == "session_recording.db"),
        "ordinary large old file with session/.db name must not be dropped by AI guard"
    );
    assert!(
        !report
            .duplicates
            .iter()
            .any(|item| item.title.starts_with("pair_")),
        "singleton duplicate group must be dropped"
    );
    assert_eq!(report.duplicates.len(), 2);
    let primaries: Vec<&CleanupItem> = report
        .duplicates
        .iter()
        .filter(|item| item.is_group_primary)
        .collect();
    assert_eq!(primaries.len(), 1);
    assert!(!primaries[0].recommended_selected);
    assert_eq!(primaries[0].risk, CleanupRiskLevel::Protected);
    assert_eq!(primaries[0].action, CleanupActionKind::AdvisoryOnly);
    Ok(())
}
