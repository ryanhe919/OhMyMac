//! 验证内存软件仓库的初始空态、全量覆写、快照克隆隔离与多线程并发一致性。

use std::error::Error;
use std::sync::{Arc, Barrier};
use std::thread;

use omm_domain::{
    ActivityModule, ActivityStatus, BinaryArchitecture, CodeSignStatus, IgnoreMatchKind,
    IgnoreScope, InstallSource, NewActivityEvent, NewIgnoreRule, NotarizationStatus,
    SmartCarePreferences, SoftwareItem,
};
use omm_storage::{InMemorySoftwareStore, SqliteStorage};

type TestResult = Result<(), Box<dyn Error>>;

const WRITER_THREADS: usize = 4; // 并发压测写入线程数
const READER_THREADS: usize = 6; // 并发压测读取线程数
const ITERATIONS_PER_THREAD: usize = 80; // 单线程并发操作迭代次数
const BATCH_ITEM_COUNT: usize = 5; // 每次原子写入批次的条目数量

/// 构造用于内存存储测试的合成软件条目。
fn sample_software_item(
    id: &str,
    name: &str,
    source: InstallSource,
    version: &str,
) -> SoftwareItem {
    SoftwareItem {
        id: id.to_string(),
        name: name.to_string(),
        bundle_id: Some(format!("com.example.{name}")),
        version: Some(version.to_string()),
        bundle_version: Some(version.to_string()),
        source,
        install_path: format!("/Applications/{name}.app"),
        resolved_path: None,
        architecture: BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(1_048_576),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: Some(1_730_000_000),
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 生成属于同一批次标识的一致性软件条目集合。
fn build_generation_batch(writer_id: usize, step: usize) -> Vec<SoftwareItem> {
    let tag = format!("w{writer_id}-s{step}");
    (0..BATCH_ITEM_COUNT)
        .map(|idx| {
            sample_software_item(
                &format!("batch:{tag}:{idx}"),
                &format!("App{idx}"),
                InstallSource::AppBundle,
                &tag,
            )
        })
        .collect()
}

/// 验证默认初始化的内存软件仓库为空。
#[test]
fn default_store_starts_empty() {
    let store = InMemorySoftwareStore::default();
    assert!(store.list_all().is_empty());
}

/// 验证全量替换会彻底覆写旧快照并支持清空仓库。
#[test]
fn replace_all_overwrites_and_clears_snapshot() {
    let store = InMemorySoftwareStore::default();
    let initial = vec![
        sample_software_item("app:alpha", "Alpha", InstallSource::AppBundle, "1.0.0"),
        sample_software_item(
            "brew:formula:ripgrep",
            "ripgrep",
            InstallSource::HomebrewFormula,
            "14.1.0",
        ),
    ];

    store.replace_all(initial.clone());
    assert_eq!(store.list_all(), initial);

    let replacement = vec![sample_software_item(
        "brew:cask:iterm2",
        "iTerm",
        InstallSource::HomebrewCask,
        "3.5.0",
    )];
    store.replace_all(replacement.clone());
    assert_eq!(store.list_all(), replacement);

    store.replace_all(Vec::new());
    assert!(store.list_all().is_empty());
}

/// 验证读取快照返回独立克隆，外部修改不会污染仓库内部状态。
#[test]
fn list_all_returns_isolated_clone() {
    let store = InMemorySoftwareStore::default();
    let original = sample_software_item("app:beta", "Beta", InstallSource::AppBundle, "2.1.0");
    store.replace_all(vec![original.clone()]);

    let mut snapshot = store.list_all();
    assert_eq!(snapshot.len(), 1);
    snapshot[0].name = "MutatedName".to_string();
    snapshot[0].version = Some("9.9.9".to_string());
    snapshot.push(sample_software_item(
        "app:extra",
        "Extra",
        InstallSource::AppStore,
        "0.1.0",
    ));

    let fresh = store.list_all();
    assert_eq!(fresh, vec![original]);
}

/// 验证多线程高竞争并发读写下快照保持原子一致性且不发生死锁。
#[test]
fn concurrent_readers_and_writers_maintain_consistency_without_deadlock() {
    let store = Arc::new(InMemorySoftwareStore::default());
    let total_threads = WRITER_THREADS + READER_THREADS;
    let barrier = Arc::new(Barrier::new(total_threads));
    let mut handles = Vec::with_capacity(total_threads);

    for writer_id in 0..WRITER_THREADS {
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier_ref.wait();
            for step in 0..ITERATIONS_PER_THREAD {
                let batch = build_generation_batch(writer_id, step);
                store_ref.replace_all(batch);
            }
        }));
    }

    for _ in 0..READER_THREADS {
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier_ref.wait();
            for _ in 0..(ITERATIONS_PER_THREAD * 2) {
                let snap = store_ref.list_all();
                if snap.is_empty() {
                    continue;
                }
                assert_eq!(snap.len(), BATCH_ITEM_COUNT);
                let expected_version = snap[0].version.as_deref();
                assert!(
                    snap.iter()
                        .all(|item| item.version.as_deref() == expected_version)
                );
            }
        }));
    }

    for handle in handles {
        assert!(handle.join().is_ok(), "worker thread panicked");
    }

    let final_snapshot = store.list_all();
    assert_eq!(final_snapshot.len(), BATCH_ITEM_COUNT);
    let final_version = final_snapshot[0].version.as_deref();
    assert!(
        final_snapshot
            .iter()
            .all(|item| item.version.as_deref() == final_version)
    );
}

/// 验证操作历史记录支持写入、按模块过滤分页、汇总统计、清空及跨重开持久化。
#[test]
fn sqlite_activity_events_persist_filter_summarize_and_clear() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("ohmymac.db");

    {
        let store = SqliteStorage::open(&db_path)?;
        let e1 = store.record_activity(NewActivityEvent {
            module: ActivityModule::Cleanup,
            action: "deep_cleanup".to_string(),
            title: "深度清理".to_string(),
            detail: Some("移入废纸篓 3 项".to_string()),
            reclaimed_bytes: 2_000_000,
            item_count: 3,
            status: ActivityStatus::Succeeded,
        })?;
        let e2 = store.record_activity(NewActivityEvent {
            module: ActivityModule::Applications,
            action: "app_uninstall".to_string(),
            title: "卸载旧应用".to_string(),
            detail: None,
            reclaimed_bytes: 500_000,
            item_count: 1,
            status: ActivityStatus::Partial,
        })?;
        assert_ne!(e1.id, e2.id);
    }

    let reopened = SqliteStorage::open(&db_path)?;
    let all = reopened.list_activities(10, None)?;
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].module, ActivityModule::Applications);
    assert_eq!(all[1].module, ActivityModule::Cleanup);

    let cleanup_only = reopened.list_activities(10, Some(ActivityModule::Cleanup))?;
    assert_eq!(cleanup_only.len(), 1);
    assert_eq!(cleanup_only[0].reclaimed_bytes, 2_000_000);

    let summary = reopened.activity_summary()?;
    assert_eq!(summary.total_events, 2);
    assert_eq!(summary.total_reclaimed_bytes, 2_500_000);
    assert_eq!(summary.total_items_processed, 4);
    assert_eq!(summary.module_totals.len(), 2);
    assert_eq!(summary.module_totals[0].module, ActivityModule::Cleanup);

    let cleared = reopened.clear_activities()?;
    assert_eq!(cleared, 2);
    assert!(reopened.list_activities(10, None)?.is_empty());
    Ok(())
}

/// 验证跨模块忽略规则支持幂等去重、作用域匹配、备注更新、删除与旧清理配置迁移。
#[test]
fn sqlite_ignore_rules_deduplicate_match_and_migrate_legacy_paths() -> TestResult {
    let store = SqliteStorage::open_in_memory()?;

    let added = store.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: "/Users/demo/Projects/core/".to_string(),
        note: Some("初始备注".to_string()),
    })?;
    assert_eq!(added.target, "/Users/demo/Projects/core");

    let dedup = store.add_ignore_rule(NewIgnoreRule {
        scope: IgnoreScope::Global,
        match_kind: IgnoreMatchKind::PathPrefix,
        target: "/Users/demo/Projects/core".to_string(),
        note: Some("更新后备注".to_string()),
    })?;
    assert_eq!(dedup.id, added.id);
    assert_eq!(dedup.note.as_deref(), Some("更新后备注"));

    assert!(store.is_ignored(IgnoreScope::Cleanup, "/Users/demo/Projects/core/.venv")?);
    assert!(store.is_ignored(IgnoreScope::Applications, "/Users/demo/Projects/core")?);
    assert!(!store.is_ignored(IgnoreScope::Cleanup, "/Users/demo/Projects/core-v2")?);

    let legacy = vec![
        "/Users/demo/LegacyKeep/".to_string(),
        "docker:image:postgres:16".to_string(),
        "/".to_string(),
    ];
    let first_migrated = store.migrate_legacy_cleanup_ignored_paths(&legacy)?;
    let second_migrated = store.migrate_legacy_cleanup_ignored_paths(&legacy)?;
    assert_eq!(first_migrated, 2);
    assert_eq!(second_migrated, 0);
    assert!(store.is_ignored(IgnoreScope::Cleanup, "/Users/demo/LegacyKeep/node_modules")?);
    assert!(store.is_ignored(IgnoreScope::Cleanup, "docker:image:postgres:16")?);
    assert!(!store.is_ignored(IgnoreScope::Applications, "docker:image:postgres:16")?);

    assert!(store.remove_ignore_rule(&added.id)?);
    assert!(!store.remove_ignore_rule(&added.id)?);
    assert!(!store.is_ignored(IgnoreScope::Cleanup, "/Users/demo/Projects/core")?);
    Ok(())
}

/// 验证扫描快照缓存与智能养护偏好设置支持类型化读写与数据库重开持久化。
#[test]
fn sqlite_snapshots_and_smart_care_preferences_round_trip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("snapshots.db");
    let sample_items = vec![sample_software_item(
        "app:gamma",
        "Gamma",
        InstallSource::AppBundle,
        "3.0.0",
    )];

    {
        let store = SqliteStorage::open(&db_path)?;
        assert_eq!(
            store.load_smart_care_preferences()?,
            SmartCarePreferences::default()
        );
        store.save_snapshot_value("software_inventory", &sample_items)?;
        let custom = SmartCarePreferences {
            include_cleanup: true,
            include_protection: false,
            include_performance: true,
            include_updates: true,
            include_clutter: false,
            deep_scan_enabled: true,
        };
        store.save_smart_care_preferences(custom)?;
    }

    let reopened = SqliteStorage::open(&db_path)?;
    let loaded_items: Option<Vec<SoftwareItem>> =
        reopened.load_snapshot_value("software_inventory")?;
    assert_eq!(loaded_items, Some(sample_items));

    let prefs = reopened.load_smart_care_preferences()?;
    assert!(!prefs.include_protection);
    assert!(!prefs.include_clutter);
    assert!(prefs.deep_scan_enabled);

    assert!(reopened.delete_scan_snapshot("software_inventory")?);
    assert!(
        reopened
            .load_snapshot_value::<Vec<SoftwareItem>>("software_inventory")?
            .is_none()
    );
    Ok(())
}
