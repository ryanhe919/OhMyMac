//! 验证内存软件仓库的初始空态、全量覆写、快照克隆隔离与多线程并发一致性。

use std::sync::{Arc, Barrier};
use std::thread;

use omm_domain::{BinaryArchitecture, InstallSource, SoftwareItem};
use omm_storage::InMemorySoftwareStore;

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
