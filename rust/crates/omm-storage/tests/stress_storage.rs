//! 验证文件型 WAL SQLite 持久化层在多线程高并发读写下的稳定性、数据完整性与有界耗时。

use std::error::Error;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use omm_domain::{
    ActivityModule, ActivityStatus, IgnoreMatchKind, IgnoreScope, NewActivityEvent, NewIgnoreRule,
};
use omm_storage::SqliteStorage;

type TestResult = Result<(), Box<dyn Error>>;

const WORKER_THREADS: usize = 6; // 并发压力测试工作线程总数
const OPS_PER_WORKER: usize = 40; // 每个工作线程执行的写入迭代轮数
const BYTES_PER_EVENT: u64 = 1_024; // 单条压测活动记录对应的释放字节数
const MAX_STRESS_DURATION_SECS: u64 = 15; // 并发压测允许的最大耗时秒数

/// 验证多线程并发写入活动记录、读写忽略清单与覆写快照无锁冲突且累计统计精确。
#[test]
fn concurrent_wal_reads_and_writes_stay_consistent_within_bound() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("stress_ohmymac.db");
    let store = Arc::new(SqliteStorage::open(&db_path)?);
    let barrier = Arc::new(Barrier::new(WORKER_THREADS));
    let started = Instant::now();
    let mut handles = Vec::with_capacity(WORKER_THREADS);

    for worker_id in 0..WORKER_THREADS {
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<(), String> {
            barrier_ref.wait();
            for step in 0..OPS_PER_WORKER {
                store_ref
                    .record_activity(NewActivityEvent {
                        module: ActivityModule::Cleanup,
                        action: format!("stress_op_{worker_id}"),
                        title: format!("并发压测 {worker_id}-{step}"),
                        detail: None,
                        reclaimed_bytes: BYTES_PER_EVENT,
                        item_count: 1,
                        status: ActivityStatus::Succeeded,
                    })
                    .map_err(|err| err.to_string())?;

                let rule = store_ref
                    .add_ignore_rule(NewIgnoreRule {
                        scope: IgnoreScope::Cleanup,
                        match_kind: IgnoreMatchKind::PathPrefix,
                        target: format!("/Users/stress/worker_{worker_id}/item_{step}"),
                        note: None,
                    })
                    .map_err(|err| err.to_string())?;

                if step % 2 == 0 {
                    let _ = store_ref
                        .remove_ignore_rule(&rule.id)
                        .map_err(|err| err.to_string())?;
                }
                let _ = store_ref
                    .save_scan_snapshot("stress_snapshot", &format!("{{\"step\":{step}}}"))
                    .map_err(|err| err.to_string())?;
                let _ = store_ref
                    .activity_summary()
                    .map_err(|err| err.to_string())?;
            }
            Ok(())
        }));
    }

    for handle in handles {
        let worker_result = handle.join().map_err(|_| "worker thread panicked")?;
        worker_result.map_err(|msg| format!("worker failed: {msg}"))?;
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(MAX_STRESS_DURATION_SECS),
        "stress test exceeded duration budget: {elapsed:?}"
    );

    let expected_events = (WORKER_THREADS * OPS_PER_WORKER) as u32;
    let summary = store.activity_summary()?;
    assert_eq!(summary.total_events, expected_events);
    assert_eq!(
        summary.total_reclaimed_bytes,
        u64::from(expected_events) * BYTES_PER_EVENT
    );

    let remaining_rules = store.list_ignore_rules(Some(IgnoreScope::Cleanup))?;
    assert_eq!(remaining_rules.len(), WORKER_THREADS * (OPS_PER_WORKER / 2));
    assert!(store.load_scan_snapshot("stress_snapshot")?.is_some());
    Ok(())
}
