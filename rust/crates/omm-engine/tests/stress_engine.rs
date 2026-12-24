//! 核心引擎压力与并发集成测试，验证高频路径校验吞吐、并发扫描竞争与取消风暴收敛性。

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use omm_domain::{
    BinaryArchitecture, CodeSignStatus, DomainError, InstallSource, NotarizationStatus,
    SoftwareItem, SoftwareProvider,
};
use omm_engine::OhMyMacEngine;

type TestResult = Result<(), Box<dyn Error>>;

const PATH_STRESS_ITERATIONS: usize = 10_000; // 高频路径安全校验压测总次数
const PATH_STRESS_MAX_SECS: u64 = 1; // 路径安全校验吞吐压测允许的最大耗时秒数
const CONCURRENT_WORKERS: usize = 16; // 并发健康检查与扫描竞争压测协程数量
const CONCURRENT_ROUNDS_PER_WORKER: usize = 4; // 每个并发协程执行的扫描竞争轮次
const CONCURRENT_RACE_MAX_SECS: u64 = 3; // 并发扫描与取消竞争压测允许的最大耗时秒数
const CANCEL_STORM_WORKERS: usize = 20; // 并发操作取消风暴测试的协程数量
const CANCEL_OPS_PER_WORKER: usize = 50; // 每个取消风暴协程触发的取消操作次数
const CANCEL_STORM_MAX_SECS: u64 = 3; // 并发操作取消风暴测试允许的最大耗时秒数

/// 生成确定性合成软件清单的并发压测自定义提供方。
struct SyntheticProvider {
    id: &'static str,
    display_name: &'static str,
    item_count: usize,
    scan_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SoftwareProvider for SyntheticProvider {
    /// 返回合成提供方的唯一标识。
    fn id(&self) -> &'static str {
        self.id
    }

    /// 返回合成提供方的展示名称。
    fn display_name(&self) -> &'static str {
        self.display_name
    }

    /// 异步让出调度并返回指定数量的合成软件条目。
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        self.scan_calls.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
        let mut items = Vec::with_capacity(self.item_count);
        for idx in 0..self.item_count {
            items.push(build_synthetic_software(self.id, idx));
        }
        Ok(items)
    }
}

/// 构造单条用于引擎并发压测的合成软件领域对象。
fn build_synthetic_software(provider_id: &str, index: usize) -> SoftwareItem {
    SoftwareItem {
        id: format!("{provider_id}:app-{index:03}"),
        name: format!("SynthApp-{provider_id}-{index:03}"),
        bundle_id: Some(format!("com.synth.{provider_id}.app{index:03}")),
        version: Some("1.0.0".to_string()),
        bundle_version: Some("100".to_string()),
        source: InstallSource::AppBundle,
        install_path: format!("/Applications/SynthApp-{provider_id}-{index:03}.app"),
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
        cask_zap_paths: vec![],
        last_used_epoch: None,
        app_group_ids: vec![],
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 执行单个并发竞争协程的健康检查、全量扫描、缓存读取与取消调用循环。
async fn run_race_worker(engine: Arc<OhMyMacEngine>, worker_id: usize) -> Result<usize, String> {
    let mut progress_events = 0usize;
    for round in 0..CONCURRENT_ROUNDS_PER_WORKER {
        let health = engine.health();
        if health.engine_version.is_empty() || health.registered_providers.len() != 2 {
            return Err(format!("invalid health metadata: {health:?}"));
        }

        let counter = Arc::new(AtomicUsize::new(0));
        let counter_cb = Arc::clone(&counter);
        let items = engine
            .scan_all(move |_| {
                counter_cb.fetch_add(1, Ordering::Relaxed);
            })
            .await
            .map_err(|err| format!("worker {worker_id} scan failed: {err}"))?;
        if items.len() != 10 {
            return Err(format!("expected 10 merged items, got {}", items.len()));
        }
        progress_events += counter.load(Ordering::Relaxed);

        let cached = engine.cached_software();
        if cached.len() != 10 {
            return Err(format!("expected 10 cached items, got {}", cached.len()));
        }

        let op_id = format!("race-cancel-{worker_id}-{round}");
        let _ = engine.cancel_operation(&op_id);
        let _ = engine.cancel_operation("shared-race-op");
    }
    Ok(progress_events)
}

/// 执行单个取消风暴协程的并发取消、快速失败操作校验与扫描任务中止。
async fn run_cancel_storm_worker(
    engine: Arc<OhMyMacEngine>,
    worker_id: usize,
) -> Result<Vec<String>, String> {
    let mut op_ids = Vec::with_capacity(CANCEL_OPS_PER_WORKER);
    for seq in 0..CANCEL_OPS_PER_WORKER {
        let op_id = format!("storm-{worker_id:02}-{seq:03}");
        op_ids.push(op_id.clone());

        let _ = engine.cancel_operation(&op_id);
        let _ = engine.cancel_operation("storm-global-hotspot");

        if seq.is_multiple_of(5) {
            let reject_res = engine
                .run_pkg_installer_with_askpass(
                    op_id.clone(),
                    PathBuf::from("/tmp/omm-nonexistent-storm.txt"),
                    |_| {},
                    None,
                )
                .await;
            if reject_res.is_ok() {
                return Err(format!("invalid pkg unexpectedly succeeded for {op_id}"));
            }
            let _ = engine.cancel_operation(&op_id);
        }

        if seq.is_multiple_of(10) {
            let engine_scan = Arc::clone(&engine);
            let handle = tokio::spawn(async move { engine_scan.scan_all(|_| {}).await });
            tokio::task::yield_now().await;
            handle.abort();
            let _ = handle.await;
        }
    }
    Ok(op_ids)
}

/// 验证 10000 次路径安全校验在高频调用下准确无误且总耗时低于 1 秒。
#[test]
fn stress_validate_removable_path_10000_calls() {
    let engine = OhMyMacEngine::with_providers(vec![]);
    let safe_paths: Vec<PathBuf> = (0..50)
        .map(|i| PathBuf::from(format!("/Applications/BenchSafeApp{i:02}.app")))
        .collect();
    let blocked_paths: Vec<PathBuf> = vec![
        PathBuf::from("/System/Applications/Safari.app"),
        PathBuf::from("/etc/hosts"),
        PathBuf::from("/Applications/../System/Library"),
        PathBuf::from("/Users/bench/repo/.git/HEAD"),
        PathBuf::from("relative/bad/path"),
    ];

    let started = Instant::now();
    let mut allowed = 0usize;
    let mut blocked = 0usize;
    for idx in 0..PATH_STRESS_ITERATIONS {
        if idx.is_multiple_of(2) {
            let candidate = &safe_paths[(idx / 2) % safe_paths.len()];
            if engine.validate_removable_path(candidate).is_ok() {
                allowed += 1;
            }
        } else {
            let candidate = &blocked_paths[(idx / 2) % blocked_paths.len()];
            if engine.validate_removable_path(candidate).is_err() {
                blocked += 1;
            }
        }
    }
    let elapsed = started.elapsed();

    assert_eq!(allowed, PATH_STRESS_ITERATIONS / 2);
    assert_eq!(blocked, PATH_STRESS_ITERATIONS / 2);
    assert!(
        elapsed < Duration::from_secs(PATH_STRESS_MAX_SECS),
        "10,000 safety path checks exceeded {PATH_STRESS_MAX_SECS}s: {elapsed:?}"
    );
}

/// 验证 16 路并发健康检查、自定义提供方扫描与取消信号竞争无死锁且耗时低于 3 秒。
#[tokio::test]
async fn stress_16_concurrent_health_scan_and_cancellation_race() -> TestResult {
    let calls_a = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(OhMyMacEngine::with_providers(vec![
        Arc::new(SyntheticProvider {
            id: "synth_alpha",
            display_name: "Synthetic Alpha",
            item_count: 5,
            scan_calls: Arc::clone(&calls_a),
        }),
        Arc::new(SyntheticProvider {
            id: "synth_beta",
            display_name: "Synthetic Beta",
            item_count: 5,
            scan_calls: Arc::clone(&calls_b),
        }),
    ]));

    let started = Instant::now();
    let mut handles = Vec::with_capacity(CONCURRENT_WORKERS);
    for worker_id in 0..CONCURRENT_WORKERS {
        let shared = Arc::clone(&engine);
        handles.push(tokio::spawn(run_race_worker(shared, worker_id)));
    }

    let mut total_progress_events = 0usize;
    for handle in handles {
        let count = handle.await??;
        total_progress_events += count;
    }
    let elapsed = started.elapsed();

    let expected_scans = CONCURRENT_WORKERS * CONCURRENT_ROUNDS_PER_WORKER;
    assert_eq!(calls_a.load(Ordering::Relaxed), expected_scans);
    assert_eq!(calls_b.load(Ordering::Relaxed), expected_scans);
    assert!(total_progress_events >= expected_scans * 4);
    assert_eq!(engine.cached_software().len(), 10);
    assert!(
        elapsed < Duration::from_secs(CONCURRENT_RACE_MAX_SECS),
        "16-way concurrent engine race exceeded {CONCURRENT_RACE_MAX_SECS}s: {elapsed:?}"
    );
    Ok(())
}

/// 验证 20 路并发操作取消风暴能够快速收敛且不残留取消状态或锁损坏。
#[tokio::test]
async fn stress_20_concurrent_cancellation_storm_converges_without_leaks() -> TestResult {
    let scan_calls = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(OhMyMacEngine::with_providers(vec![Arc::new(
        SyntheticProvider {
            id: "storm_provider",
            display_name: "Storm Provider",
            item_count: 4,
            scan_calls,
        },
    )]));

    let started = Instant::now();
    let mut handles = Vec::with_capacity(CANCEL_STORM_WORKERS);
    for worker_id in 0..CANCEL_STORM_WORKERS {
        let shared = Arc::clone(&engine);
        handles.push(tokio::spawn(run_cancel_storm_worker(shared, worker_id)));
    }

    let mut all_op_ids = Vec::with_capacity(CANCEL_STORM_WORKERS * CANCEL_OPS_PER_WORKER);
    for handle in handles {
        let mut ids = handle.await??;
        all_op_ids.append(&mut ids);
    }
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(CANCEL_STORM_MAX_SECS),
        "20-way cancellation storm exceeded {CANCEL_STORM_MAX_SECS}s: {elapsed:?}"
    );
    for op_id in &all_op_ids {
        assert!(
            !engine.cancel_operation(op_id),
            "operation {op_id} must not remain leaked in cancellation table"
        );
    }
    assert!(!engine.cancel_operation("storm-global-hotspot"));

    let post_health = engine.health();
    assert_eq!(post_health.registered_providers, vec!["storm_provider"]);
    let post_scan = engine.scan_all(|_| {}).await?;
    assert_eq!(post_scan.len(), 4);
    Ok(())
}
