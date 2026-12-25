//! 实现实时恶意软件监控的有界去抖动队列、令牌桶 CPU/IO 限流器、复用查杀管线与告警去重引擎。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use omm_domain::{
    DomainError, MalwareWhitelistEntry, RealtimeAlertSource, RealtimeMalwareAlert,
    RealtimeProtectionStatus,
};

use crate::malware_heuristics::inspect_macos_heuristics;
use crate::malware_rules::CompiledMalwareRuleSet;
use crate::malware_scan_io::{FileReadOutcome, read_file_and_full_sha256_bounded};
use crate::malware_scanner::{
    MAX_SCAN_FILE_BYTES, MAX_STREAM_HASH_BYTES, build_threat_record, build_whitelist_sets,
};
use crate::path_safety::stable_short_hash;
use crate::realtime::filter::{FilterDecision, RealtimePathFilter};

pub const MAX_PENDING_REALTIME_EVENTS: usize = 2_048; // 去抖动待处理队列最大有界容量上限
const MAX_ACTIVE_ALERT_DEDUP: usize = 1_024; // 内存态活跃告警去重集合最大条目上限
const MAX_RATE_LIMIT_DEFERRALS: u8 = 3; // 单路径触发限流后允许重新排队的最大退避次数
const MAX_RATE_LIMIT_WAIT_MS: u64 = 200; // 单次限流退避重排队的最大延迟毫秒数

/// 封装实时监控告警触发后的上层持久化或通知回调函数类型。
pub type RealtimeAlertCallback = Arc<dyn Fn(RealtimeMalwareAlert) + Send + Sync>;

/// 记录实时监控管线的无锁事件过滤、去抖、限流、扫描与检出统计指标。
#[derive(Debug, Default)]
pub struct RealtimePipelineStats {
    events_received: AtomicU64,
    events_debounced: AtomicU64,
    events_excluded: AtomicU64,
    events_rate_limited: AtomicU64,
    files_scanned: AtomicU64,
    threats_detected: AtomicU64,
    last_event_epoch_secs: AtomicI64,
}

impl RealtimePipelineStats {
    /// 将当前实时监控计数指标组装为基础领域状态快照（持久化告警与增量扫描字段由引擎层补齐）。
    pub fn snapshot(
        &self,
        is_running: bool,
        backend_name: &str,
        watched_path_count: u32,
    ) -> RealtimeProtectionStatus {
        let last_event = self.last_event_epoch_secs.load(Ordering::Relaxed);
        RealtimeProtectionStatus {
            is_running,
            backend_name: backend_name.to_string(),
            watched_path_count,
            events_received: self.events_received.load(Ordering::Relaxed),
            events_debounced: self.events_debounced.load(Ordering::Relaxed),
            events_excluded: self.events_excluded.load(Ordering::Relaxed),
            events_rate_limited: self.events_rate_limited.load(Ordering::Relaxed),
            files_scanned: self.files_scanned.load(Ordering::Relaxed),
            threats_detected: self.threats_detected.load(Ordering::Relaxed),
            active_alert_count: 0,
            last_event_epoch_secs: (last_event > 0).then_some(last_event),
            last_incremental_scan_epoch_secs: None,
            last_incremental_skipped_unmodified: 0,
        }
    }
}

/// 封装实时查杀管线构造参数以控制函数参数数量并保持配置清晰。
pub struct RealtimePipelineOptions {
    /// 已解析监听边界与构建目录排除规则的路径过滤器。
    pub filter: RealtimePathFilter,
    /// 当前生效的预编译恶意软件特征规则与哈希索引集合。
    pub ruleset: Arc<CompiledMalwareRuleSet>,
    /// 当前生效的持久化误报白名单列表。
    pub whitelist: Vec<MalwareWhitelistEntry>,
    /// 同路径事件合并去抖动时间窗口。
    pub debounce: Duration,
    /// 每秒允许执行完整扫描的最大文件速率上限。
    pub max_files_per_sec: u32,
    /// 检出未加白恶意威胁时触发的回调闭包。
    pub on_alert: RealtimeAlertCallback,
}

/// 表示待去抖动合并队列中单个文件路径的就绪时间与已退避次数。
#[derive(Debug, Clone, Copy)]
struct PendingEntry {
    ready_at: Instant,
    deferrals: u8,
}

/// 保护待处理路径映射表的互斥队列状态。
#[derive(Debug, Default)]
struct PendingQueue {
    entries: HashMap<PathBuf, PendingEntry>,
}

/// 实现连续补充式令牌桶速率限制器以将实时扫描的 CPU 与磁盘 IO 占用限制在有界范围内。
#[derive(Debug)]
struct TokenBucketRateLimiter {
    rate_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucketRateLimiter {
    /// 按每秒最大文件扫描速率构造初始满桶状态的令牌桶限流器。
    fn new(max_files_per_sec: u32, now: Instant) -> Self {
        let rate = f64::from(max_files_per_sec.max(1));
        Self {
            rate_per_sec: rate,
            capacity: rate,
            tokens: rate,
            last_refill: now,
        }
    }

    /// 尝试消耗一枚令牌执行单文件查杀，不足时返回建议等待时长。
    fn try_acquire(&mut self, now: Instant) -> Result<(), Duration> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Ok(());
        }
        let missing = 1.0 - self.tokens;
        let wait_secs = (missing / self.rate_per_sec).max(0.005);
        Ok(()).and_then(|()| Err(Duration::from_secs_f64(wait_secs)))
    }
}

/// 保存工作线程共享的规则、过滤、白名单、去抖队列与生命周期同步原语。
struct PipelineShared {
    filter: RealtimePathFilter,
    ruleset: Arc<CompiledMalwareRuleSet>,
    whitelist_hashes: HashSet<String>,
    whitelist_paths: HashSet<String>,
    debounce: Duration,
    max_files_per_sec: u32,
    on_alert: RealtimeAlertCallback,
    stats: RealtimePipelineStats,
    queue: Mutex<PendingQueue>,
    queue_cv: Condvar,
    idle_lock: Mutex<()>,
    idle_cv: Condvar,
    in_flight: AtomicUsize,
    stop_flag: AtomicBool,
    emitted_alerts: Mutex<HashSet<(String, String)>>,
}

/// 驱动后台单工作线程执行去抖动合并、令牌桶限流与多层规则查杀的实时防护管线。
pub struct RealtimePipeline {
    shared: Arc<PipelineShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl RealtimePipeline {
    /// 启动实时查杀后台工作线程并返回可提交路径事件与优雅停止的管线句柄。
    pub fn start(options: RealtimePipelineOptions) -> Result<Self, DomainError> {
        let (whitelist_hashes, whitelist_paths) = build_whitelist_sets(&options.whitelist);
        let shared = Arc::new(PipelineShared {
            filter: options.filter,
            ruleset: options.ruleset,
            whitelist_hashes,
            whitelist_paths,
            debounce: options.debounce,
            max_files_per_sec: options.max_files_per_sec.max(1),
            on_alert: options.on_alert,
            stats: RealtimePipelineStats::default(),
            queue: Mutex::new(PendingQueue::default()),
            queue_cv: Condvar::new(),
            idle_lock: Mutex::new(()),
            idle_cv: Condvar::new(),
            in_flight: AtomicUsize::new(0),
            stop_flag: AtomicBool::new(false),
            emitted_alerts: Mutex::new(HashSet::new()),
        });

        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("omm-realtime-malware".to_string())
            .spawn(move || run_worker_loop(&worker_shared))
            .map_err(|err| DomainError::ProviderFailure {
                provider: "protection".to_string(),
                message: format!("failed to spawn realtime malware worker thread: {err}"),
            })?;

        Ok(Self {
            shared,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// 接收原始文件路径批次，先在零锁快路径排除构建与内部目录再合并入有界去抖队列。
    pub fn submit_paths(&self, paths: &[PathBuf]) {
        if paths.is_empty() || self.shared.stop_flag.load(Ordering::Acquire) {
            return;
        }
        let now_instant = Instant::now();
        let now_epoch = omm_scanner::now_epoch_secs();
        self.shared
            .stats
            .events_received
            .fetch_add(paths.len() as u64, Ordering::Relaxed);
        self.shared
            .stats
            .last_event_epoch_secs
            .store(now_epoch, Ordering::Relaxed);

        let mut eligible = Vec::new();
        let mut excluded = 0u64;
        for path in paths {
            if self.shared.filter.fast_exclude_raw(path).is_some() {
                excluded = excluded.saturating_add(1);
            } else {
                eligible.push(path.clone());
            }
        }
        if excluded > 0 {
            self.shared
                .stats
                .events_excluded
                .fetch_add(excluded, Ordering::Relaxed);
        }
        if eligible.is_empty() {
            return;
        }

        let ready_at = now_instant + self.shared.debounce;
        let Ok(mut queue) = self.shared.queue.lock() else {
            return;
        };
        let mut debounced = 0u64;
        let mut rate_limited = 0u64;
        for path in eligible {
            if let Some(existing) = queue.entries.get_mut(&path) {
                existing.ready_at = ready_at;
                debounced = debounced.saturating_add(1);
            } else if queue.entries.len() >= MAX_PENDING_REALTIME_EVENTS {
                rate_limited = rate_limited.saturating_add(1);
            } else {
                queue.entries.insert(
                    path,
                    PendingEntry {
                        ready_at,
                        deferrals: 0,
                    },
                );
            }
        }
        if debounced > 0 {
            self.shared
                .stats
                .events_debounced
                .fetch_add(debounced, Ordering::Relaxed);
        }
        if rate_limited > 0 {
            self.shared
                .stats
                .events_rate_limited
                .fetch_add(rate_limited, Ordering::Relaxed);
        }
        self.shared.queue_cv.notify_one();
    }

    /// 阻塞等待队列与在途查杀全部排空或到达超时上限（用于确定性测试与排空验证）。
    pub fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.shared.idle_lock.lock() else {
            return false;
        };
        loop {
            let queue_empty = self
                .shared
                .queue
                .lock()
                .map(|q| q.entries.is_empty())
                .unwrap_or(true);
            let active = self.shared.in_flight.load(Ordering::SeqCst);
            if queue_empty && active == 0 {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait_for = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            let Ok((next_guard, _)) = self.shared.idle_cv.wait_timeout(guard, wait_for) else {
                return false;
            };
            guard = next_guard;
        }
    }

    /// 返回当前监控管线统计快照。
    pub fn stats_snapshot(&self, is_running: bool, backend_name: &str) -> RealtimeProtectionStatus {
        self.shared.stats.snapshot(
            is_running,
            backend_name,
            self.shared.filter.watched_roots().len() as u32,
        )
    }

    /// 立即置位停止标志、唤醒等待中的条件变量并回收工作线程，保证零死锁退出。
    pub fn stop(&self) {
        self.shared.stop_flag.store(true, Ordering::SeqCst);
        self.shared.queue_cv.notify_all();
        self.shared.idle_cv.notify_all();
        let handle = self.worker.lock().ok().and_then(|mut slot| slot.take());
        if let Some(join_handle) = handle {
            let _ = join_handle.join();
        }
    }
}

impl Drop for RealtimePipeline {
    /// 销毁管线实例时自动触发安全停止与后台线程回收。
    fn drop(&mut self) {
        self.stop();
    }
}

/// 后台查杀工作线程主循环：等待去抖到期批次并按令牌桶限流逐项查杀。
fn run_worker_loop(shared: &PipelineShared) {
    let mut limiter = TokenBucketRateLimiter::new(shared.max_files_per_sec, Instant::now());
    while !shared.stop_flag.load(Ordering::Acquire) {
        let ready_batch = pop_ready_batch(shared);
        if ready_batch.is_empty() {
            continue;
        }
        shared.in_flight.fetch_add(1, Ordering::SeqCst);
        process_ready_batch(shared, &mut limiter, ready_batch);
        shared.in_flight.fetch_sub(1, Ordering::SeqCst);
        notify_idle_if_drained(shared);
    }
    notify_idle_if_drained(shared);
}

/// 从去抖队列等待并提取全部已到期的待检路径批次，响应停止标志零延迟退出。
fn pop_ready_batch(shared: &PipelineShared) -> Vec<(PathBuf, u8)> {
    let Ok(mut queue) = shared.queue.lock() else {
        return Vec::new();
    };
    loop {
        if shared.stop_flag.load(Ordering::Acquire) {
            return Vec::new();
        }
        let now = Instant::now();
        let mut ready = Vec::new();
        let mut earliest_future: Option<Instant> = None;

        for (path, entry) in &queue.entries {
            if entry.ready_at <= now {
                ready.push((path.clone(), entry.deferrals));
            } else {
                earliest_future = match earliest_future {
                    Some(prev) => Some(prev.min(entry.ready_at)),
                    None => Some(entry.ready_at),
                };
            }
        }

        if !ready.is_empty() {
            for (path, _) in &ready {
                queue.entries.remove(path);
            }
            return ready;
        }

        let wait_result = match earliest_future {
            Some(next_ready) => {
                let dur = next_ready.saturating_duration_since(now);
                shared
                    .queue_cv
                    .wait_timeout(queue, dur)
                    .ok()
                    .map(|(guard, _)| guard)
            }
            None => shared.queue_cv.wait(queue).ok(),
        };
        match wait_result {
            Some(guard) => queue = guard,
            None => return Vec::new(),
        }
    }
}

/// 按令牌桶限流依次处理去抖就绪路径，超限时有限退避重排队避免高负载饥饿或死锁。
fn process_ready_batch(
    shared: &PipelineShared,
    limiter: &mut TokenBucketRateLimiter,
    ready_batch: Vec<(PathBuf, u8)>,
) {
    let mut deferred = Vec::new();
    for (path, deferrals) in ready_batch {
        if shared.stop_flag.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        match limiter.try_acquire(now) {
            Ok(()) => inspect_single_realtime_path(shared, &path),
            Err(wait_dur) => {
                shared
                    .stats
                    .events_rate_limited
                    .fetch_add(1, Ordering::Relaxed);
                if deferrals < MAX_RATE_LIMIT_DEFERRALS {
                    let capped_wait = wait_dur.min(Duration::from_millis(MAX_RATE_LIMIT_WAIT_MS));
                    deferred.push((path, now + capped_wait, deferrals.saturating_add(1)));
                }
            }
        }
    }
    if !deferred.is_empty() && !shared.stop_flag.load(Ordering::Acquire) {
        requeue_deferred_paths(shared, deferred);
    }
}

/// 将因令牌桶限流暂缓的路径按退避截止时间重新放回有界去抖队列。
fn requeue_deferred_paths(shared: &PipelineShared, deferred: Vec<(PathBuf, Instant, u8)>) {
    let Ok(mut queue) = shared.queue.lock() else {
        return;
    };
    for (path, ready_at, deferrals) in deferred {
        if queue.entries.contains_key(&path) || queue.entries.len() >= MAX_PENDING_REALTIME_EVENTS {
            continue;
        }
        queue.entries.insert(
            path,
            PendingEntry {
                ready_at,
                deferrals,
            },
        );
    }
    shared.queue_cv.notify_one();
}

/// 对单个去抖就绪路径执行完整安全过滤、反符号链接读取、规则与启发式查杀并去重派发告警。
fn inspect_single_realtime_path(shared: &PipelineShared, raw_path: &Path) {
    let canonical = match shared.filter.classify_path(raw_path) {
        FilterDecision::Inspect(path) => path,
        FilterDecision::ExcludedBuildOrTemp
        | FilterDecision::ExcludedInternal
        | FilterDecision::ExcludedSymlink
        | FilterDecision::ExcludedOutsideRoots => {
            shared.stats.events_excluded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        FilterDecision::NotRegularFile => return,
    };

    let canonical_str = canonical.to_string_lossy().to_string();
    if shared.whitelist_paths.contains(&canonical_str) {
        return;
    }

    let Ok(read_outcome) = read_file_and_full_sha256_bounded(
        &canonical,
        MAX_SCAN_FILE_BYTES,
        MAX_STREAM_HASH_BYTES,
        &shared.stop_flag,
    ) else {
        return;
    };
    let FileReadOutcome::Inspected {
        bytes,
        full_sha256_hex,
        file_size,
    } = read_outcome
    else {
        return;
    };

    shared.stats.files_scanned.fetch_add(1, Ordering::Relaxed);
    if shared.whitelist_hashes.contains(&full_sha256_hex) {
        return;
    }

    let matched = shared
        .ruleset
        .evaluate(&canonical, &bytes, &full_sha256_hex)
        .or_else(|| inspect_macos_heuristics(&canonical, &bytes));
    let Some(hit) = matched else {
        return;
    };

    if !mark_alert_emitted_once(shared, &canonical_str, &full_sha256_hex) {
        return;
    }

    let threat = build_threat_record(&canonical, None, &full_sha256_hex, file_size, hit);
    let now = omm_scanner::now_epoch_secs();
    let alert_id = format!(
        "rta-{}",
        stable_short_hash(&format!(
            "{}:{canonical_str}:{full_sha256_hex}",
            threat.rule_id
        ))
    );
    let alert = RealtimeMalwareAlert {
        id: alert_id,
        threat,
        source: RealtimeAlertSource::FSEventsRealtime,
        detected_at_epoch_secs: now,
        acknowledged: false,
        quarantined: false,
    };
    shared
        .stats
        .threats_detected
        .fetch_add(1, Ordering::Relaxed);
    (shared.on_alert)(alert);
}

/// 对相同 `(file_path, sha256_hex)` 组合执行内存态去重，防止持续写入触发告警风暴。
fn mark_alert_emitted_once(shared: &PipelineShared, file_path: &str, sha256_hex: &str) -> bool {
    let Ok(mut set) = shared.emitted_alerts.lock() else {
        return true;
    };
    let key = (file_path.to_string(), sha256_hex.to_ascii_lowercase());
    if set.contains(&key) {
        return false;
    }
    if set.len() >= MAX_ACTIVE_ALERT_DEDUP {
        set.clear();
    }
    set.insert(key)
}

/// 在队列与在途查杀全部排空时通知空闲等待者。
fn notify_idle_if_drained(shared: &PipelineShared) {
    let empty = shared
        .queue
        .lock()
        .map(|q| q.entries.is_empty())
        .unwrap_or(true);
    if empty && shared.in_flight.load(Ordering::SeqCst) == 0 {
        let _guard = shared.idle_lock.lock();
        shared.idle_cv.notify_all();
    }
}
