//! 实现实时恶意软件监控的有界去抖动队列、无饥饿令牌桶 CPU/IO 限流器、复用查杀管线与短冷却告警去重引擎。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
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
const MAX_ACTIVE_ALERT_DEDUP: usize = 1_024; // 内存态告警冷却去重表最大条目上限
const ALERT_DEDUP_COOLDOWN_SECS: u64 = 5; // 同路径同哈希短时间重复写入告警去重冷却秒数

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

/// 表示待去抖动合并队列中单个文件路径的就绪时间与高危优先级标记。
#[derive(Debug, Clone, Copy)]
struct PendingEntry {
    ready_at: Instant,
    high_risk: bool,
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

    /// 尝试消耗一枚令牌执行单文件查杀，不足时返回精确等待补齐时长。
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
        let wait_secs = (missing / self.rate_per_sec).max(0.002);
        Err(Duration::from_secs_f64(wait_secs))
    }
}

/// 在作用域退出或异常展开时自动递减在途计数并唤醒空闲等待者的 RAII 守卫。
struct InFlightGuard<'a> {
    shared: &'a PipelineShared,
}

impl Drop for InFlightGuard<'_> {
    /// 递减在途文件计数并在队列排空时持锁通知空闲条件变量。
    fn drop(&mut self) {
        self.shared.in_flight.fetch_sub(1, Ordering::SeqCst);
        notify_idle_if_drained(self.shared);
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
    emitted_alerts: Mutex<HashMap<(String, String), Instant>>,
}

/// 驱动后台单工作线程执行去抖动合并、无丢失令牌桶限流与多层规则查杀的实时防护管线。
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
            emitted_alerts: Mutex::new(HashMap::new()),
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

        enqueue_eligible_paths(&self.shared, eligible, now_instant + self.shared.debounce);
    }

    /// 清除指定路径或哈希在内存冷却表中的去重记录，确保隔离后再次落地的同名威胁立即告警。
    pub fn clear_emitted_alert_for_target(&self, file_path: &str, sha256_hex: &str) {
        let mut map = lock_unpoisoned(&self.shared.emitted_alerts);
        map.retain(|(path, sha), _| {
            let path_match = !file_path.is_empty() && path == file_path;
            let sha_match = !sha256_hex.is_empty() && sha.eq_ignore_ascii_case(sha256_hex);
            !(path_match || sha_match)
        });
    }

    /// 阻塞等待队列与在途查杀全部排空或到达超时上限（用于确定性测试与排空验证）。
    pub fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut idle_guard = lock_unpoisoned(&self.shared.idle_lock);
        loop {
            let queue_empty = lock_unpoisoned(&self.shared.queue).entries.is_empty();
            if queue_empty && self.shared.in_flight.load(Ordering::SeqCst) == 0 {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait_for = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            idle_guard = match self.shared.idle_cv.wait_timeout(idle_guard, wait_for) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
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

    /// 持队列锁置位停止标志并唤醒全部条件变量后回收工作线程，彻底消除条件变量丢失唤醒死锁。
    pub fn stop(&self) {
        {
            let _queue_guard = lock_unpoisoned(&self.shared.queue);
            self.shared.stop_flag.store(true, Ordering::SeqCst);
            self.shared.queue_cv.notify_all();
        }
        {
            let _idle_guard = lock_unpoisoned(&self.shared.idle_lock);
            self.shared.idle_cv.notify_all();
        }
        if let Some(join_handle) = lock_unpoisoned(&self.worker).take() {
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

/// 在队列锁保护下执行高危优先准入、去抖动合并及满载裁剪并唤醒后台工作线程。
fn enqueue_eligible_paths(shared: &PipelineShared, eligible: Vec<PathBuf>, ready_at: Instant) {
    let mut queue = lock_unpoisoned(&shared.queue);
    if shared.stop_flag.load(Ordering::Acquire) {
        return;
    }
    let mut debounced = 0u64;
    let mut rate_limited = 0u64;
    for path in eligible {
        if let Some(existing) = queue.entries.get_mut(&path) {
            existing.ready_at = ready_at;
            debounced = debounced.saturating_add(1);
            continue;
        }
        let high_risk = is_high_risk_path(&path);
        let entry = PendingEntry {
            ready_at,
            high_risk,
        };
        if queue.entries.len() >= MAX_PENDING_REALTIME_EVENTS {
            rate_limited = rate_limited.saturating_add(1);
            if high_risk && evict_one_low_priority(&mut queue.entries) {
                queue.entries.insert(path, entry);
            }
            continue;
        }
        queue.entries.insert(path, entry);
    }
    if debounced > 0 {
        shared
            .stats
            .events_debounced
            .fetch_add(debounced, Ordering::Relaxed);
    }
    if rate_limited > 0 {
        shared
            .stats
            .events_rate_limited
            .fetch_add(rate_limited, Ordering::Relaxed);
    }
    shared.queue_cv.notify_one();
}

/// 当有界队列满载且高危路径到达时驱逐一条非高危条目以防止漏检。
fn evict_one_low_priority(entries: &mut HashMap<PathBuf, PendingEntry>) -> bool {
    let candidate = entries
        .iter()
        .filter(|(_, entry)| !entry.high_risk)
        .min_by_key(|(_, entry)| entry.ready_at)
        .map(|(path, _)| path.clone());
    if let Some(key) = candidate {
        entries.remove(&key);
        return true;
    }
    false
}

/// 判断候选路径是否位于下载、应用或持久化启动项等高危投放位置。
fn is_high_risk_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.contains("/Downloads/")
        || raw.contains("/LaunchAgents/")
        || raw.contains("/LaunchDaemons/")
        || raw.contains("/Applications/")
}

/// 后台查杀工作线程主循环：按令牌桶平滑节拍逐项取出就绪路径并在 RAII 在途守卫下查杀。
fn run_worker_loop(shared: &PipelineShared) {
    let mut limiter = TokenBucketRateLimiter::new(shared.max_files_per_sec, Instant::now());
    while let Some(path) = pop_next_paced(shared, &mut limiter) {
        let _guard = InFlightGuard { shared };
        inspect_single_realtime_path(shared, &path);
    }
    notify_idle_if_drained(shared);
}

/// 在持队列锁状态下等待去抖到期与令牌桶可用，并在释放队列锁前原子递增在途计数避免假空闲竞态。
fn pop_next_paced(
    shared: &PipelineShared,
    limiter: &mut TokenBucketRateLimiter,
) -> Option<PathBuf> {
    let mut queue = lock_unpoisoned(&shared.queue);
    loop {
        if shared.stop_flag.load(Ordering::Acquire) {
            return None;
        }
        let now = Instant::now();
        let (ready_path, earliest_future) = select_next_ready_or_future(&queue.entries, now);
        if let Some(path) = ready_path {
            match limiter.try_acquire(now) {
                Ok(()) => {
                    queue.entries.remove(&path);
                    shared.in_flight.fetch_add(1, Ordering::SeqCst);
                    return Some(path);
                }
                Err(wait_dur) => {
                    shared
                        .stats
                        .events_rate_limited
                        .fetch_add(1, Ordering::Relaxed);
                    queue = wait_queue_timeout(shared, queue, wait_dur);
                    continue;
                }
            }
        }
        queue = match earliest_future {
            Some(next_ready) => {
                wait_queue_timeout(shared, queue, next_ready.saturating_duration_since(now))
            }
            None => match shared.queue_cv.wait(queue) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            },
        };
    }
}

/// 从待处理队列中选出最早就绪的高危/普通路径，若均未到期则返回最近到期时刻。
fn select_next_ready_or_future(
    entries: &HashMap<PathBuf, PendingEntry>,
    now: Instant,
) -> (Option<PathBuf>, Option<Instant>) {
    let mut best_ready: Option<(&PathBuf, PendingEntry)> = None;
    let mut earliest_future: Option<Instant> = None;
    for (path, &entry) in entries {
        if entry.ready_at <= now {
            let replace = match best_ready {
                None => true,
                Some((_, cur)) => {
                    (entry.high_risk && !cur.high_risk)
                        || (entry.high_risk == cur.high_risk && entry.ready_at < cur.ready_at)
                }
            };
            if replace {
                best_ready = Some((path, entry));
            }
        } else {
            earliest_future = match earliest_future {
                Some(prev) => Some(prev.min(entry.ready_at)),
                None => Some(entry.ready_at),
            };
        }
    }
    (best_ready.map(|(p, _)| p.clone()), earliest_future)
}

/// 在队列条件变量上执行带超时等待并从中毒锁安全恢复。
fn wait_queue_timeout<'a>(
    shared: &'a PipelineShared,
    queue: MutexGuard<'a, PendingQueue>,
    dur: Duration,
) -> MutexGuard<'a, PendingQueue> {
    match shared.queue_cv.wait_timeout(queue, dur) {
        Ok((guard, _)) => guard,
        Err(poisoned) => poisoned.into_inner().0,
    }
}

/// 对单个去抖就绪路径执行完整安全过滤、反符号链接读取、规则与启发式查杀并按短冷却去重派发告警。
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

    if !mark_alert_emitted_with_cooldown(shared, &canonical_str, &full_sha256_hex) {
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

/// 对相同 `(file_path, sha256_hex)` 执行短冷却窗口去重，防刷屏且不永久抑制隔离后再次落地的威胁。
fn mark_alert_emitted_with_cooldown(
    shared: &PipelineShared,
    file_path: &str,
    sha256_hex: &str,
) -> bool {
    let mut map = lock_unpoisoned(&shared.emitted_alerts);
    let now = Instant::now();
    let cooldown = Duration::from_secs(ALERT_DEDUP_COOLDOWN_SECS);
    let key = (file_path.to_string(), sha256_hex.to_ascii_lowercase());
    if let Some(&last_sent) = map.get(&key)
        && now.saturating_duration_since(last_sent) < cooldown
    {
        return false;
    }
    if map.len() >= MAX_ACTIVE_ALERT_DEDUP {
        map.retain(|_, ts| now.saturating_duration_since(*ts) < cooldown);
        if map.len() >= MAX_ACTIVE_ALERT_DEDUP {
            map.clear();
        }
    }
    map.insert(key, now);
    true
}

/// 在队列与在途查杀全部排空时持锁通知空闲等待者。
fn notify_idle_if_drained(shared: &PipelineShared) {
    let _idle_guard = lock_unpoisoned(&shared.idle_lock);
    if lock_unpoisoned(&shared.queue).entries.is_empty()
        && shared.in_flight.load(Ordering::SeqCst) == 0
    {
        shared.idle_cv.notify_all();
    }
}

/// 获取互斥锁并在锁中毒时安全恢复内部守卫。
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
