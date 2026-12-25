//! 实现废纸篓 `.app` 移入事件的去抖动调度管线、去重状态管理与安全生命周期控制句柄。

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use omm_domain::{DomainError, SoftwareItem, TrashAppLeftoverOffer, TrashAppWatcherStatus};

use crate::trash_fsevents_macos::{RawTrashPathsCallback, TrashFsEventsBackend};
use crate::trash_watcher::{has_app_extension, inspect_trashed_app_leftovers_in_trash};

const DEFAULT_TRASH_DEBOUNCE_MS: u64 = 250; // 废纸篓新增应用事件默认去抖动等待毫秒数
const MIN_TRASH_DEBOUNCE_MS: u64 = 20; // 废纸篓新增应用去抖动允许下限（毫秒）
const MAX_TRASH_DEBOUNCE_MS: u64 = 5_000; // 废纸篓新增应用去抖动允许上限（毫秒）
const MAX_SEEN_TRASHED_APPS: usize = 256; // 已上报废纸篓应用去重集合最大条目上限

/// 定义发现废纸篓应用残留提议时触发的上层回调类型。
pub type TrashOfferCallback = Arc<dyn Fn(TrashAppLeftoverOffer) + Send + Sync>;

/// 定义每次分析废纸篓应用残留前实时查询已安装软件清单的回调提供器类型。
pub type InstalledPeersProvider = Arc<dyn Fn() -> Vec<SoftwareItem> + Send + Sync>;

/// 配置废纸篓 `.app` 卸载残留监听会话的目录路径、去抖动时长、实时软件清单提供器与系统监听开关。
#[derive(Clone)]
pub struct TrashAppWatcherConfig {
    pub trash_dir: PathBuf,
    pub home_dir: PathBuf,
    pub peers_provider: InstalledPeersProvider,
    pub debounce_ms: u64,
    pub enable_os_watcher: bool,
}

impl fmt::Debug for TrashAppWatcherConfig {
    /// 格式化废纸篓监听配置调试输出，隐藏动态软件清单提供器闭包细节。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrashAppWatcherConfig")
            .field("trash_dir", &self.trash_dir)
            .field("home_dir", &self.home_dir)
            .field("debounce_ms", &self.debounce_ms)
            .field("enable_os_watcher", &self.enable_os_watcher)
            .finish()
    }
}

impl TrashAppWatcherConfig {
    /// 基于指定主目录与自定义废纸篓目录构造监听配置（默认空软件清单提供器）。
    pub fn new(trash_dir: PathBuf, home_dir: PathBuf, enable_os_watcher: bool) -> Self {
        Self {
            trash_dir,
            home_dir,
            peers_provider: Arc::new(Vec::new),
            debounce_ms: DEFAULT_TRASH_DEBOUNCE_MS,
            enable_os_watcher,
        }
    }

    /// 绑定实时查询已安装软件清单的动态提供器闭包。
    pub fn with_peers_provider(mut self, provider: InstalledPeersProvider) -> Self {
        self.peers_provider = provider;
        self
    }

    /// 绑定静态已安装软件清单快照，便于沙盒单元测试验证副本抑制行为。
    pub fn with_static_peers(mut self, peers: Vec<SoftwareItem>) -> Self {
        self.peers_provider = Arc::new(move || peers.clone());
        self
    }
}

/// 管理去抖动队列、运行状态与等待空闲通知的共享同步状态。
struct TrashQueueState {
    pending: HashMap<PathBuf, Instant>,
    in_flight: usize,
    stopped: bool,
}

/// 维护废纸篓监听器的跨线程共享统计与待处理应用去抖队列。
struct TrashWatcherShared {
    queue: Mutex<TrashQueueState>,
    condvar: Condvar,
    is_running: AtomicBool,
    offers_detected_count: AtomicU64,
    raw_trash_dir: PathBuf,
    canonical_trash_dir: PathBuf,
}

impl TrashWatcherShared {
    /// 将内核或合成事件路径提取为废纸篓顶层 `.app` 路径并登记去抖时间戳。
    fn enqueue_paths(&self, paths: &[PathBuf]) {
        let now = Instant::now();
        let Ok(mut state) = self.queue.lock() else {
            return;
        };
        if state.stopped {
            return;
        }
        let mut inserted = false;
        for raw_path in paths {
            if let Some(app_bundle) = extract_top_level_trashed_app(
                raw_path,
                &self.raw_trash_dir,
                &self.canonical_trash_dir,
            ) {
                state.pending.insert(app_bundle, now);
                inserted = true;
            }
        }
        if inserted {
            self.condvar.notify_all();
        }
    }
}

/// 持有活跃废纸篓 `.app` FSEvents 流与后台去抖检测线程的安全控制句柄。
pub struct TrashAppWatcherHandle {
    shared: Arc<TrashWatcherShared>,
    backend: Option<TrashFsEventsBackend>,
    worker: Option<JoinHandle<()>>,
    backend_name: &'static str,
    stopped: bool,
}

impl TrashAppWatcherHandle {
    /// 校验目标废纸篓目录并启动后台去抖检测线程与可选原生 macOS FSEvents 流。
    pub fn start(
        config: TrashAppWatcherConfig,
        on_offer: TrashOfferCallback,
    ) -> Result<Self, DomainError> {
        let meta = fs::symlink_metadata(&config.trash_dir).map_err(|source| DomainError::Io {
            path: config.trash_dir.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(DomainError::ProtectedPath {
                path: config.trash_dir,
                reason: "trash watch directory must be a non-symlink directory".to_string(),
            });
        }
        let canonical_trash_dir =
            fs::canonicalize(&config.trash_dir).map_err(|source| DomainError::Io {
                path: config.trash_dir.clone(),
                source,
            })?;
        let debounce = Duration::from_millis(
            config
                .debounce_ms
                .clamp(MIN_TRASH_DEBOUNCE_MS, MAX_TRASH_DEBOUNCE_MS),
        );

        let shared = Arc::new(TrashWatcherShared {
            queue: Mutex::new(TrashQueueState {
                pending: HashMap::new(),
                in_flight: 0,
                stopped: false,
            }),
            condvar: Condvar::new(),
            is_running: AtomicBool::new(true),
            offers_detected_count: AtomicU64::new(0),
            raw_trash_dir: config.trash_dir.clone(),
            canonical_trash_dir: canonical_trash_dir.clone(),
        });

        let backend = if config.enable_os_watcher {
            let shared_cb = Arc::clone(&shared);
            let on_paths: RawTrashPathsCallback = Arc::new(move |paths| {
                shared_cb.enqueue_paths(paths);
            });
            Some(TrashFsEventsBackend::start(&canonical_trash_dir, on_paths)?)
        } else {
            None
        };
        let backend_name = backend
            .as_ref()
            .map_or("Sandbox Feeder", TrashFsEventsBackend::backend_name);

        let worker_shared = Arc::clone(&shared);
        let worker_home = config.home_dir;
        let worker_peers_provider = config.peers_provider;
        let worker = thread::Builder::new()
            .name("omm-trash-watcher".to_string())
            .spawn(move || {
                run_debounce_worker(
                    worker_shared,
                    worker_home,
                    worker_peers_provider,
                    debounce,
                    on_offer,
                );
            })
            .map_err(|source| DomainError::Io {
                path: canonical_trash_dir,
                source,
            })?;

        Ok(Self {
            shared,
            backend,
            worker: Some(worker),
            backend_name,
            stopped: false,
        })
    }

    /// 注入确定性合成路径事件以驱动去抖与残留分析（供单元测试与跨平台验证）。
    pub fn submit_synthetic_events(&self, paths: &[PathBuf]) {
        self.shared.enqueue_paths(paths);
    }

    /// 阻塞等待当前排队的去抖任务与在途残留分析全部完成，超时返回 `false`。
    pub fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut state) = self.shared.queue.lock() else {
            return false;
        };
        while !state.stopped && (!state.pending.is_empty() || state.in_flight > 0) {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let wait_for = remaining.min(Duration::from_millis(50));
            let Ok((next_state, _)) = self.shared.condvar.wait_timeout(state, wait_for) else {
                return false;
            };
            state = next_state;
        }
        true
    }

    /// 返回当前废纸篓监听器的运行状态与累计发现残留提议数。
    pub fn status(&self) -> TrashAppWatcherStatus {
        TrashAppWatcherStatus {
            is_running: self.shared.is_running.load(Ordering::Acquire),
            backend_name: self.backend_name.to_string(),
            watched_trash_path: Some(
                self.shared
                    .canonical_trash_dir
                    .to_string_lossy()
                    .to_string(),
            ),
            offers_detected_count: self.shared.offers_detected_count.load(Ordering::Acquire),
            active_offer_count: 0,
        }
    }

    /// 严格按先停 FSEvents 流、再唤醒退出工作线程的顺序优雅关闭废纸篓监听器。
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.shared.is_running.store(false, Ordering::Release);
        if let Some(mut backend) = self.backend.take() {
            backend.stop();
        }
        if let Ok(mut state) = self.shared.queue.lock() {
            state.stopped = true;
            state.pending.clear();
            self.shared.condvar.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TrashAppWatcherHandle {
    /// 析构时自动停止 FSEvents 流与后台工作线程，确保零资源泄漏。
    fn drop(&mut self) {
        self.stop();
    }
}

/// 后台运行去抖等待、废纸篓 `.app` 残留只读检查与去重回调派发循环。
fn run_debounce_worker(
    shared: Arc<TrashWatcherShared>,
    home_dir: PathBuf,
    peers_provider: InstalledPeersProvider,
    debounce: Duration,
    on_offer: TrashOfferCallback,
) {
    let mut emitted_keys: HashSet<(PathBuf, i64)> = HashSet::new();
    loop {
        let ready = pop_ready_apps(&shared, debounce);
        let Some(apps) = ready else {
            break;
        };
        let installed_peers = (peers_provider)();
        for app_path in apps {
            process_candidate_trashed_app(
                &shared,
                &app_path,
                &home_dir,
                &installed_peers,
                &mut emitted_keys,
                &on_offer,
            );
        }
        if let Ok(mut state) = shared.queue.lock() {
            state.in_flight = state.in_flight.saturating_sub(1);
            shared.condvar.notify_all();
        }
    }
}

/// 等待并弹出所有已超过去抖动静默窗口的候选废纸篓 `.app` 路径批次。
fn pop_ready_apps(shared: &TrashWatcherShared, debounce: Duration) -> Option<Vec<PathBuf>> {
    let mut state = shared.queue.lock().ok()?;
    loop {
        if state.stopped {
            return None;
        }
        if state.pending.is_empty() {
            state = shared.condvar.wait(state).ok()?;
            continue;
        }
        let now = Instant::now();
        let mut ready = Vec::new();
        let mut next_wait: Option<Duration> = None;
        for (path, last_seen) in &state.pending {
            let elapsed = now.saturating_duration_since(*last_seen);
            if elapsed >= debounce {
                ready.push(path.clone());
            } else {
                let rem = debounce.saturating_sub(elapsed);
                next_wait = Some(next_wait.map_or(rem, |cur| cur.min(rem)));
            }
        }
        if !ready.is_empty() {
            for path in &ready {
                state.pending.remove(path);
            }
            state.in_flight = state.in_flight.saturating_add(1);
            return Some(ready);
        }
        let wait_for = next_wait.unwrap_or(debounce);
        let (next_state, _) = shared.condvar.wait_timeout(state, wait_for).ok()?;
        state = next_state;
    }
}

/// 对单个去抖成熟的废纸篓 `.app` 执行只读残留分析并在命中非受保护残留时触发回调。
fn process_candidate_trashed_app(
    shared: &TrashWatcherShared,
    app_path: &Path,
    home_dir: &Path,
    installed_peers: &[SoftwareItem],
    emitted_keys: &mut HashSet<(PathBuf, i64)>,
    on_offer: &TrashOfferCallback,
) {
    let Ok(meta) = fs::symlink_metadata(app_path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let dedup_key = (app_path.to_path_buf(), mtime_secs);
    if emitted_keys.contains(&dedup_key) {
        return;
    }
    if let Ok(Some(offer)) = inspect_trashed_app_leftovers_in_trash(
        app_path,
        &shared.canonical_trash_dir,
        installed_peers,
        home_dir,
    ) {
        if emitted_keys.len() >= MAX_SEEN_TRASHED_APPS {
            emitted_keys.clear();
        }
        emitted_keys.insert(dedup_key);
        shared.offers_detected_count.fetch_add(1, Ordering::AcqRel);
        on_offer(offer);
    }
}

/// 将废纸篓目录内的任意事件路径归一化提取为直接子级 `.app` 应用包路径。
fn extract_top_level_trashed_app(
    raw_path: &Path,
    raw_trash_dir: &Path,
    canonical_trash_dir: &Path,
) -> Option<PathBuf> {
    let rel = raw_path
        .strip_prefix(canonical_trash_dir)
        .or_else(|_| raw_path.strip_prefix(raw_trash_dir))
        .ok()?;
    let mut components = rel.components();
    let Component::Normal(first) = components.next()? else {
        return None;
    };
    let candidate = canonical_trash_dir.join(first);
    if !has_app_extension(&candidate) {
        return None;
    }
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    Some(candidate)
}
