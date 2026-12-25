//! 聚合轻量级实时恶意软件监控后端（macOS FSEvents）、有界去抖限流管线与后台定期增量扫描引擎。

pub mod filter;
pub mod fsevents_macos;
pub mod incremental;
pub mod pipeline;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use omm_domain::{
    DomainError, MalwareWhitelistEntry, RealtimeProtectionConfig, RealtimeProtectionStatus,
};

use crate::malware_scanner::{MalwareScanConfig, collect_excluded_internal_dirs};
use crate::malware_updater::load_active_ruleset;

pub use filter::{
    DEFAULT_EXCLUDED_DIR_NAMES, FilterDecision, INCOMPLETE_DOWNLOAD_SUFFIXES, RealtimePathFilter,
    default_high_risk_watch_paths, is_incomplete_download_path, resolve_existing_watch_roots,
};
pub use fsevents_macos::FsEventsBackend;
pub use incremental::{IncrementalScanInput, IncrementalScanOutput, scan_malware_incremental};
pub use pipeline::{
    MAX_PENDING_REALTIME_EVENTS, RealtimeAlertCallback, RealtimePipeline, RealtimePipelineOptions,
};

/// 封装启动单个实时恶意软件监控会话所需的路径配置、沙盒开关、白名单与告警回调参数。
#[derive(Debug, Clone)]
pub struct RealtimeMonitorConfig {
    /// 持久化用户实时防护偏好（含去抖、限流、自定义监听路径与排除目录名）。
    pub protection_config: RealtimeProtectionConfig,
    /// 基础恶意软件扫描配置（含主目录、规则目录、隔离区自排除目录与验签公钥）。
    pub scan_config: MalwareScanConfig,
    /// 当前生效的持久化误报白名单列表。
    pub whitelist: Vec<MalwareWhitelistEntry>,
    /// 是否同时挂载原生操作系统监听流（单测与压力测试可关闭并仅通过合成事件注入器驱动）。
    pub enable_os_watcher: bool,
}

/// 持有活跃实时恶意软件监控管线与可选原生 macOS FSEvents 监听流的生命周期句柄。
pub struct RealtimeMonitorHandle {
    pipeline: Arc<RealtimePipeline>,
    os_backend: Option<FsEventsBackend>,
    backend_name: &'static str,
    stopped: bool,
}

impl RealtimeMonitorHandle {
    /// 加载生效规则集、构建路径过滤器与去抖限流管线并按需挂载原生 macOS FSEvents 监听流。
    pub fn start(
        config: RealtimeMonitorConfig,
        on_alert: RealtimeAlertCallback,
    ) -> Result<Self, DomainError> {
        let clamped = config.protection_config.validate_and_clamp()?;
        let watch_roots = resolve_existing_watch_roots(
            &clamped.watch_paths,
            &config.scan_config.home_dir,
            config.scan_config.include_host_system_targets,
        );
        let internal_excluded = collect_excluded_internal_dirs(&config.scan_config);
        let filter = RealtimePathFilter::new(
            watch_roots.clone(),
            internal_excluded,
            &clamped.excluded_dir_names,
        );
        let ruleset = Arc::new(load_active_ruleset(
            &config.scan_config.rules_dir,
            &config.scan_config.trusted_keys,
        )?);

        let pipeline = Arc::new(RealtimePipeline::start(RealtimePipelineOptions {
            filter,
            ruleset,
            whitelist: config.whitelist,
            debounce: Duration::from_millis(clamped.debounce_ms),
            max_files_per_sec: clamped.max_files_per_sec,
            on_alert,
        })?);

        let mut os_backend = None;
        let mut backend_name = "Sandbox Feeder";
        if config.enable_os_watcher && !watch_roots.is_empty() {
            let pipeline_ref = Arc::clone(&pipeline);
            let backend = FsEventsBackend::start(
                &watch_roots,
                Arc::new(move |paths| pipeline_ref.submit_paths(paths)),
            )?;
            backend_name = backend.backend_name();
            os_backend = Some(backend);
        }

        Ok(Self {
            pipeline,
            os_backend,
            backend_name,
            stopped: false,
        })
    }

    /// 向实时监控去抖动管线注入确定性合成路径事件（用于单元测试、安全对抗与压力测试）。
    pub fn submit_synthetic_events(&self, paths: &[PathBuf]) {
        self.pipeline.submit_paths(paths);
    }

    /// 清除指定路径或哈希在实时管线冷却去重表中的记录，确保隔离后再次落地的同名威胁立即触发新告警。
    pub fn clear_emitted_alert_for_target(&self, file_path: &str, sha256_hex: &str) {
        self.pipeline
            .clear_emitted_alert_for_target(file_path, sha256_hex);
    }

    /// 阻塞等待当前去抖动队列与在途查杀全部排空或达到超时上限。
    pub fn wait_until_idle(&self, timeout: Duration) -> bool {
        self.pipeline.wait_until_idle(timeout)
    }

    /// 返回当前实时监控运行状态、事件过滤与限流计数快照。
    pub fn status(&self) -> RealtimeProtectionStatus {
        self.pipeline
            .stats_snapshot(!self.stopped, self.backend_name)
    }

    /// 先安全停止原生 FSEvents 监听流再排空并退出后台去抖查杀线程，保证零死锁零悬垂指针。
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(mut backend) = self.os_backend.take() {
            backend.stop();
        }
        self.pipeline.stop();
    }
}

impl Drop for RealtimeMonitorHandle {
    /// 销毁句柄时自动按序停止底层事件流与工作线程。
    fn drop(&mut self) {
        self.stop();
    }
}
