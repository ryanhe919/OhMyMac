//! 定义轻量级实时恶意软件监控配置、实时告警事件、状态统计与后台增量查杀领域模型。

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::malware::{MalwareScanReport, MalwareThreat};

pub const DEFAULT_REALTIME_DEBOUNCE_MS: u64 = 400; // 实时文件变更事件默认去抖动窗口毫秒数
pub const MIN_REALTIME_DEBOUNCE_MS: u64 = 50; // 允许配置的最小去抖动窗口毫秒数
pub const MAX_REALTIME_DEBOUNCE_MS: u64 = 10_000; // 允许配置的最大去抖动窗口毫秒数
pub const DEFAULT_REALTIME_MAX_FILES_PER_SEC: u32 = 20; // 实时查杀每秒允许检查的最大文件速率上限
pub const MIN_REALTIME_MAX_FILES_PER_SEC: u32 = 1; // 允许配置的最低每秒检查文件速率
pub const MAX_REALTIME_MAX_FILES_PER_SEC: u32 = 500; // 允许配置的最高每秒检查文件速率
pub const MAX_REALTIME_WATCH_PATHS: usize = 32; // 自定义监听目录列表允许保存的最大条目数
pub const MAX_REALTIME_EXCLUDED_DIR_NAMES: usize = 64; // 自定义排除构建目录名列表的最大条目数
const MAX_PATH_LEN: usize = 1_024; // 单条监听路径允许的最大字节长度
const MAX_DIR_NAME_LEN: usize = 128; // 单个排除目录名允许的最大字节长度

/// 标识后台定期静默增量恶意软件扫描的执行频率周期。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeriodicScanFrequency {
    /// 关闭后台定期增量扫描。
    Off,
    /// 每 6 小时执行一次后台增量扫描。
    Every6Hours,
    /// 每日执行一次后台增量扫描。
    Daily,
    /// 每周执行一次后台增量扫描。
    Weekly,
}

impl PeriodicScanFrequency {
    /// 返回定期扫描频率对应的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Every6Hours => "6h",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    /// 解析命令行、配置文件或 FFI 传入的定期扫描频率字符串。
    pub fn from_id(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" | "none" => Ok(Self::Off),
            "6h" | "every6hours" | "every_6_hours" => Ok(Self::Every6Hours),
            "daily" | "24h" | "1d" => Ok(Self::Daily),
            "weekly" | "7d" => Ok(Self::Weekly),
            _ => Err(DomainError::InvalidArgument(format!(
                "unsupported periodic scan frequency '{raw}' (expected off, 6h, daily, or weekly)"
            ))),
        }
    }

    /// 返回该频率对应的两次后台增量扫描最小间隔秒数，关闭时返回空值。
    pub fn interval_secs(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Every6Hours => Some(6 * 3_600),
            Self::Daily => Some(24 * 3_600),
            Self::Weekly => Some(7 * 24 * 3_600),
        }
    }
}

/// 描述持久化保存的实时恶意软件监控与后台定期增量查杀偏好配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeProtectionConfig {
    /// 是否开启实时恶意软件文件变更监听。
    pub enabled: bool,
    /// 后台定期静默增量扫描频率。
    pub periodic_frequency: PeriodicScanFrequency,
    /// 可选自定义监听根目录列表（为空时自动监听高危系统与下载目录）。
    #[serde(default)]
    pub watch_paths: Vec<String>,
    /// 用户额外追加排除的构建或缓存目录名集合。
    #[serde(default)]
    pub excluded_dir_names: Vec<String>,
    /// 同路径事件合并去抖动窗口毫秒数。
    pub debounce_ms: u64,
    /// 每秒允许扫描的最大文件速率上限（令牌桶 IO/CPU 限流）。
    pub max_files_per_sec: u32,
    /// 检出恶意威胁时是否自动突出提醒并推送通知横幅。
    pub auto_notify: bool,
}

impl Default for RealtimeProtectionConfig {
    /// 返回默认关闭实时监听与后台定期扫描且带安全限流阈值的零侵入默认防护配置。
    fn default() -> Self {
        Self {
            enabled: false,
            periodic_frequency: PeriodicScanFrequency::Off,
            watch_paths: Vec::new(),
            excluded_dir_names: Vec::new(),
            debounce_ms: DEFAULT_REALTIME_DEBOUNCE_MS,
            max_files_per_sec: DEFAULT_REALTIME_MAX_FILES_PER_SEC,
            auto_notify: true,
        }
    }
}

impl RealtimeProtectionConfig {
    /// 严格校验自定义监听路径与排除目录名并将限流与去抖动参数钳位至安全区间。
    pub fn validate_and_clamp(&self) -> Result<Self, DomainError> {
        let mut clean_paths = Vec::new();
        let mut seen_paths = HashSet::new();
        for raw in &self.watch_paths {
            let validated = validate_watch_path(raw)?;
            if seen_paths.insert(validated.clone()) && clean_paths.len() < MAX_REALTIME_WATCH_PATHS
            {
                clean_paths.push(validated);
            }
        }

        let mut clean_dirs = Vec::new();
        let mut seen_dirs = HashSet::new();
        for raw in &self.excluded_dir_names {
            let validated = validate_excluded_dir_name(raw)?;
            let key = validated.to_ascii_lowercase();
            if seen_dirs.insert(key) && clean_dirs.len() < MAX_REALTIME_EXCLUDED_DIR_NAMES {
                clean_dirs.push(validated);
            }
        }

        Ok(Self {
            enabled: self.enabled,
            periodic_frequency: self.periodic_frequency,
            watch_paths: clean_paths,
            excluded_dir_names: clean_dirs,
            debounce_ms: self
                .debounce_ms
                .clamp(MIN_REALTIME_DEBOUNCE_MS, MAX_REALTIME_DEBOUNCE_MS),
            max_files_per_sec: self.max_files_per_sec.clamp(
                MIN_REALTIME_MAX_FILES_PER_SEC,
                MAX_REALTIME_MAX_FILES_PER_SEC,
            ),
            auto_notify: self.auto_notify,
        })
    }

    /// 以容错方式过滤非法持久化字段并钳位去抖动与限流阈值，保证配置读取永不崩溃。
    pub fn sanitize_lossy(&self) -> Self {
        let mut clean_paths = Vec::new();
        let mut seen_paths = HashSet::new();
        for raw in &self.watch_paths {
            if let Ok(valid) = validate_watch_path(raw)
                && seen_paths.insert(valid.clone())
                && clean_paths.len() < MAX_REALTIME_WATCH_PATHS
            {
                clean_paths.push(valid);
            }
        }

        let mut clean_dirs = Vec::new();
        let mut seen_dirs = HashSet::new();
        for raw in &self.excluded_dir_names {
            if let Ok(valid) = validate_excluded_dir_name(raw)
                && seen_dirs.insert(valid.to_ascii_lowercase())
                && clean_dirs.len() < MAX_REALTIME_EXCLUDED_DIR_NAMES
            {
                clean_dirs.push(valid);
            }
        }

        Self {
            enabled: self.enabled,
            periodic_frequency: self.periodic_frequency,
            watch_paths: clean_paths,
            excluded_dir_names: clean_dirs,
            debounce_ms: self
                .debounce_ms
                .clamp(MIN_REALTIME_DEBOUNCE_MS, MAX_REALTIME_DEBOUNCE_MS),
            max_files_per_sec: self.max_files_per_sec.clamp(
                MIN_REALTIME_MAX_FILES_PER_SEC,
                MAX_REALTIME_MAX_FILES_PER_SEC,
            ),
            auto_notify: self.auto_notify,
        }
    }
}

/// 标识实时恶意软件告警的检出触发来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealtimeAlertSource {
    /// 来自底层文件变更实时监听管线（macOS FSEvents 或沙盒注入器）。
    FSEventsRealtime,
    /// 来自后台定期静默增量扫描引擎。
    PeriodicIncremental,
}

impl RealtimeAlertSource {
    /// 返回实时告警来源对应的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::FSEventsRealtime => "fsevents_realtime",
            Self::PeriodicIncremental => "periodic_incremental",
        }
    }

    /// 解析字符串形式的实时告警来源枚举。
    pub fn from_id(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fsevents_realtime" => Ok(Self::FSEventsRealtime),
            "periodic_incremental" => Ok(Self::PeriodicIncremental),
            _ => Err(DomainError::InvalidArgument(format!(
                "unsupported realtime alert source '{raw}'"
            ))),
        }
    }
}

/// 描述实时监听或定期增量扫描触发的单条持久化恶意威胁告警记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeMalwareAlert {
    /// 告警记录唯一标识符。
    pub id: String,
    /// 关联的完整恶意软件威胁详情。
    pub threat: MalwareThreat,
    /// 触发该告警的检测来源通道。
    pub source: RealtimeAlertSource,
    /// 首次检出或最新触发时的 Unix 秒级时间戳。
    pub detected_at_epoch_secs: i64,
    /// 用户是否已确认或忽略该条告警。
    pub acknowledged: bool,
    /// 该告警指向的恶意文件是否已成功移入 0700 隔离区。
    pub quarantined: bool,
}

/// 汇总当前实时监控运行状态、事件过滤限流计数与最近增量扫描指标的运行态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeProtectionStatus {
    /// 实时文件变更监控后端当前是否处于活跃运行状态。
    pub is_running: bool,
    /// 当前生效的底层监控后端名称（`macOS FSEvents` 或 `Sandbox Feeder`）。
    pub backend_name: String,
    /// 当前实际挂载监听的有效目录数量。
    pub watched_path_count: u32,
    /// 监控会话累计接收到的原始文件事件总数。
    pub events_received: u64,
    /// 经由同路径时间窗口合并去抖动省去的重复事件数。
    pub events_debounced: u64,
    /// 命中构建目录、临时下载后缀或内部自排除规则而跳过的事件数。
    pub events_excluded: u64,
    /// 触发令牌桶限流或背压保护被节流/丢弃的事件数。
    pub events_rate_limited: u64,
    /// 监控管线实际执行完整规则与启发式检测的文件总数。
    pub files_scanned: u64,
    /// 监控管线累计检出恶意威胁的次数。
    pub threats_detected: u64,
    /// 当前尚未确认且尚未隔离的活跃威胁告警条数。
    pub active_alert_count: u32,
    /// 最近一次接收到实时文件事件的 Unix 秒级时间戳。
    pub last_event_epoch_secs: Option<i64>,
    /// 最近一次完成后台增量扫描的 Unix 秒级时间戳。
    pub last_incremental_scan_epoch_secs: Option<i64>,
    /// 最近一次后台增量扫描因未修改而直接跳过的文件数量。
    pub last_incremental_skipped_unmodified: u64,
}

impl Default for RealtimeProtectionStatus {
    /// 返回未启动状态下的默认实时防护状态快照。
    fn default() -> Self {
        Self {
            is_running: false,
            backend_name: "Sandbox Feeder".to_string(),
            watched_path_count: 0,
            events_received: 0,
            events_debounced: 0,
            events_excluded: 0,
            events_rate_limited: 0,
            files_scanned: 0,
            threats_detected: 0,
            active_alert_count: 0,
            last_event_epoch_secs: None,
            last_incremental_scan_epoch_secs: None,
            last_incremental_skipped_unmodified: 0,
        }
    }
}

/// 封装发起一次后台静默增量扫描的目标目录与默认范围控制参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalScanRequest {
    /// 可选自定义扫描目录或文件路径列表。
    #[serde(default)]
    pub custom_paths: Vec<String>,
    /// 是否包含快速高危默认目录集合（启动项、应用、下载目录）。
    pub include_default_targets: bool,
}

impl Default for IncrementalScanRequest {
    /// 返回仅覆盖默认高危目标目录的增量扫描请求配置。
    fn default() -> Self {
        Self {
            custom_paths: Vec::new(),
            include_default_targets: true,
        }
    }
}

/// 描述持久化在 SQLite 中的单个洁净文件增量查杀缓存元数据记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalCacheEntry {
    /// 常规文件在宿主机上的规范绝对路径。
    pub canonical_path: String,
    /// 文件最后修改时间的 Unix 秒级时间戳。
    pub mtime_secs: i64,
    /// 文件最后修改时间的亚秒纳秒分量（0..1_000_000_000，消除同秒覆盖盲区）。
    #[serde(default)]
    pub mtime_nanos: u32,
    /// 文件逻辑字节大小。
    pub file_size: u64,
    /// 校验该文件通过时所使用的特征规则库版本号。
    pub rule_version: u32,
    /// 最近一次完整核验通过时的 Unix 秒级时间戳。
    pub last_scanned_epoch_secs: i64,
}

/// 描述一次后台定期增量扫描任务的检出报告、未改跳过数与新触发告警列表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalScanReport {
    /// 底层扫描产生的标准恶意软件查杀报告。
    pub scan_report: MalwareScanReport,
    /// 因 `(mtime, size, rule_version)` 未变更而直接跳过的文件数量。
    pub skipped_unmodified_count: u64,
    /// 本次扫描完成后本地持久化增量缓存中的总记录条数。
    pub cache_entries_count: u64,
    /// 是否因签名规则库版本升级而触发了全量失效重扫。
    pub reindexed_due_to_rule_update: bool,
    /// 本次增量扫描新生成或刷新入库的威胁告警列表。
    pub new_alerts: Vec<RealtimeMalwareAlert>,
}

/// 严格校验单条自定义监听目录路径必须为不含目录穿越与控制字符的绝对路径。
pub fn validate_watch_path(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATH_LEN || !trimmed.starts_with('/') {
        return Err(DomainError::InvalidArgument(format!(
            "realtime watch path must be a non-empty absolute path within {MAX_PATH_LEN} bytes"
        )));
    }
    if trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(DomainError::InvalidArgument(format!(
            "realtime watch path contains illegal traversal or control characters: '{trimmed}'"
        )));
    }
    let normalized = Path::new(trimmed).to_string_lossy().to_string();
    Ok(normalized)
}

/// 严格校验单个自定义排除目录名称不含路径分隔符、目录穿越符号或控制字符。
pub fn validate_excluded_dir_name(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DIR_NAME_LEN {
        return Err(DomainError::InvalidArgument(format!(
            "excluded directory name must be 1..={MAX_DIR_NAME_LEN} bytes"
        )));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(DomainError::InvalidArgument(format!(
            "excluded directory name '{trimmed}' must be a single path component"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证定期扫描频率解析、间隔计算以及实时防护配置路径校验与边界钳位规则。
    #[test]
    fn realtime_domain_config_validates_paths_and_clamps_bounds() -> Result<(), DomainError> {
        assert_eq!(PeriodicScanFrequency::Off.interval_secs(), None);
        assert_eq!(
            PeriodicScanFrequency::Every6Hours.interval_secs(),
            Some(21_600)
        );
        assert_eq!(PeriodicScanFrequency::Daily.interval_secs(), Some(86_400));
        assert_eq!(PeriodicScanFrequency::Weekly.interval_secs(), Some(604_800));
        assert_eq!(
            PeriodicScanFrequency::from_id("6H")?,
            PeriodicScanFrequency::Every6Hours
        );
        assert!(PeriodicScanFrequency::from_id("hourly").is_err());

        let extreme = RealtimeProtectionConfig {
            enabled: true,
            periodic_frequency: PeriodicScanFrequency::Daily,
            watch_paths: vec![
                "/Users/demo/Downloads".to_string(),
                "/Users/demo/Downloads".to_string(),
            ],
            excluded_dir_names: vec!["target".to_string(), "TARGET".to_string()],
            debounce_ms: 1,
            max_files_per_sec: 99_999,
            auto_notify: true,
        };
        let clamped = extreme.validate_and_clamp()?;
        assert_eq!(clamped.debounce_ms, MIN_REALTIME_DEBOUNCE_MS);
        assert_eq!(clamped.max_files_per_sec, MAX_REALTIME_MAX_FILES_PER_SEC);
        assert_eq!(clamped.watch_paths.len(), 1);
        assert_eq!(clamped.excluded_dir_names.len(), 1);

        let traversal = RealtimeProtectionConfig {
            watch_paths: vec!["/Users/demo/../etc".to_string()],
            ..Default::default()
        };
        assert!(traversal.validate_and_clamp().is_err());

        let relative = RealtimeProtectionConfig {
            watch_paths: vec!["relative/Downloads".to_string()],
            ..Default::default()
        };
        assert!(relative.validate_and_clamp().is_err());

        let bad_dir = RealtimeProtectionConfig {
            excluded_dir_names: vec!["a/b".to_string()],
            ..Default::default()
        };
        assert!(bad_dir.validate_and_clamp().is_err());

        let sanitized = traversal.sanitize_lossy();
        assert!(sanitized.watch_paths.is_empty());
        Ok(())
    }
}
