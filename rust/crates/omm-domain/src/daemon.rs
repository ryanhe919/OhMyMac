//! 定义后台健康告警阈值、废纸篓卸载残留联动提议与只读定时计划任务的纯领域模型。

use serde::{Deserialize, Serialize};

use crate::{AssociatedArtifact, DomainError};

pub const MIN_LOW_DISK_FREE_PERCENT: u8 = 3; // 低磁盘空间告警剩余比例允许下限
pub const MAX_LOW_DISK_FREE_PERCENT: u8 = 40; // 低磁盘空间告警剩余比例允许上限
pub const DEFAULT_LOW_DISK_FREE_PERCENT: u8 = 10; // 低磁盘空间告警默认剩余比例阈值
pub const MIN_LOW_DISK_FREE_GB: u32 = 1; // 低磁盘空间告警剩余容量允许下限（GB）
pub const MAX_LOW_DISK_FREE_GB: u32 = 200; // 低磁盘空间告警剩余容量允许上限（GB）
pub const DEFAULT_LOW_DISK_FREE_GB: u32 = 15; // 低磁盘空间告警默认剩余容量阈值（GB）
pub const MIN_TRASH_OVERFLOW_GB: u32 = 1; // 废纸篓超限告警容量允许下限（GB）
pub const MAX_TRASH_OVERFLOW_GB: u32 = 200; // 废纸篓超限告警容量允许上限（GB）
pub const DEFAULT_TRASH_OVERFLOW_GB: u32 = 5; // 废纸篓超限告警默认容量阈值（GB）
pub const MIN_MEMORY_PRESSURE_PERCENT: u8 = 60; // 持续内存压力告警占用比例允许下限
pub const MAX_MEMORY_PRESSURE_PERCENT: u8 = 98; // 持续内存压力告警占用比例允许上限
pub const DEFAULT_MEMORY_PRESSURE_PERCENT: u8 = 85; // 持续内存压力告警默认占用比例阈值
pub const MIN_MEMORY_PRESSURE_SUSTAINED_SAMPLES: u32 = 1; // 持续内存压力触发所需的最小连续采样次数
pub const MAX_MEMORY_PRESSURE_SUSTAINED_SAMPLES: u32 = 12; // 持续内存压力触发所需的最大连续采样次数
pub const DEFAULT_MEMORY_PRESSURE_SUSTAINED_SAMPLES: u32 = 3; // 持续内存压力触发默认的连续采样次数
pub const MIN_ALERT_COOLDOWN_MINUTES: u32 = 5; // 同类告警冷却防骚扰窗口允许下限（分钟）
pub const MAX_ALERT_COOLDOWN_MINUTES: u32 = 1_440; // 同类告警冷却防骚扰窗口允许上限（分钟）
pub const DEFAULT_ALERT_COOLDOWN_MINUTES: u32 = 60; // 同类告警冷却防骚扰窗口默认值（分钟）
pub const MAX_PREFERRED_HOUR: u8 = 23; // 计划任务偏好执行小时上限（24 小时制）
pub const BYTES_PER_DECIMAL_GB: u64 = 1_000_000_000; // 十进制吉字节换算常量
pub const SECS_PER_HOUR: i64 = 3_600; // 单小时秒数常量
pub const SECS_PER_DAY: i64 = 86_400; // 每日秒数常量
pub const SECS_PER_WEEK: i64 = 604_800; // 每周秒数常量
pub const SECS_PER_MONTH: i64 = 2_592_000; // 每月（30 天）秒数常量
pub const RULE_ID_SMART_CARE_SILENT_SCAN: &str = "sched:smart_care_silent_scan"; // 默认智能养护静默只读扫描规则编号
pub const RULE_ID_MALWARE_RULE_DB_CHECK: &str = "sched:malware_rule_db_check"; // 默认恶意软件威胁库只读检查规则编号

/// 标识后台主动守护进程可触发的健康告警类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthAlertKind {
    LowDiskSpace,
    TrashOverflow,
    SustainedMemoryPressure,
    HungApplication,
    RealtimeMalwareThreat,
    TrashAppLeftovers,
}

impl HealthAlertKind {
    /// 返回用于持久化与冷却键拼接的稳定蛇形字符串标识。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LowDiskSpace => "low_disk_space",
            Self::TrashOverflow => "trash_overflow",
            Self::SustainedMemoryPressure => "sustained_memory_pressure",
            Self::HungApplication => "hung_application",
            Self::RealtimeMalwareThreat => "realtime_malware_threat",
            Self::TrashAppLeftovers => "trash_app_leftovers",
        }
    }

    /// 从持久化或命令行字符串解析健康告警类别。
    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low_disk_space" | "low-disk" => Ok(Self::LowDiskSpace),
            "trash_overflow" | "trash-overflow" => Ok(Self::TrashOverflow),
            "sustained_memory_pressure" | "memory-pressure" => Ok(Self::SustainedMemoryPressure),
            "hung_application" | "hung-app" => Ok(Self::HungApplication),
            "realtime_malware_threat" | "malware" => Ok(Self::RealtimeMalwareThreat),
            "trash_app_leftovers" | "trash-leftovers" => Ok(Self::TrashAppLeftovers),
            other => Err(DomainError::InvalidArgument(format!(
                "unknown health alert kind: {other}"
            ))),
        }
    }
}

/// 标识后台健康告警的严重度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthAlertSeverity {
    Info,
    Warning,
    Critical,
}

impl HealthAlertSeverity {
    /// 返回严重度对应的稳定字符串表示。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// 持久化保存的后台健康告警阈值、通道开关与冷却防骚扰策略配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAlertConfig {
    pub enabled: bool,
    pub low_disk_free_percent_threshold: u8,
    pub low_disk_free_gb_threshold: u32,
    pub trash_overflow_gb_threshold: u32,
    pub memory_pressure_percent_threshold: u8,
    pub memory_pressure_sustained_samples: u32,
    pub hung_app_alerts_enabled: bool,
    pub malware_alerts_enabled: bool,
    pub trash_app_watcher_enabled: bool,
    pub cooldown_minutes: u32,
}

impl Default for HealthAlertConfig {
    /// 构造默认平衡且防打扰的后台健康告警配置。
    fn default() -> Self {
        Self {
            enabled: true,
            low_disk_free_percent_threshold: DEFAULT_LOW_DISK_FREE_PERCENT,
            low_disk_free_gb_threshold: DEFAULT_LOW_DISK_FREE_GB,
            trash_overflow_gb_threshold: DEFAULT_TRASH_OVERFLOW_GB,
            memory_pressure_percent_threshold: DEFAULT_MEMORY_PRESSURE_PERCENT,
            memory_pressure_sustained_samples: DEFAULT_MEMORY_PRESSURE_SUSTAINED_SAMPLES,
            hung_app_alerts_enabled: true,
            malware_alerts_enabled: true,
            trash_app_watcher_enabled: true,
            cooldown_minutes: DEFAULT_ALERT_COOLDOWN_MINUTES,
        }
    }
}

impl HealthAlertConfig {
    /// 对全部数值阈值与冷却时长执行安全上下界钳位并返回规整副本。
    pub fn sanitized(&self) -> Self {
        Self {
            enabled: self.enabled,
            low_disk_free_percent_threshold: self
                .low_disk_free_percent_threshold
                .clamp(MIN_LOW_DISK_FREE_PERCENT, MAX_LOW_DISK_FREE_PERCENT),
            low_disk_free_gb_threshold: self
                .low_disk_free_gb_threshold
                .clamp(MIN_LOW_DISK_FREE_GB, MAX_LOW_DISK_FREE_GB),
            trash_overflow_gb_threshold: self
                .trash_overflow_gb_threshold
                .clamp(MIN_TRASH_OVERFLOW_GB, MAX_TRASH_OVERFLOW_GB),
            memory_pressure_percent_threshold: self
                .memory_pressure_percent_threshold
                .clamp(MIN_MEMORY_PRESSURE_PERCENT, MAX_MEMORY_PRESSURE_PERCENT),
            memory_pressure_sustained_samples: self.memory_pressure_sustained_samples.clamp(
                MIN_MEMORY_PRESSURE_SUSTAINED_SAMPLES,
                MAX_MEMORY_PRESSURE_SUSTAINED_SAMPLES,
            ),
            hung_app_alerts_enabled: self.hung_app_alerts_enabled,
            malware_alerts_enabled: self.malware_alerts_enabled,
            trash_app_watcher_enabled: self.trash_app_watcher_enabled,
            cooldown_minutes: self
                .cooldown_minutes
                .clamp(MIN_ALERT_COOLDOWN_MINUTES, MAX_ALERT_COOLDOWN_MINUTES),
        }
    }

    /// 返回当前生效冷却窗口对应的秒数。
    pub fn cooldown_secs(&self) -> i64 {
        i64::from(
            self.cooldown_minutes
                .clamp(MIN_ALERT_COOLDOWN_MINUTES, MAX_ALERT_COOLDOWN_MINUTES),
        ) * 60
    }
}

/// 表示被识别为无响应（Hung）的单个桌面应用候选进程信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HungAppCandidate {
    pub pid: u32,
    pub name: String,
    pub bundle_id: Option<String>,
}

/// 驱动单轮后台健康告警规则评估的宿主机状态采样输入载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAlertEvaluationInput {
    pub startup_disk_total_bytes: u64,
    pub startup_disk_free_bytes: u64,
    pub trash_total_bytes: u64,
    pub memory_used_percent: u8,
    pub hung_apps: Vec<HungAppCandidate>,
    pub active_malware_alert_count: u32,
    pub now_epoch_secs: i64,
}

/// 持久化记录并向菜单栏和系统通知中心派发的单条后台健康告警事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAlertEvent {
    pub id: String,
    pub kind: HealthAlertKind,
    pub severity: HealthAlertSeverity,
    pub title: String,
    pub detail: String,
    pub subject_key: String,
    pub reclaimable_bytes: u64,
    pub action_label: String,
    pub target_section: String,
    pub created_at_epoch_secs: i64,
    pub acknowledged: bool,
}

/// 单轮健康告警评估返回的新增触发告警、冷却抑制计数与连续内存压力采样计数。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HealthAlertEvaluationOutcome {
    pub triggered_alerts: Vec<HealthAlertEvent>,
    pub suppressed_by_cooldown_count: u32,
    pub consecutive_memory_pressure_samples: u32,
}

/// 描述用户拖入废纸篓的 `.app` 应用及其发现的非受保护可清理关联残留提议。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashAppLeftoverOffer {
    pub id: String,
    pub app_name: String,
    pub bundle_id: Option<String>,
    pub trashed_app_path: String,
    pub leftover_paths: Vec<AssociatedArtifact>,
    pub total_leftover_bytes: u64,
    pub detected_at_epoch_secs: i64,
    pub dismissed: bool,
}

/// 描述废纸篓 `.app` 卸载残留 FSEvents 监听器的当前运行态快照。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrashAppWatcherStatus {
    pub is_running: bool,
    pub backend_name: String,
    pub watched_trash_path: Option<String>,
    pub offers_detected_count: u64,
    pub active_offer_count: u32,
}

/// 标识严格只读定时计划任务支持的任务类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledTaskKind {
    SmartCareSilentScan,
    MalwareRuleDbCheck,
}

impl ScheduledTaskKind {
    /// 返回任务类型对应的固定默认持久化规则编号。
    pub fn default_rule_id(&self) -> &'static str {
        match self {
            Self::SmartCareSilentScan => RULE_ID_SMART_CARE_SILENT_SCAN,
            Self::MalwareRuleDbCheck => RULE_ID_MALWARE_RULE_DB_CHECK,
        }
    }

    /// 返回任务类型对应的稳定蛇形字符串标识。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SmartCareSilentScan => "smart_care_silent_scan",
            Self::MalwareRuleDbCheck => "malware_rule_db_check",
        }
    }

    /// 从持久化或命令行参数解析定时计划任务类型。
    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "smart_care_silent_scan" | "smart-care" | "smart_care" => Ok(Self::SmartCareSilentScan),
            "malware_rule_db_check" | "rule-check" | "rule_check" | "malware" => {
                Ok(Self::MalwareRuleDbCheck)
            }
            other => Err(DomainError::InvalidArgument(format!(
                "unknown scheduled task kind: {other}"
            ))),
        }
    }
}

/// 标识只读定时计划任务的周期频率档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFrequency {
    #[default]
    Off,
    Daily,
    Weekly,
    Monthly,
}

impl ScheduleFrequency {
    /// 返回周期频率对应的执行间隔秒数，关闭时返回空值。
    pub fn interval_secs(&self) -> Option<i64> {
        match self {
            Self::Off => None,
            Self::Daily => Some(SECS_PER_DAY),
            Self::Weekly => Some(SECS_PER_WEEK),
            Self::Monthly => Some(SECS_PER_MONTH),
        }
    }

    /// 返回用于持久化与 CLI 展示的稳定频率名称。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    /// 从持久化或命令行字符串解析计划任务执行频率。
    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" => Ok(Self::Off),
            "daily" | "day" => Ok(Self::Daily),
            "weekly" | "week" => Ok(Self::Weekly),
            "monthly" | "month" => Ok(Self::Monthly),
            other => Err(DomainError::InvalidArgument(format!(
                "invalid schedule frequency '{other}': expected off, daily, weekly, or monthly"
            ))),
        }
    }
}

/// 描述持久化保存的只读定时计划任务规则（始终强制只读不可删文件）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskRule {
    pub id: String,
    pub kind: ScheduledTaskKind,
    pub enabled: bool,
    pub frequency: ScheduleFrequency,
    pub preferred_hour: u8,
    pub read_only_enforced: bool,
    pub last_run_epoch_secs: Option<i64>,
    pub last_run_status: Option<String>,
    pub last_run_summary: Option<String>,
    pub next_run_epoch_secs: Option<i64>,
}

impl ScheduledTaskRule {
    /// 构造默认关闭但具备安全默认周期的智能养护静默只读扫描规则。
    pub fn default_smart_care() -> Self {
        Self {
            id: RULE_ID_SMART_CARE_SILENT_SCAN.to_string(),
            kind: ScheduledTaskKind::SmartCareSilentScan,
            enabled: false,
            frequency: ScheduleFrequency::Weekly,
            preferred_hour: 3,
            read_only_enforced: true,
            last_run_epoch_secs: None,
            last_run_status: None,
            last_run_summary: None,
            next_run_epoch_secs: None,
        }
    }

    /// 构造默认关闭但具备安全默认周期的恶意软件威胁库只读检查规则。
    pub fn default_malware_rule_check() -> Self {
        Self {
            id: RULE_ID_MALWARE_RULE_DB_CHECK.to_string(),
            kind: ScheduledTaskKind::MalwareRuleDbCheck,
            enabled: false,
            frequency: ScheduleFrequency::Daily,
            preferred_hour: 4,
            read_only_enforced: true,
            last_run_epoch_secs: None,
            last_run_status: None,
            last_run_summary: None,
            next_run_epoch_secs: None,
        }
    }

    /// 强制固化只读标志、规整偏好小时并在缺省编号时回填规范规则编号。
    pub fn sanitized(&self) -> Self {
        let id = if self.id.trim().is_empty() {
            self.kind.default_rule_id().to_string()
        } else {
            self.id.trim().to_string()
        };
        Self {
            id,
            kind: self.kind,
            enabled: self.enabled,
            frequency: self.frequency,
            preferred_hour: self.preferred_hour.min(MAX_PREFERRED_HOUR),
            read_only_enforced: true,
            last_run_epoch_secs: self.last_run_epoch_secs,
            last_run_status: self.last_run_status.clone(),
            last_run_summary: self.last_run_summary.clone(),
            next_run_epoch_secs: if self.enabled && self.frequency != ScheduleFrequency::Off {
                self.next_run_epoch_secs
            } else {
                None
            },
        }
    }

    /// 按当前规则启用状态、频率、上次执行时间与偏好小时计算下一次预计执行时间戳（默认 UTC 基准供确定性单测）。
    pub fn compute_next_run_epoch_secs(&self, reference_epoch_secs: i64) -> Option<i64> {
        self.compute_next_run_epoch_secs_with_tz_offset(reference_epoch_secs, 0)
    }

    /// 按宿主机本地时区偏移对齐偏好小时计算下一次预计执行时间戳（如 `preferred_hour = 3` 对齐本地凌晨 3 点）。
    pub fn compute_next_run_epoch_secs_local(&self, reference_epoch_secs: i64) -> Option<i64> {
        let offset = local_utc_offset_secs(reference_epoch_secs);
        self.compute_next_run_epoch_secs_with_tz_offset(reference_epoch_secs, offset)
    }

    /// 按指定时区偏移秒数将偏好小时对齐至目标本地午夜并换算回 Unix UTC 时间戳。
    pub fn compute_next_run_epoch_secs_with_tz_offset(
        &self,
        reference_epoch_secs: i64,
        tz_offset_secs: i64,
    ) -> Option<i64> {
        if !self.enabled {
            return None;
        }
        let interval = self.frequency.interval_secs()?;
        let hour = i64::from(self.preferred_hour.min(MAX_PREFERRED_HOUR));
        if let Some(last) = self.last_run_epoch_secs {
            let target_local = last.saturating_add(interval).saturating_add(tz_offset_secs);
            let day_start_local =
                target_local.saturating_sub(target_local.rem_euclid(SECS_PER_DAY));
            let mut aligned = day_start_local
                .saturating_add(hour.saturating_mul(SECS_PER_HOUR))
                .saturating_sub(tz_offset_secs);
            if aligned <= last {
                aligned = aligned.saturating_add(SECS_PER_DAY);
            }
            if aligned > reference_epoch_secs {
                return Some(aligned);
            }
        }
        let ref_local = reference_epoch_secs.saturating_add(tz_offset_secs);
        let day_start_local = ref_local.saturating_sub(ref_local.rem_euclid(SECS_PER_DAY));
        let candidate = day_start_local
            .saturating_add(hour.saturating_mul(SECS_PER_HOUR))
            .saturating_sub(tz_offset_secs);
        if candidate <= reference_epoch_secs {
            Some(candidate.saturating_add(SECS_PER_DAY))
        } else {
            Some(candidate)
        }
    }

    /// 判断该只读计划任务规则在给定时间戳是否已到期需要执行。
    pub fn is_due_at(&self, now_epoch_secs: i64) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(interval) = self.frequency.interval_secs() else {
            return false;
        };
        if let Some(next_run) = self.next_run_epoch_secs {
            return now_epoch_secs >= next_run;
        }
        if let Some(last_run) = self.last_run_epoch_secs {
            return now_epoch_secs >= last_run.saturating_add(interval);
        }
        true
    }
}

/// 记录单次只读定时计划任务执行结果（恒保证 `files_deleted_count == 0`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskRunResult {
    pub rule_id: String,
    pub kind: ScheduledTaskKind,
    pub started_at_epoch_secs: i64,
    pub finished_at_epoch_secs: i64,
    pub status: String,
    pub summary: String,
    pub findings_count: u32,
    pub reclaimable_bytes: u64,
    pub files_deleted_count: u32,
}

/// 查询宿主机在给定 Unix 秒级时间戳处相对 UTC 的本地时区偏移秒数。
pub fn local_utc_offset_secs(epoch_secs: i64) -> i64 {
    #[cfg(unix)]
    {
        let raw_time = epoch_secs as libc::time_t;
        let mut local_tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
        let ptr = unsafe { libc::localtime_r(&raw_time, local_tm.as_mut_ptr()) };
        if ptr.is_null() {
            0
        } else {
            let tm = unsafe { local_tm.assume_init() };
            tm.tm_gmtoff
        }
    }
    #[cfg(not(unix))]
    {
        let _ = epoch_secs;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证健康告警阈值钳位、只读定时规则强制固化与到期时间计算不变量。
    #[test]
    fn daemon_domain_clamping_read_only_and_due_checks() {
        let cfg = HealthAlertConfig {
            enabled: true,
            low_disk_free_percent_threshold: 1,
            low_disk_free_gb_threshold: 999,
            trash_overflow_gb_threshold: 0,
            memory_pressure_percent_threshold: 100,
            memory_pressure_sustained_samples: 0,
            hung_app_alerts_enabled: true,
            malware_alerts_enabled: true,
            trash_app_watcher_enabled: true,
            cooldown_minutes: 1,
        }
        .sanitized();

        assert_eq!(
            cfg.low_disk_free_percent_threshold,
            MIN_LOW_DISK_FREE_PERCENT
        );
        assert_eq!(cfg.low_disk_free_gb_threshold, MAX_LOW_DISK_FREE_GB);
        assert_eq!(cfg.trash_overflow_gb_threshold, MIN_TRASH_OVERFLOW_GB);
        assert_eq!(
            cfg.memory_pressure_percent_threshold,
            MAX_MEMORY_PRESSURE_PERCENT
        );
        assert_eq!(
            cfg.memory_pressure_sustained_samples,
            MIN_MEMORY_PRESSURE_SUSTAINED_SAMPLES
        );
        assert_eq!(cfg.cooldown_minutes, MIN_ALERT_COOLDOWN_MINUTES);

        let mut tampered = ScheduledTaskRule::default_smart_care();
        tampered.read_only_enforced = false;
        tampered.preferred_hour = 99;
        tampered.enabled = true;
        tampered.frequency = ScheduleFrequency::Daily;
        tampered.last_run_epoch_secs = Some(1_700_000_000);
        let sanitized = tampered.sanitized();
        assert!(sanitized.read_only_enforced);
        assert_eq!(sanitized.preferred_hour, MAX_PREFERRED_HOUR);
        let expected_next = 1_700_006_400 + i64::from(MAX_PREFERRED_HOUR) * SECS_PER_HOUR;
        assert_eq!(
            sanitized.compute_next_run_epoch_secs(1_700_000_010),
            Some(expected_next)
        );
        assert_eq!(
            expected_next.rem_euclid(SECS_PER_DAY),
            i64::from(MAX_PREFERRED_HOUR) * SECS_PER_HOUR
        );
        assert!(!sanitized.is_due_at(1_700_000_000 + SECS_PER_DAY - 1));
        assert!(sanitized.is_due_at(1_700_000_000 + SECS_PER_DAY));
    }
}
