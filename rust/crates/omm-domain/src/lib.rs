//! 定义 OhMyMac 核心领域模型、错误类型、版本比较与系统安全防护规则。

mod browser_care;
mod cleanup;
mod cloud;
mod clutter;
mod daemon;
mod error;
mod extensions;
mod mail;
mod maintenance;
mod malware;
mod metrics;
mod orphan_allowlist;
mod privacy;
mod processes;
mod realtime_protection;
mod remote_cloud;
mod safety;
mod safety_ai;
mod safety_home;
mod shredder;
mod similar_images;
mod smart_care;
mod software;
mod space_lens;
mod storage;
mod version;

pub use browser_care::{
    BROWSER_CARE_DEFAULT_IDLE_MINUTES, BROWSER_CARE_DEFAULT_STALE_SECS, BROWSER_CARE_HOST_NAME,
    BrowserCareActionKind, BrowserCareActionRequest, BrowserCareActionResult,
    BrowserCareBrowserSnapshot, BrowserCareDomainSummary, BrowserCareHostInstallEntry,
    BrowserCareOverview, BrowserCareRegisterRequest, ChromiumBrowserKind,
};
pub use cleanup::{
    CategorySummary, CleanupActionKind, CleanupActionOutcome, CleanupActionRequest,
    CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel, CleanupScanReport,
    is_safe_one_click_item,
};
pub use cloud::{
    CloudProviderKind, CloudProviderSummary, CloudScanReport, CloudScanRequest, CloudStorageItem,
    DEFAULT_CLOUD_MAX_ITEMS, HARD_CLOUD_MAX_ITEMS,
};
pub use clutter::{
    ClutterAgeBucket, ClutterFileKind, ClutterScanReport, ClutterScanRequest, ClutterSizeBucket,
    ClutterVolumeOption, DownloadClutterItem, DownloadItemKind, DownloadSourceKind,
    DuplicateRetentionPolicy,
};
pub use daemon::{
    BYTES_PER_DECIMAL_GB, DEFAULT_ALERT_COOLDOWN_MINUTES, DEFAULT_LOW_DISK_FREE_GB,
    DEFAULT_LOW_DISK_FREE_PERCENT, DEFAULT_MEMORY_PRESSURE_PERCENT,
    DEFAULT_MEMORY_PRESSURE_SUSTAINED_SAMPLES, DEFAULT_TRASH_OVERFLOW_GB, HealthAlertConfig,
    HealthAlertEvaluationInput, HealthAlertEvaluationOutcome, HealthAlertEvent, HealthAlertKind,
    HealthAlertSeverity, HungAppCandidate, MAX_ALERT_COOLDOWN_MINUTES, MAX_LOW_DISK_FREE_GB,
    MAX_LOW_DISK_FREE_PERCENT, MAX_MEMORY_PRESSURE_PERCENT, MAX_MEMORY_PRESSURE_SUSTAINED_SAMPLES,
    MAX_PREFERRED_HOUR, MAX_TRASH_OVERFLOW_GB, MIN_ALERT_COOLDOWN_MINUTES, MIN_LOW_DISK_FREE_GB,
    MIN_LOW_DISK_FREE_PERCENT, MIN_MEMORY_PRESSURE_PERCENT, MIN_MEMORY_PRESSURE_SUSTAINED_SAMPLES,
    MIN_TRASH_OVERFLOW_GB, RULE_ID_MALWARE_RULE_DB_CHECK, RULE_ID_SMART_CARE_SILENT_SCAN,
    SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MONTH, SECS_PER_WEEK, ScheduleFrequency,
    ScheduledTaskKind, ScheduledTaskRule, ScheduledTaskRunResult, TrashAppLeftoverOffer,
    TrashAppWatcherStatus,
};
pub use error::DomainError;
pub use extensions::{
    ExtensionCategory, ExtensionInventory, ExtensionItem, ExtensionScope, ExtensionToggleResult,
};
pub use mail::{
    DEFAULT_MAIL_FORGOTTEN_MIN_AGE_DAYS, DEFAULT_MAIL_LARGE_ATTACHMENT_MIN_BYTES,
    DEFAULT_MAIL_MAX_MESSAGES, DEFAULT_MAIL_PROMOTION_MIN_AGE_DAYS, HARD_MAIL_MAX_MESSAGES,
    MailAnalysisReport, MailAttachmentMeta, MailAuthKind, MailCategory, MailCategorySummary,
    MailClassifiedMessage, MailCleanupActionKind, MailHeaderEnvelope, MailProviderPresetKind,
    MailScanConfig, MailSenderGroup, MailServerConfig, MailServerPreset, MailUnsubscribeTarget,
};
pub use maintenance::{
    MaintenanceLogEvent, MaintenanceOverview, MaintenanceRiskLevel, MaintenanceRunReport,
    MaintenanceRunRequest, MaintenanceTaskDescriptor, MaintenanceTaskId, MaintenanceTaskResult,
    MaintenanceTaskStatus, MaintenanceVolumeOption,
};
pub use malware::{
    MalwareDetectionLayer, MalwareRuleDbInfo, MalwareRuleUpdateResult, MalwareScanMode,
    MalwareScanReport, MalwareScanRequest, MalwareSeverity, MalwareStatusOverview, MalwareThreat,
    MalwareWhitelistEntry, MalwareWhitelistMatchKind, QuarantineActionOutcome, QuarantineEntry,
    normalize_malware_whitelist_value, normalize_sha256_hex, normalize_whitelist_note,
    validate_quarantine_id,
};
pub use metrics::{
    BatteryMetricsSnapshot, CpuMetricsSnapshot, DiskMetricsSnapshot, ExternalDeviceMetric,
    MemoryMetricsSnapshot, MemoryPressureLevel, MetricsSamplingMode, NetworkMetricsSnapshot,
    NetworkSpeedTestResult, SmartHealthStatus, SystemMetricsSnapshot, TopConsumerEntry,
};
pub use orphan_allowlist::is_protected_orphan_identifier;
pub use privacy::{
    BrowserKind, PrivacyCategory, PrivacyCleanOutcome, PrivacyCleanReport, PrivacyFinding,
    PrivacyScanReport, cookie_host_matches_whitelist, normalize_cookie_domain,
};
pub use processes::{
    BackgroundItemKind, GlobalStartupInventory, GlobalStartupItem, ProcessActionResult,
    ProcessSample, ProcessSignalKind, ProcessSnapshot,
};
pub use realtime_protection::{
    DEFAULT_REALTIME_DEBOUNCE_MS, DEFAULT_REALTIME_MAX_FILES_PER_SEC, IncrementalCacheEntry,
    IncrementalScanReport, IncrementalScanRequest, MAX_REALTIME_DEBOUNCE_MS,
    MAX_REALTIME_EXCLUDED_DIR_NAMES, MAX_REALTIME_MAX_FILES_PER_SEC, MAX_REALTIME_WATCH_PATHS,
    MIN_REALTIME_DEBOUNCE_MS, MIN_REALTIME_MAX_FILES_PER_SEC, PeriodicScanFrequency,
    RealtimeAlertSource, RealtimeMalwareAlert, RealtimeProtectionConfig, RealtimeProtectionStatus,
    validate_excluded_dir_name, validate_watch_path,
};
pub use remote_cloud::{
    DEFAULT_REMOTE_CLOUD_LARGE_BYTES, DEFAULT_REMOTE_CLOUD_MAX_ITEMS,
    DEFAULT_REMOTE_CLOUD_STALE_DAYS, HARD_REMOTE_CLOUD_MAX_ITEMS, OAuthProviderDescriptor,
    RemoteCloudAnalysisReport, RemoteCloudDuplicateGroup, RemoteCloudDuplicateMatchKind,
    RemoteCloudFile, RemoteCloudPageParseResult, RemoteCloudProvider, RemoteCloudQuota,
    RemoteCloudScanConfig,
};
pub use safety::{MacOsSafetyGuard, SafetyGuard, is_reserved_macos_volume_name};
pub use safety_ai::{
    is_protected_ai_user_data_path, is_protected_ai_user_data_path_in, is_protected_ai_user_dir,
    is_protected_ai_user_dir_in,
};
pub use safety_home::{expand_leading_tilde, lexical_normalize_lower, normalize_reconcile_path};
pub use shredder::{
    ShredExecutionReport, ShredItemOutcome, ShredOverwriteMode, ShredPlanReport,
    ShredTargetInspection, ShredTargetKind, ShredTargetSafety,
};
pub use similar_images::{
    DEFAULT_SIMILAR_MAX_HAMMING_DISTANCE, DEFAULT_SIMILAR_TIME_WINDOW_SECS, SimilarImageBucket,
    SimilarImageCandidate, SimilarImagePreScanReport, SimilarImageScanRequest,
};
pub use smart_care::{
    HealthGrade, HealthScoreFactor, MacHealthScore, RecommendationPriority, SmartCareCard,
    SmartCareDimension, SmartCareDimensionStatus, SmartCareRecommendation, SmartCareReport,
    clean_dimension_categories, declutter_dimension_categories, is_declutter_category,
};
pub use software::{
    AppCacheSummary, AppStorageBreakdown, ArtifactCategory, AssociatedArtifact, BinaryArchitecture,
    BrewOutdatedEntry, CodeSignStatus, ConfidenceLevel, CoreHealthInfo, GlobalSpaceReport,
    InstallSource, LaunchItemRecord, LaunchItemScope, MasOutdatedEntry, NotarizationStatus,
    OperationLogEvent, OrphanLeftoverGroup, ScanProgressEvent, SoftwareItem, SoftwareProvider,
    SudoPromptRequest,
};
pub use space_lens::{
    SpaceLensBreadcrumb, SpaceLensLevelView, SpaceLensNode, SpaceLensSessionSummary, SpaceNodeKind,
    SpaceVolumeBreakdown,
};
pub use storage::{
    ActivityEvent, ActivityModule, ActivityStatus, ActivitySummary, IgnoreMatchKind, IgnoreRule,
    IgnoreScope, ModuleActivityTotal, NewActivityEvent, NewIgnoreRule, ScanSnapshotRecord,
    SmartCarePreferences, infer_ignore_match_kind, normalize_ignore_target, validate_new_activity,
};
pub use version::compare_versions;
