//! OhMyMac 跨语言 FFI 桥接层入口，统一导出面向 Swift 宿主的模型、回调与核心引擎句柄。

mod conversions_browser_care;
mod conversions_cleanup;
mod conversions_cloud;
mod conversions_clutter;
mod conversions_daemon;
mod conversions_extensions;
mod conversions_mail;
mod conversions_maintenance;
mod conversions_malware;
mod conversions_metrics;
mod conversions_privacy;
mod conversions_processes;
mod conversions_realtime_protection;
mod conversions_remote_cloud;
mod conversions_shredder;
mod conversions_similar_images;
mod conversions_smart_care;
mod conversions_software;
mod conversions_space_lens;
mod conversions_storage;
mod handle;
mod handle_browser_care;
mod handle_cloud;
mod handle_clutter;
mod handle_daemon;
mod handle_extensions;
mod handle_mail;
mod handle_malware;
mod handle_metrics;
mod handle_privacy;
mod handle_processes;
mod handle_realtime_protection;
mod handle_reconcile;
mod handle_remote_cloud;
mod handle_shredder;
mod handle_similar_images;
mod handle_space_lens;
mod models_browser_care;
mod models_cleanup;
mod models_cloud;
mod models_clutter;
mod models_daemon;
mod models_extensions;
mod models_mail;
mod models_maintenance;
mod models_malware;
mod models_metrics;
mod models_privacy;
mod models_processes;
mod models_realtime_protection;
mod models_remote_cloud;
mod models_shredder;
mod models_similar_images;
mod models_smart_care;
mod models_software;
mod models_space_lens;
mod models_storage;

uniffi::setup_scaffolding!();

pub use handle::OhMyMacCoreHandle;
pub use models_browser_care::{
    FfiBrowserCareActionKind, FfiBrowserCareActionRequest, FfiBrowserCareActionResult,
    FfiBrowserCareBrowserSnapshot, FfiBrowserCareDomainSummary, FfiBrowserCareHostInstallEntry,
    FfiBrowserCareOverview, FfiBrowserCareRegisterRequest, FfiChromiumBrowserKind,
};
pub use models_cleanup::{
    FfiCategorySummary, FfiCleanupActionKind, FfiCleanupActionOutcome, FfiCleanupActionRequest,
    FfiCleanupCategory, FfiCleanupConfig, FfiCleanupItem, FfiCleanupRiskLevel,
    FfiCleanupScanReport,
};
pub use models_cloud::{
    FfiCloudProviderKind, FfiCloudProviderSummary, FfiCloudScanReport, FfiCloudScanRequest,
    FfiCloudStorageItem,
};
pub use models_clutter::{
    FfiClutterScanReport, FfiClutterScanRequest, FfiClutterVolumeOption, FfiDownloadClutterItem,
    FfiDownloadItemKind, FfiDownloadSourceKind, FfiDuplicateRetentionPolicy,
};
pub use models_daemon::{
    FfiHealthAlertConfig, FfiHealthAlertEvaluationInput, FfiHealthAlertEvaluationOutcome,
    FfiHealthAlertEvent, FfiHealthAlertKind, FfiHealthAlertSeverity, FfiHungAppCandidate,
    FfiScheduleFrequency, FfiScheduledTaskKind, FfiScheduledTaskRule, FfiScheduledTaskRunResult,
    FfiTrashAppLeftoverOffer, FfiTrashAppWatcherStatus,
};
pub use models_extensions::{
    FfiExtensionCategory, FfiExtensionInventory, FfiExtensionItem, FfiExtensionScope,
    FfiExtensionToggleResult,
};
pub use models_mail::{
    FfiMailAnalysisReport, FfiMailAttachmentMeta, FfiMailAuthKind, FfiMailCategory,
    FfiMailCategorySummary, FfiMailClassifiedMessage, FfiMailCleanupActionKind,
    FfiMailHeaderEnvelope, FfiMailProviderPresetKind, FfiMailScanConfig, FfiMailSenderGroup,
    FfiMailServerConfig, FfiMailServerPreset, FfiMailUnsubscribeTarget,
};
pub use models_maintenance::{
    FfiMaintenanceLogEvent, FfiMaintenanceOverview, FfiMaintenanceRiskLevel,
    FfiMaintenanceRunReport, FfiMaintenanceRunRequest, FfiMaintenanceTaskDescriptor,
    FfiMaintenanceTaskId, FfiMaintenanceTaskResult, FfiMaintenanceTaskStatus,
    FfiMaintenanceVolumeOption, MaintenanceLogListener,
};
pub use models_malware::{
    FfiMalwareDetectionLayer, FfiMalwareRuleDbInfo, FfiMalwareRuleUpdateResult, FfiMalwareScanMode,
    FfiMalwareScanReport, FfiMalwareScanRequest, FfiMalwareSeverity, FfiMalwareStatusOverview,
    FfiMalwareThreat, FfiMalwareWhitelistEntry, FfiMalwareWhitelistMatchKind,
    FfiQuarantineActionOutcome, FfiQuarantineEntry, FfiQuarantineFileRequest,
};
pub use models_metrics::{
    FfiBatteryMetricsSnapshot, FfiCpuMetricsSnapshot, FfiDiskMetricsSnapshot,
    FfiExternalDeviceMetric, FfiMemoryMetricsSnapshot, FfiMemoryPressureLevel,
    FfiMetricsSamplingMode, FfiNetworkMetricsSnapshot, FfiNetworkSpeedTestResult,
    FfiSmartHealthStatus, FfiSystemMetricsSnapshot, FfiTopConsumerEntry,
};
pub use models_privacy::{
    FfiBrowserKind, FfiPrivacyCategory, FfiPrivacyCleanOutcome, FfiPrivacyCleanReport,
    FfiPrivacyFinding, FfiPrivacyScanReport,
};
pub use models_processes::{
    FfiBackgroundItemKind, FfiGlobalStartupInventory, FfiGlobalStartupItem, FfiProcessActionResult,
    FfiProcessSample, FfiProcessSignalKind, FfiProcessSnapshot,
};
pub use models_realtime_protection::{
    FfiIncrementalScanReport, FfiIncrementalScanRequest, FfiPeriodicScanFrequency,
    FfiRealtimeAlertSource, FfiRealtimeMalwareAlert, FfiRealtimeProtectionConfig,
    FfiRealtimeProtectionStatus,
};
pub use models_remote_cloud::{
    FfiOAuthProviderDescriptor, FfiRemoteCloudAnalysisReport, FfiRemoteCloudDuplicateGroup,
    FfiRemoteCloudDuplicateMatchKind, FfiRemoteCloudFile, FfiRemoteCloudPageParseResult,
    FfiRemoteCloudProvider, FfiRemoteCloudQuota, FfiRemoteCloudScanConfig,
};
pub use models_shredder::{
    FfiShredExecutionReport, FfiShredItemOutcome, FfiShredOverwriteMode, FfiShredPlanReport,
    FfiShredTargetInspection, FfiShredTargetKind, FfiShredTargetSafety,
};
pub use models_similar_images::{
    FfiSimilarImageBucket, FfiSimilarImageCandidate, FfiSimilarImagePreScanReport,
    FfiSimilarImageScanRequest,
};
pub use models_smart_care::{
    FfiHealthGrade, FfiHealthScoreFactor, FfiMacHealthScore, FfiRecommendationPriority,
    FfiSmartCareCard, FfiSmartCareDimension, FfiSmartCareDimensionStatus,
    FfiSmartCareRecommendation, FfiSmartCareReport,
};
pub use models_software::{
    FfiAppCacheSummary, FfiAppStorageBreakdown, FfiArtifactCategory, FfiAssociatedArtifact,
    FfiBinaryArchitecture, FfiBrewAdoptCaskRequest, FfiBrewInstallRequest, FfiBrewOutdatedEntry,
    FfiCodeSignStatus, FfiConfidenceLevel, FfiCoreHealthInfo, FfiError, FfiGlobalSpaceReport,
    FfiInstallSource, FfiLaunchItemRecord, FfiLaunchItemScope, FfiLaunchItemToggleRequest,
    FfiMasOutdatedEntry, FfiNotarizationStatus, FfiOperationLogEvent, FfiOrphanLeftoverGroup,
    FfiScanProgressEvent, FfiSoftwareItem, FfiSudoPromptRequest, OperationLogListener,
    ScanProgressListener, SudoAskpassProvider,
};
pub use models_space_lens::{
    FfiSpaceLensBreadcrumb, FfiSpaceLensLevelView, FfiSpaceLensNode, FfiSpaceLensSessionSummary,
    FfiSpaceNodeKind, FfiSpaceVolumeBreakdown,
};
pub use models_storage::{
    FfiActivityEvent, FfiActivityModule, FfiActivityStatus, FfiActivitySummary, FfiIgnoreMatchKind,
    FfiIgnoreRule, FfiIgnoreScope, FfiModuleActivityTotal, FfiNewActivityEvent, FfiNewIgnoreRule,
    FfiSmartCarePreferences,
};
