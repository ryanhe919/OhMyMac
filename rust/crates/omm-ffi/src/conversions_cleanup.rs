//! 深度清理领域模型与 FFI 类型之间的双向转换实现。

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupActionOutcome, CleanupActionRequest,
    CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel, CleanupScanReport,
};

use crate::models_cleanup::{
    FfiCategorySummary, FfiCleanupActionKind, FfiCleanupActionOutcome, FfiCleanupActionRequest,
    FfiCleanupCategory, FfiCleanupConfig, FfiCleanupItem, FfiCleanupRiskLevel,
    FfiCleanupScanReport,
};

impl From<CleanupCategory> for FfiCleanupCategory {
    /// 将领域深度清理分类转换为 FFI 清理分类。
    fn from(value: CleanupCategory) -> Self {
        match value {
            CleanupCategory::StaleProjectArtifacts => Self::StaleProjectArtifacts,
            CleanupCategory::DuplicateFiles => Self::DuplicateFiles,
            CleanupCategory::OldInstallers => Self::OldInstallers,
            CleanupCategory::DockerSlimming => Self::DockerSlimming,
            CleanupCategory::DevToolCaches => Self::DevToolCaches,
            CleanupCategory::XcodeAppleDev => Self::XcodeAppleDev,
            CleanupCategory::AiModelsAndCaches => Self::AiModelsAndCaches,
            CleanupCategory::OrphanedAppLeftovers => Self::OrphanedAppLeftovers,
            CleanupCategory::LargeOldFiles => Self::LargeOldFiles,
            CleanupCategory::SystemAndAppCaches => Self::SystemAndAppCaches,
        }
    }
}

impl From<FfiCleanupCategory> for CleanupCategory {
    /// 将 FFI 深度清理分类还原为领域清理分类。
    fn from(value: FfiCleanupCategory) -> Self {
        match value {
            FfiCleanupCategory::StaleProjectArtifacts => Self::StaleProjectArtifacts,
            FfiCleanupCategory::DuplicateFiles => Self::DuplicateFiles,
            FfiCleanupCategory::OldInstallers => Self::OldInstallers,
            FfiCleanupCategory::DockerSlimming => Self::DockerSlimming,
            FfiCleanupCategory::DevToolCaches => Self::DevToolCaches,
            FfiCleanupCategory::XcodeAppleDev => Self::XcodeAppleDev,
            FfiCleanupCategory::AiModelsAndCaches => Self::AiModelsAndCaches,
            FfiCleanupCategory::OrphanedAppLeftovers => Self::OrphanedAppLeftovers,
            FfiCleanupCategory::LargeOldFiles => Self::LargeOldFiles,
            FfiCleanupCategory::SystemAndAppCaches => Self::SystemAndAppCaches,
        }
    }
}

impl From<CleanupActionKind> for FfiCleanupActionKind {
    /// 将领域清理动作类型转换为 FFI 清理动作类型。
    fn from(value: CleanupActionKind) -> Self {
        match value {
            CleanupActionKind::MoveToTrash => Self::MoveToTrash,
            CleanupActionKind::DockerImageRemove => Self::DockerImageRemove,
            CleanupActionKind::DockerVolumeRemove => Self::DockerVolumeRemove,
            CleanupActionKind::DockerContainerRemove => Self::DockerContainerRemove,
            CleanupActionKind::DockerBuildCachePrune => Self::DockerBuildCachePrune,
            CleanupActionKind::OllamaModelRemove => Self::OllamaModelRemove,
            CleanupActionKind::XcodeUnavailableSimulatorsPrune => {
                Self::XcodeUnavailableSimulatorsPrune
            }
            CleanupActionKind::EmptyTrashVolume => Self::EmptyTrashVolume,
            CleanupActionKind::TimeMachineThinSnapshots => Self::TimeMachineThinSnapshots,
            CleanupActionKind::RemoveAppLanguages => Self::RemoveAppLanguages,
            CleanupActionKind::ThinUniversalBinary => Self::ThinUniversalBinary,
            CleanupActionKind::AdvisoryOnly => Self::AdvisoryOnly,
        }
    }
}

impl From<FfiCleanupActionKind> for CleanupActionKind {
    /// 将 FFI 清理动作类型还原为领域清理动作类型。
    fn from(value: FfiCleanupActionKind) -> Self {
        match value {
            FfiCleanupActionKind::MoveToTrash => Self::MoveToTrash,
            FfiCleanupActionKind::DockerImageRemove => Self::DockerImageRemove,
            FfiCleanupActionKind::DockerVolumeRemove => Self::DockerVolumeRemove,
            FfiCleanupActionKind::DockerContainerRemove => Self::DockerContainerRemove,
            FfiCleanupActionKind::DockerBuildCachePrune => Self::DockerBuildCachePrune,
            FfiCleanupActionKind::OllamaModelRemove => Self::OllamaModelRemove,
            FfiCleanupActionKind::XcodeUnavailableSimulatorsPrune => {
                Self::XcodeUnavailableSimulatorsPrune
            }
            FfiCleanupActionKind::EmptyTrashVolume => Self::EmptyTrashVolume,
            FfiCleanupActionKind::TimeMachineThinSnapshots => Self::TimeMachineThinSnapshots,
            FfiCleanupActionKind::RemoveAppLanguages => Self::RemoveAppLanguages,
            FfiCleanupActionKind::ThinUniversalBinary => Self::ThinUniversalBinary,
            FfiCleanupActionKind::AdvisoryOnly => Self::AdvisoryOnly,
        }
    }
}

impl From<CleanupRiskLevel> for FfiCleanupRiskLevel {
    /// 将领域清理风险等级转换为 FFI 风险等级。
    fn from(value: CleanupRiskLevel) -> Self {
        match value {
            CleanupRiskLevel::Safe => Self::Safe,
            CleanupRiskLevel::ReviewRequired => Self::ReviewRequired,
            CleanupRiskLevel::Protected => Self::Protected,
        }
    }
}

impl From<CleanupItem> for FfiCleanupItem {
    /// 将领域清理候选条目转换为 FFI 清理候选条目。
    fn from(value: CleanupItem) -> Self {
        Self {
            id: value.id,
            category: value.category.into(),
            subcategory: value.subcategory,
            title: value.title,
            target_path: value.target_path,
            resource_id: value.resource_id,
            size_bytes: value.size_bytes,
            last_modified_epoch_secs: value.last_modified_epoch_secs,
            inactive_days: value.inactive_days,
            risk: value.risk.into(),
            action: value.action.into(),
            recommended_selected: value.recommended_selected,
            reason: value.reason,
            rebuild_hint: value.rebuild_hint,
            group_id: value.group_id,
            group_title: value.group_title,
            is_group_primary: value.is_group_primary,
            project_root: value.project_root,
            protection_reason: value.protection_reason,
            metadata_notes: value.metadata_notes,
        }
    }
}

impl From<CleanupConfig> for FfiCleanupConfig {
    /// 将领域深度清理配置转换为 FFI 清理配置。
    fn from(value: CleanupConfig) -> Self {
        Self {
            stale_project_days: value.stale_project_days,
            project_roots: value.project_roots,
            auto_detect_project_roots: value.auto_detect_project_roots,
            scan_directories: value.scan_directories,
            duplicate_min_bytes: value.duplicate_min_bytes,
            large_file_min_bytes: value.large_file_min_bytes,
            large_file_inactive_days: value.large_file_inactive_days,
            docker_unused_days: value.docker_unused_days,
            xcode_derived_data_days: value.xcode_derived_data_days,
            enabled_categories: value
                .enabled_categories
                .into_iter()
                .map(Into::into)
                .collect(),
            ignored_paths: value.ignored_paths,
            enable_binary_slimming: value.enable_binary_slimming,
            preserved_languages: value.preserved_languages,
        }
    }
}

impl From<FfiCleanupConfig> for CleanupConfig {
    /// 将 FFI 深度清理配置还原为领域清理配置。
    fn from(value: FfiCleanupConfig) -> Self {
        Self {
            stale_project_days: value.stale_project_days,
            project_roots: value.project_roots,
            auto_detect_project_roots: value.auto_detect_project_roots,
            scan_directories: value.scan_directories,
            duplicate_min_bytes: value.duplicate_min_bytes,
            large_file_min_bytes: value.large_file_min_bytes,
            large_file_inactive_days: value.large_file_inactive_days,
            docker_unused_days: value.docker_unused_days,
            xcode_derived_data_days: value.xcode_derived_data_days,
            enabled_categories: value
                .enabled_categories
                .into_iter()
                .map(Into::into)
                .collect(),
            ignored_paths: value.ignored_paths,
            enable_binary_slimming: value.enable_binary_slimming,
            preserved_languages: value.preserved_languages,
        }
    }
}

impl From<CategorySummary> for FfiCategorySummary {
    /// 将领域清理分类汇总转换为 FFI 分类汇总记录。
    fn from(value: CategorySummary) -> Self {
        Self {
            category: value.category.into(),
            item_count: value.item_count,
            reclaimable_bytes: value.reclaimable_bytes,
            protected_count: value.protected_count,
            status_note: value.status_note,
        }
    }
}

impl From<CleanupScanReport> for FfiCleanupScanReport {
    /// 将领域深度清理扫描报告转换为 FFI 扫描报告。
    fn from(value: CleanupScanReport) -> Self {
        Self {
            items: value.items.into_iter().map(Into::into).collect(),
            category_summaries: value
                .category_summaries
                .into_iter()
                .map(Into::into)
                .collect(),
            total_reclaimable_bytes: value.total_reclaimable_bytes,
            safe_reclaimable_bytes: value.safe_reclaimable_bytes,
            scanned_project_roots: value.scanned_project_roots,
            scanned_directories: value.scanned_directories,
            docker_runtime: value.docker_runtime,
            docker_available: value.docker_available,
            warnings: value.warnings,
            duration_ms: value.duration_ms,
        }
    }
}

impl From<FfiCleanupActionRequest> for CleanupActionRequest {
    /// 将 FFI 清理执行请求转换为领域清理执行请求。
    fn from(value: FfiCleanupActionRequest) -> Self {
        Self {
            item_id: value.item_id,
            action: value.action.into(),
            resource_id: value.resource_id,
            target_path: value.target_path,
        }
    }
}

impl From<CleanupActionOutcome> for FfiCleanupActionOutcome {
    /// 将领域清理执行结果转换为 FFI 清理执行结果。
    fn from(value: CleanupActionOutcome) -> Self {
        Self {
            item_id: value.item_id,
            succeeded: value.succeeded,
            reclaimed_bytes: value.reclaimed_bytes,
            message: value.message,
        }
    }
}
