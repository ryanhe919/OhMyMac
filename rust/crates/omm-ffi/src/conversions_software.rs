//! 软件管理、存储分析、启动项与错误领域模型到 FFI 类型的转换实现。

use std::path::PathBuf;

use omm_domain::{
    AppCacheSummary, AppStorageBreakdown, ArtifactCategory, AssociatedArtifact, BinaryArchitecture,
    BrewOutdatedEntry, CodeSignStatus, ConfidenceLevel, CoreHealthInfo, DomainError,
    GlobalSpaceReport, InstallSource, LaunchItemRecord, LaunchItemScope, MasOutdatedEntry,
    NotarizationStatus, OperationLogEvent, OrphanLeftoverGroup, ScanProgressEvent, SoftwareItem,
    SudoPromptRequest,
};
use omm_engine::{BrewAdoptCaskRequest, BrewInstallRequest, LaunchItemToggleRequest};

use crate::models_software::{
    FfiAppCacheSummary, FfiAppStorageBreakdown, FfiArtifactCategory, FfiAssociatedArtifact,
    FfiBinaryArchitecture, FfiBrewAdoptCaskRequest, FfiBrewInstallRequest, FfiBrewOutdatedEntry,
    FfiCodeSignStatus, FfiConfidenceLevel, FfiCoreHealthInfo, FfiError, FfiGlobalSpaceReport,
    FfiInstallSource, FfiLaunchItemRecord, FfiLaunchItemScope, FfiLaunchItemToggleRequest,
    FfiMasOutdatedEntry, FfiNotarizationStatus, FfiOperationLogEvent, FfiOrphanLeftoverGroup,
    FfiScanProgressEvent, FfiSoftwareItem, FfiSudoPromptRequest,
};

impl From<InstallSource> for FfiInstallSource {
    /// 将领域安装来源枚举转换为 FFI 安装来源枚举。
    fn from(value: InstallSource) -> Self {
        match value {
            InstallSource::AppBundle => Self::AppBundle,
            InstallSource::AppStore => Self::AppStore,
            InstallSource::HomebrewCask => Self::HomebrewCask,
            InstallSource::HomebrewFormula => Self::HomebrewFormula,
            InstallSource::System => Self::System,
            InstallSource::Unknown => Self::Unknown,
        }
    }
}

impl From<BinaryArchitecture> for FfiBinaryArchitecture {
    /// 将领域二进制架构枚举转换为 FFI 架构枚举。
    fn from(value: BinaryArchitecture) -> Self {
        match value {
            BinaryArchitecture::AppleSilicon => Self::AppleSilicon,
            BinaryArchitecture::Intel => Self::Intel,
            BinaryArchitecture::Universal => Self::Universal,
            BinaryArchitecture::ArchIndependent => Self::ArchIndependent,
            BinaryArchitecture::Unknown => Self::Unknown,
        }
    }
}

impl From<CodeSignStatus> for FfiCodeSignStatus {
    /// 将领域静态代码签名状态转换为 FFI 枚举。
    fn from(value: CodeSignStatus) -> Self {
        match value {
            CodeSignStatus::SignedValid => Self::SignedValid,
            CodeSignStatus::AdHoc => Self::AdHoc,
            CodeSignStatus::Unsigned => Self::Unsigned,
            CodeSignStatus::BrokenSignature => Self::BrokenSignature,
            CodeSignStatus::Unknown => Self::Unknown,
        }
    }
}

impl From<NotarizationStatus> for FfiNotarizationStatus {
    /// 将领域公证与系统内置状态转换为 FFI 枚举。
    fn from(value: NotarizationStatus) -> Self {
        match value {
            NotarizationStatus::Notarized => Self::Notarized,
            NotarizationStatus::NotNotarized => Self::NotNotarized,
            NotarizationStatus::SystemBuiltIn => Self::SystemBuiltIn,
            NotarizationStatus::Unknown => Self::Unknown,
        }
    }
}

impl From<ConfidenceLevel> for FfiConfidenceLevel {
    /// 将领域匹配置信度枚举转换为 FFI 置信度枚举。
    fn from(value: ConfidenceLevel) -> Self {
        match value {
            ConfidenceLevel::Exact => Self::Exact,
            ConfidenceLevel::Heuristic => Self::Heuristic,
        }
    }
}

impl From<ArtifactCategory> for FfiArtifactCategory {
    /// 将领域关联产物分类转换为 FFI 产物分类。
    fn from(value: ArtifactCategory) -> Self {
        match value {
            ArtifactCategory::AppBinary => Self::AppBinary,
            ArtifactCategory::Cache => Self::Cache,
            ArtifactCategory::Logs => Self::Logs,
            ArtifactCategory::UserData => Self::UserData,
            ArtifactCategory::Preferences => Self::Preferences,
            ArtifactCategory::Container => Self::Container,
            ArtifactCategory::GroupContainer => Self::GroupContainer,
            ArtifactCategory::LaunchAgent => Self::LaunchAgent,
            ArtifactCategory::PrivilegedHelper => Self::PrivilegedHelper,
            ArtifactCategory::ShipItUpdater => Self::ShipItUpdater,
            ArtifactCategory::HomebrewCache => Self::HomebrewCache,
        }
    }
}

impl From<LaunchItemScope> for FfiLaunchItemScope {
    /// 将领域启动项作用域转换为 FFI 启动项作用域。
    fn from(value: LaunchItemScope) -> Self {
        match value {
            LaunchItemScope::UserAgent => Self::UserAgent,
            LaunchItemScope::GlobalAgent => Self::GlobalAgent,
            LaunchItemScope::GlobalDaemon => Self::GlobalDaemon,
            LaunchItemScope::LoginItem => Self::LoginItem,
        }
    }
}

impl From<FfiLaunchItemScope> for LaunchItemScope {
    /// 将 FFI 启动项作用域还原为领域启动项作用域。
    fn from(value: FfiLaunchItemScope) -> Self {
        match value {
            FfiLaunchItemScope::UserAgent => Self::UserAgent,
            FfiLaunchItemScope::GlobalAgent => Self::GlobalAgent,
            FfiLaunchItemScope::GlobalDaemon => Self::GlobalDaemon,
            FfiLaunchItemScope::LoginItem => Self::LoginItem,
        }
    }
}

impl From<CoreHealthInfo> for FfiCoreHealthInfo {
    /// 将领域引擎健康信息转换为 FFI 健康信息记录。
    fn from(value: CoreHealthInfo) -> Self {
        Self {
            engine_version: value.engine_version,
            rust_target: value.rust_target,
            host_arch: value.host_arch,
            registered_providers: value.registered_providers,
            uptime_ms: value.uptime_ms,
        }
    }
}

impl From<SoftwareItem> for FfiSoftwareItem {
    /// 将领域软件条目转换为 FFI 软件条目记录。
    fn from(value: SoftwareItem) -> Self {
        Self {
            id: value.id,
            name: value.name,
            bundle_id: value.bundle_id,
            version: value.version,
            bundle_version: value.bundle_version,
            source: value.source.into(),
            install_path: value.install_path,
            resolved_path: value.resolved_path,
            architecture: value.architecture.into(),
            disk_bytes: value.disk_bytes,
            is_protected: value.is_protected,
            brew_token: value.brew_token,
            brew_tap: value.brew_tap,
            installed_on_request: value.installed_on_request,
            is_pinned: value.is_pinned,
            mas_app_id: value.mas_app_id,
            sparkle_feed_url: value.sparkle_feed_url,
            sparkle_public_ed_key: value.sparkle_public_ed_key,
            cask_zap_paths: value.cask_zap_paths,
            last_used_epoch: value.last_used_epoch,
            app_group_ids: value.app_group_ids,
            requires_admin_upgrade: value.requires_admin_upgrade,
            code_sign_status: value.code_sign_status.into(),
            signing_team_id: value.signing_team_id,
            notarization_status: value.notarization_status.into(),
            is_legacy_32bit: value.is_legacy_32bit,
        }
    }
}

impl From<AssociatedArtifact> for FfiAssociatedArtifact {
    /// 将领域关联产物记录转换为 FFI 关联产物记录。
    fn from(value: AssociatedArtifact) -> Self {
        Self {
            id: value.id,
            path: value.path,
            display_name: value.display_name,
            size_bytes: value.size_bytes,
            confidence: value.confidence.into(),
            category: value.category.into(),
            reason: value.reason,
            is_protected: value.is_protected,
            requires_admin: value.requires_admin,
            safe_to_clean: value.safe_to_clean,
        }
    }
}

impl From<AppStorageBreakdown> for FfiAppStorageBreakdown {
    /// 将领域应用存储明细转换为 FFI 存储明细记录。
    fn from(value: AppStorageBreakdown) -> Self {
        Self {
            app_id: value.app_id,
            binary_bytes: value.binary_bytes,
            cache_bytes: value.cache_bytes,
            user_data_bytes: value.user_data_bytes,
            other_bytes: value.other_bytes,
            artifacts: value.artifacts.into_iter().map(Into::into).collect(),
            restricted_dir_count: value.restricted_dir_count,
        }
    }
}

impl From<AppCacheSummary> for FfiAppCacheSummary {
    /// 将领域应用缓存汇总转换为 FFI 缓存汇总记录。
    fn from(value: AppCacheSummary) -> Self {
        Self {
            app_id: value.app_id,
            app_name: value.app_name,
            source: value.source.into(),
            install_path: value.install_path,
            is_protected: value.is_protected,
            cache_bytes: value.cache_bytes,
            artifact_count: value.artifact_count,
            categories_summary: value.categories_summary,
            artifacts: value.artifacts.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<OrphanLeftoverGroup> for FfiOrphanLeftoverGroup {
    /// 将领域孤立残留分组转换为 FFI 孤立残留分组记录。
    fn from(value: OrphanLeftoverGroup) -> Self {
        Self {
            id: value.id,
            inferred_name: value.inferred_name,
            bundle_id: value.bundle_id,
            confidence: value.confidence.into(),
            total_bytes: value.total_bytes,
            artifacts: value.artifacts.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<GlobalSpaceReport> for FfiGlobalSpaceReport {
    /// 将领域全局空间报告转换为 FFI 全局空间报告记录。
    fn from(value: GlobalSpaceReport) -> Self {
        Self {
            total_cache_bytes: value.total_cache_bytes,
            total_orphan_bytes: value.total_orphan_bytes,
            total_quick_clean_bytes: value.total_quick_clean_bytes,
            app_cache_summaries: value
                .app_cache_summaries
                .into_iter()
                .map(Into::into)
                .collect(),
            orphan_groups: value.orphan_groups.into_iter().map(Into::into).collect(),
            quick_clean_items: value
                .quick_clean_items
                .into_iter()
                .map(Into::into)
                .collect(),
            restricted_dir_count: value.restricted_dir_count,
        }
    }
}

impl From<BrewOutdatedEntry> for FfiBrewOutdatedEntry {
    /// 将领域 Homebrew 更新条目转换为 FFI 更新条目记录。
    fn from(value: BrewOutdatedEntry) -> Self {
        Self {
            token: value.token,
            is_cask: value.is_cask,
            installed_versions: value.installed_versions,
            current_version: value.current_version,
            pinned: value.pinned,
            installed_on_request: value.installed_on_request,
        }
    }
}

impl From<MasOutdatedEntry> for FfiMasOutdatedEntry {
    /// 将领域 App Store 更新条目转换为 FFI 更新条目记录。
    fn from(value: MasOutdatedEntry) -> Self {
        Self {
            app_id: value.app_id,
            name: value.name,
            installed_version: value.installed_version,
            latest_version: value.latest_version,
        }
    }
}

impl From<LaunchItemRecord> for FfiLaunchItemRecord {
    /// 将领域启动项记录转换为 FFI 启动项记录。
    fn from(value: LaunchItemRecord) -> Self {
        Self {
            id: value.id,
            label: value.label,
            plist_path: value.plist_path,
            scope: value.scope.into(),
            program: value.program,
            run_at_load: value.run_at_load,
            keep_alive: value.keep_alive,
            is_disabled: value.is_disabled,
            is_loaded: value.is_loaded,
            requires_admin: value.requires_admin,
        }
    }
}

impl From<OperationLogEvent> for FfiOperationLogEvent {
    /// 将领域操作日志事件转换为 FFI 操作日志事件。
    fn from(value: OperationLogEvent) -> Self {
        Self {
            operation_id: value.operation_id,
            stream: value.stream,
            line: value.line,
            progress: value.progress,
            is_finished: value.is_finished,
            succeeded: value.succeeded,
        }
    }
}

impl From<ScanProgressEvent> for FfiScanProgressEvent {
    /// 将领域扫描进度事件转换为 FFI 扫描进度事件。
    fn from(value: ScanProgressEvent) -> Self {
        Self {
            stage: value.stage,
            message: value.message,
            completed_steps: value.completed_steps,
            total_steps: value.total_steps,
            discovered_count: value.discovered_count,
        }
    }
}

impl From<SudoPromptRequest> for FfiSudoPromptRequest {
    /// 将领域提权提示请求转换为 FFI 提权提示请求。
    fn from(value: SudoPromptRequest) -> Self {
        Self {
            operation_id: value.operation_id,
            prompt: value.prompt,
            attempt: value.attempt,
        }
    }
}

impl From<FfiLaunchItemToggleRequest> for LaunchItemToggleRequest {
    /// 将 FFI 启动项启停请求转换为引擎启动项启停请求。
    fn from(value: FfiLaunchItemToggleRequest) -> Self {
        Self {
            operation_id: value.operation_id,
            label: value.label,
            plist_path: PathBuf::from(value.plist_path),
            scope: value.scope.into(),
            enabled: value.enabled,
        }
    }
}

impl From<FfiBrewAdoptCaskRequest> for BrewAdoptCaskRequest {
    /// 将 FFI Cask 接管安装请求转换为引擎 Cask 接管安装请求。
    fn from(value: FfiBrewAdoptCaskRequest) -> Self {
        Self {
            operation_id: value.operation_id,
            token: value.token,
            appdir: value.appdir.map(PathBuf::from),
            force_overwrite: value.force_overwrite,
        }
    }
}

impl From<FfiBrewInstallRequest> for BrewInstallRequest {
    /// 将 FFI 软件包安装请求转换为引擎软件包安装请求。
    fn from(value: FfiBrewInstallRequest) -> Self {
        Self {
            operation_id: value.operation_id,
            token: value.token,
            is_cask: value.is_cask,
            appdir: value.appdir.map(PathBuf::from),
        }
    }
}

impl From<DomainError> for FfiError {
    /// 将领域错误映射为跨 FFI 边界的统一错误枚举。
    fn from(value: DomainError) -> Self {
        match value {
            DomainError::ProtectedPath { .. } => Self::ProtectedPath {
                message: value.to_string(),
            },
            DomainError::InvalidArgument(_) => Self::InvalidArgument {
                message: value.to_string(),
            },
            DomainError::Io { .. } | DomainError::ProviderFailure { .. } => Self::OperationFailed {
                message: value.to_string(),
            },
        }
    }
}
