//! 覆盖软件管理、杂乱整理、云盘、深度清理、持久化存储与浏览器管家 FFI 转换契约。

use omm_domain::{
    ActivityModule, ActivityStatus, AppCacheSummary, AppStorageBreakdown, ArtifactCategory,
    AssociatedArtifact, BinaryArchitecture, BrewOutdatedEntry, CategorySummary, CleanupActionKind,
    CleanupCategory, CleanupItem, CleanupRiskLevel, CleanupScanReport, CloudProviderKind,
    CloudProviderSummary, CloudScanReport, CloudStorageItem, ClutterScanReport,
    ClutterVolumeOption, ConfidenceLevel, DownloadClutterItem, DownloadItemKind,
    DownloadSourceKind, DuplicateRetentionPolicy, GlobalSpaceReport, IgnoreMatchKind, IgnoreScope,
    InstallSource, LaunchItemRecord, LaunchItemScope, MasOutdatedEntry, OperationLogEvent,
    OrphanLeftoverGroup, ScanProgressEvent, SudoPromptRequest,
};
use omm_ffi::{
    FfiActivityModule, FfiActivityStatus, FfiAppCacheSummary, FfiAppStorageBreakdown,
    FfiArtifactCategory, FfiAssociatedArtifact, FfiBinaryArchitecture, FfiBrewOutdatedEntry,
    FfiCleanupActionKind, FfiCleanupItem, FfiCleanupRiskLevel, FfiCleanupScanReport,
    FfiCloudProviderKind, FfiCloudProviderSummary, FfiCloudScanReport, FfiCloudStorageItem,
    FfiClutterScanReport, FfiConfidenceLevel, FfiDownloadClutterItem, FfiDownloadItemKind,
    FfiDownloadSourceKind, FfiDuplicateRetentionPolicy, FfiGlobalSpaceReport, FfiIgnoreMatchKind,
    FfiIgnoreScope, FfiInstallSource, FfiLaunchItemRecord, FfiLaunchItemScope, FfiMasOutdatedEntry,
    FfiOperationLogEvent, FfiOrphanLeftoverGroup, FfiScanProgressEvent, FfiSudoPromptRequest,
};

/// 构造用于软件与空间报告转换测试的标准关联产物样本。
fn sample_artifact(category: ArtifactCategory, confidence: ConfidenceLevel) -> AssociatedArtifact {
    AssociatedArtifact {
        id: "art-1".to_string(),
        path: "/Users/demo/Library/Caches/com.demo.app".to_string(),
        display_name: "Demo Cache".to_string(),
        size_bytes: Some(4096),
        confidence,
        category,
        reason: "matched bundle id".to_string(),
        is_protected: false,
        requires_admin: false,
        safe_to_clean: true,
    }
}

/// 验证软件管理来源、架构、产物分类、置信度与启动项作用域的全部枚举转换。
#[test]
fn software_enums_convert_all_variants() {
    for (src, exp) in [
        (InstallSource::AppBundle, FfiInstallSource::AppBundle),
        (InstallSource::AppStore, FfiInstallSource::AppStore),
        (InstallSource::HomebrewCask, FfiInstallSource::HomebrewCask),
        (
            InstallSource::HomebrewFormula,
            FfiInstallSource::HomebrewFormula,
        ),
        (InstallSource::System, FfiInstallSource::System),
        (InstallSource::Unknown, FfiInstallSource::Unknown),
    ] {
        assert_eq!(FfiInstallSource::from(src), exp);
    }
    for (arch, exp) in [
        (
            BinaryArchitecture::AppleSilicon,
            FfiBinaryArchitecture::AppleSilicon,
        ),
        (BinaryArchitecture::Intel, FfiBinaryArchitecture::Intel),
        (
            BinaryArchitecture::Universal,
            FfiBinaryArchitecture::Universal,
        ),
        (
            BinaryArchitecture::ArchIndependent,
            FfiBinaryArchitecture::ArchIndependent,
        ),
        (BinaryArchitecture::Unknown, FfiBinaryArchitecture::Unknown),
    ] {
        assert_eq!(FfiBinaryArchitecture::from(arch), exp);
    }
    for (cat, exp) in [
        (ArtifactCategory::AppBinary, FfiArtifactCategory::AppBinary),
        (ArtifactCategory::Cache, FfiArtifactCategory::Cache),
        (ArtifactCategory::Logs, FfiArtifactCategory::Logs),
        (ArtifactCategory::UserData, FfiArtifactCategory::UserData),
        (
            ArtifactCategory::Preferences,
            FfiArtifactCategory::Preferences,
        ),
        (ArtifactCategory::Container, FfiArtifactCategory::Container),
        (
            ArtifactCategory::GroupContainer,
            FfiArtifactCategory::GroupContainer,
        ),
        (
            ArtifactCategory::LaunchAgent,
            FfiArtifactCategory::LaunchAgent,
        ),
        (
            ArtifactCategory::PrivilegedHelper,
            FfiArtifactCategory::PrivilegedHelper,
        ),
        (
            ArtifactCategory::ShipItUpdater,
            FfiArtifactCategory::ShipItUpdater,
        ),
        (
            ArtifactCategory::HomebrewCache,
            FfiArtifactCategory::HomebrewCache,
        ),
    ] {
        assert_eq!(FfiArtifactCategory::from(cat), exp);
    }
    assert_eq!(
        FfiConfidenceLevel::from(ConfidenceLevel::Exact),
        FfiConfidenceLevel::Exact
    );
    assert_eq!(
        FfiConfidenceLevel::from(ConfidenceLevel::Heuristic),
        FfiConfidenceLevel::Heuristic
    );
    for (scope, exp) in [
        (LaunchItemScope::UserAgent, FfiLaunchItemScope::UserAgent),
        (
            LaunchItemScope::GlobalAgent,
            FfiLaunchItemScope::GlobalAgent,
        ),
        (
            LaunchItemScope::GlobalDaemon,
            FfiLaunchItemScope::GlobalDaemon,
        ),
        (LaunchItemScope::LoginItem, FfiLaunchItemScope::LoginItem),
    ] {
        assert_eq!(FfiLaunchItemScope::from(scope), exp);
    }
}

/// 验证应用存储明细、缓存汇总、孤立残留与全局空间报告的无损映射。
#[test]
fn software_space_reports_convert_losslessly() {
    let artifact = sample_artifact(ArtifactCategory::Cache, ConfidenceLevel::Heuristic);
    let ffi_artifact: FfiAssociatedArtifact = artifact.clone().into();
    assert_eq!(ffi_artifact.id, "art-1");
    assert_eq!(ffi_artifact.confidence, FfiConfidenceLevel::Heuristic);

    let breakdown: FfiAppStorageBreakdown = AppStorageBreakdown {
        app_id: "app:demo".to_string(),
        binary_bytes: 100,
        cache_bytes: 200,
        user_data_bytes: 300,
        other_bytes: 400,
        artifacts: vec![artifact.clone()],
        restricted_dir_count: 1,
    }
    .into();
    assert_eq!(breakdown.artifacts.len(), 1);
    assert_eq!(breakdown.restricted_dir_count, 1);

    let cache_summary = AppCacheSummary {
        app_id: "app:demo".to_string(),
        app_name: "Demo".to_string(),
        source: InstallSource::HomebrewCask,
        install_path: "/Applications/Demo.app".to_string(),
        is_protected: false,
        cache_bytes: 4096,
        artifact_count: 1,
        categories_summary: "Cache".to_string(),
        artifacts: vec![artifact.clone()],
    };
    let ffi_cache: FfiAppCacheSummary = cache_summary.clone().into();
    assert_eq!(ffi_cache.source, FfiInstallSource::HomebrewCask);

    let orphan = OrphanLeftoverGroup {
        id: "orph-1".to_string(),
        inferred_name: "GhostApp".to_string(),
        bundle_id: Some("com.ghost.app".to_string()),
        confidence: ConfidenceLevel::Exact,
        total_bytes: 4096,
        artifacts: vec![artifact.clone()],
    };
    let ffi_orphan: FfiOrphanLeftoverGroup = orphan.clone().into();
    assert_eq!(ffi_orphan.inferred_name, "GhostApp");

    let global: FfiGlobalSpaceReport = GlobalSpaceReport {
        total_cache_bytes: 4096,
        total_orphan_bytes: 4096,
        total_quick_clean_bytes: 1024,
        app_cache_summaries: vec![cache_summary],
        orphan_groups: vec![orphan],
        quick_clean_items: vec![artifact],
        restricted_dir_count: 2,
    }
    .into();
    assert_eq!(global.app_cache_summaries.len(), 1);
    assert_eq!(global.orphan_groups.len(), 1);
    assert_eq!(global.quick_clean_items.len(), 1);
}

/// 验证软件更新条目、启动项记录与操作日志及提权事件结构的无损映射。
#[test]
fn software_updates_launch_and_events_convert_losslessly() {
    let brew: FfiBrewOutdatedEntry = BrewOutdatedEntry {
        token: "ripgrep".to_string(),
        is_cask: false,
        installed_versions: vec!["14.0.0".to_string()],
        current_version: "14.1.0".to_string(),
        pinned: true,
        installed_on_request: true,
    }
    .into();
    assert_eq!(brew.token, "ripgrep");
    assert!(brew.pinned);

    let mas: FfiMasOutdatedEntry = MasOutdatedEntry {
        app_id: 497_799_835,
        name: "Xcode".to_string(),
        installed_version: "15.0".to_string(),
        latest_version: "16.0".to_string(),
    }
    .into();
    assert_eq!(mas.app_id, 497_799_835);

    let launch: FfiLaunchItemRecord = LaunchItemRecord {
        id: "li-1".to_string(),
        label: "com.demo.agent".to_string(),
        plist_path: "/Users/demo/Library/LaunchAgents/com.demo.agent.plist".to_string(),
        scope: LaunchItemScope::UserAgent,
        program: Some("/usr/local/bin/demo".to_string()),
        run_at_load: true,
        keep_alive: false,
        is_disabled: false,
        is_loaded: true,
        requires_admin: false,
    }
    .into();
    assert_eq!(launch.scope, FfiLaunchItemScope::UserAgent);

    let log_evt: FfiOperationLogEvent = OperationLogEvent {
        operation_id: "op-1".to_string(),
        stream: "stdout".to_string(),
        line: "upgrading".to_string(),
        progress: Some(0.5),
        is_finished: false,
        succeeded: None,
    }
    .into();
    assert_eq!(log_evt.progress, Some(0.5));

    let prog_evt: FfiScanProgressEvent = ScanProgressEvent {
        stage: "scan".to_string(),
        message: "scanning".to_string(),
        completed_steps: 1,
        total_steps: 3,
        discovered_count: 10,
    }
    .into();
    assert_eq!(prog_evt.discovered_count, 10);

    let sudo_req: FfiSudoPromptRequest = SudoPromptRequest {
        operation_id: "op-sudo".to_string(),
        prompt: "Password:".to_string(),
        attempt: 1,
    }
    .into();
    assert_eq!(sudo_req.attempt, 1);
}

/// 验证杂乱整理重复策略、下载来源、内容类型与扫描报告的双向和单向转换。
#[test]
fn clutter_conversions_cover_all_variants() {
    for (dom, ffi) in [
        (
            DuplicateRetentionPolicy::NewestModified,
            FfiDuplicateRetentionPolicy::NewestModified,
        ),
        (
            DuplicateRetentionPolicy::OldestCreated,
            FfiDuplicateRetentionPolicy::OldestCreated,
        ),
        (
            DuplicateRetentionPolicy::ShortestPath,
            FfiDuplicateRetentionPolicy::ShortestPath,
        ),
        (
            DuplicateRetentionPolicy::PreferDocuments,
            FfiDuplicateRetentionPolicy::PreferDocuments,
        ),
    ] {
        assert_eq!(FfiDuplicateRetentionPolicy::from(dom), ffi);
        assert_eq!(DuplicateRetentionPolicy::from(ffi), dom);
    }
    for (src, ffi) in [
        (DownloadSourceKind::Safari, FfiDownloadSourceKind::Safari),
        (DownloadSourceKind::Chrome, FfiDownloadSourceKind::Chrome),
        (DownloadSourceKind::Arc, FfiDownloadSourceKind::Arc),
        (DownloadSourceKind::Edge, FfiDownloadSourceKind::Edge),
        (DownloadSourceKind::Firefox, FfiDownloadSourceKind::Firefox),
        (DownloadSourceKind::Slack, FfiDownloadSourceKind::Slack),
        (DownloadSourceKind::WeChat, FfiDownloadSourceKind::WeChat),
        (DownloadSourceKind::Mail, FfiDownloadSourceKind::Mail),
        (DownloadSourceKind::AirDrop, FfiDownloadSourceKind::AirDrop),
        (
            DownloadSourceKind::AppStoreOrInstaller,
            FfiDownloadSourceKind::AppStoreOrInstaller,
        ),
        (
            DownloadSourceKind::DirectOrUnknown,
            FfiDownloadSourceKind::DirectOrUnknown,
        ),
    ] {
        assert_eq!(FfiDownloadSourceKind::from(src), ffi);
    }
    for (kind, ffi) in [
        (DownloadItemKind::Installer, FfiDownloadItemKind::Installer),
        (DownloadItemKind::Archive, FfiDownloadItemKind::Archive),
        (DownloadItemKind::Document, FfiDownloadItemKind::Document),
        (DownloadItemKind::Media, FfiDownloadItemKind::Media),
        (DownloadItemKind::Other, FfiDownloadItemKind::Other),
    ] {
        assert_eq!(FfiDownloadItemKind::from(kind), ffi);
    }
    let dl = DownloadClutterItem {
        id: "dl-1".to_string(),
        title: "App.dmg".to_string(),
        path: "/Users/demo/Downloads/App.dmg".to_string(),
        size_bytes: 12_345,
        source_kind: DownloadSourceKind::Safari,
        source_label: "Safari".to_string(),
        where_from_url: Some("https://example.com/App.dmg".to_string()),
        item_kind: DownloadItemKind::Installer,
        downloaded_epoch_secs: Some(1_700_000_000),
        inactive_days: Some(30),
        is_protected: false,
    };
    let ffi_dl: FfiDownloadClutterItem = dl.clone().into();
    assert_eq!(ffi_dl.source_kind, FfiDownloadSourceKind::Safari);
    let report: FfiClutterScanReport = ClutterScanReport {
        scanned_roots: vec!["/Users/demo/Downloads".to_string()],
        available_volumes: vec![ClutterVolumeOption {
            path: "/".to_string(),
            name: "Macintosh HD".to_string(),
            is_external: false,
            is_removable: false,
            available_bytes: 100,
            total_bytes: 500,
        }],
        downloads: vec![dl],
        duplicates: Vec::new(),
        large_old_files: Vec::new(),
        ai_clutter: Vec::new(),
        total_reclaimable_bytes: 12_345,
        warnings: vec!["w1".to_string()],
        duration_ms: 42,
        scanned_at_epoch_secs: 1_700_000_010,
    }
    .into();
    assert_eq!(report.downloads.len(), 1);
    assert_eq!(report.available_volumes.len(), 1);
}

/// 验证云盘存储提供方枚举、单条文件元数据与扫描报告转换契约。
#[test]
fn cloud_conversions_cover_all_variants() {
    for (prov, ffi) in [
        (
            CloudProviderKind::ICloudDrive,
            FfiCloudProviderKind::ICloudDrive,
        ),
        (
            CloudProviderKind::GoogleDrive,
            FfiCloudProviderKind::GoogleDrive,
        ),
        (CloudProviderKind::OneDrive, FfiCloudProviderKind::OneDrive),
        (CloudProviderKind::Dropbox, FfiCloudProviderKind::Dropbox),
        (CloudProviderKind::Box, FfiCloudProviderKind::Box),
        (
            CloudProviderKind::OtherFileProvider,
            FfiCloudProviderKind::OtherFileProvider,
        ),
    ] {
        assert_eq!(FfiCloudProviderKind::from(prov), ffi);
        assert_eq!(CloudProviderKind::from(ffi), prov);
    }
    let summary = CloudProviderSummary {
        provider: CloudProviderKind::ICloudDrive,
        display_name: "iCloud Drive".to_string(),
        mount_path: "/Users/demo/Library/Mobile Documents".to_string(),
        downloaded_file_count: 5,
        dataless_file_count: 2,
        local_physical_bytes: 10_000,
        cloud_only_logical_bytes: 20_000,
        total_logical_bytes: 30_000,
        supports_safe_eviction: true,
    };
    let item = CloudStorageItem {
        id: "cloud-1".to_string(),
        provider: CloudProviderKind::Dropbox,
        display_name: "report.pdf".to_string(),
        path: "/Users/demo/Dropbox/report.pdf".to_string(),
        relative_path: "report.pdf".to_string(),
        logical_bytes: 4096,
        physical_bytes: 4096,
        is_dataless: false,
        last_accessed_epoch_secs: 1_700_000_000,
        modified_epoch_secs: 1_700_000_000,
        age_days: 15,
        supports_safe_eviction: false,
    };
    let ffi_sum: FfiCloudProviderSummary = summary.clone().into();
    let ffi_item: FfiCloudStorageItem = item.clone().into();
    assert!(ffi_sum.supports_safe_eviction);
    assert_eq!(ffi_item.provider, FfiCloudProviderKind::Dropbox);
    let report: FfiCloudScanReport = CloudScanReport {
        providers: vec![summary],
        items: vec![item],
        total_local_physical_bytes: 10_000,
        total_cloud_only_logical_bytes: 20_000,
        total_downloaded_files: 5,
        total_dataless_files: 2,
        restricted_dir_count: 0,
        warnings: Vec::new(),
        duration_ms: 10,
    }
    .into();
    assert_eq!(report.providers.len(), 1);
    assert_eq!(report.items.len(), 1);
}

/// 验证深度清理动作枚举与风险等级转换契约。
#[test]
fn cleanup_enums_convert_all_variants() {
    for (act, ffi) in [
        (
            CleanupActionKind::MoveToTrash,
            FfiCleanupActionKind::MoveToTrash,
        ),
        (
            CleanupActionKind::DockerImageRemove,
            FfiCleanupActionKind::DockerImageRemove,
        ),
        (
            CleanupActionKind::DockerVolumeRemove,
            FfiCleanupActionKind::DockerVolumeRemove,
        ),
        (
            CleanupActionKind::DockerContainerRemove,
            FfiCleanupActionKind::DockerContainerRemove,
        ),
        (
            CleanupActionKind::DockerBuildCachePrune,
            FfiCleanupActionKind::DockerBuildCachePrune,
        ),
        (
            CleanupActionKind::OllamaModelRemove,
            FfiCleanupActionKind::OllamaModelRemove,
        ),
        (
            CleanupActionKind::XcodeUnavailableSimulatorsPrune,
            FfiCleanupActionKind::XcodeUnavailableSimulatorsPrune,
        ),
        (
            CleanupActionKind::EmptyTrashVolume,
            FfiCleanupActionKind::EmptyTrashVolume,
        ),
        (
            CleanupActionKind::TimeMachineThinSnapshots,
            FfiCleanupActionKind::TimeMachineThinSnapshots,
        ),
        (
            CleanupActionKind::RemoveAppLanguages,
            FfiCleanupActionKind::RemoveAppLanguages,
        ),
        (
            CleanupActionKind::ThinUniversalBinary,
            FfiCleanupActionKind::ThinUniversalBinary,
        ),
        (
            CleanupActionKind::AdvisoryOnly,
            FfiCleanupActionKind::AdvisoryOnly,
        ),
    ] {
        assert_eq!(FfiCleanupActionKind::from(act), ffi);
    }
    for (risk, ffi) in [
        (CleanupRiskLevel::Safe, FfiCleanupRiskLevel::Safe),
        (
            CleanupRiskLevel::ReviewRequired,
            FfiCleanupRiskLevel::ReviewRequired,
        ),
        (CleanupRiskLevel::Protected, FfiCleanupRiskLevel::Protected),
    ] {
        assert_eq!(FfiCleanupRiskLevel::from(risk), ffi);
    }
}

/// 验证深度清理候选条目、汇总与扫描报告记录转换契约。
#[test]
fn cleanup_records_convert_losslessly() {
    let item = CleanupItem {
        id: "clean-1".to_string(),
        category: CleanupCategory::DuplicateFiles,
        subcategory: "dup".to_string(),
        title: "copy.bin".to_string(),
        target_path: "/tmp/copy.bin".to_string(),
        resource_id: String::new(),
        size_bytes: 2048,
        last_modified_epoch_secs: Some(1_700_000_000),
        inactive_days: Some(10),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: "duplicate".to_string(),
        rebuild_hint: None,
        group_id: Some("grp-1".to_string()),
        group_title: Some("Group 1".to_string()),
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec!["note".to_string()],
    };
    let ffi_item: FfiCleanupItem = item.clone().into();
    assert_eq!(ffi_item.risk, FfiCleanupRiskLevel::ReviewRequired);
    let report: FfiCleanupScanReport = CleanupScanReport {
        items: vec![item],
        category_summaries: vec![CategorySummary {
            category: CleanupCategory::DuplicateFiles,
            item_count: 1,
            reclaimable_bytes: 2048,
            protected_count: 0,
            status_note: None,
        }],
        total_reclaimable_bytes: 2048,
        safe_reclaimable_bytes: 0,
        scanned_project_roots: vec!["/tmp".to_string()],
        scanned_directories: vec!["/tmp".to_string()],
        docker_runtime: None,
        docker_available: false,
        warnings: Vec::new(),
        duration_ms: 5,
    }
    .into();
    assert_eq!(report.items.len(), 1);
}

/// 验证持久化活动模块、状态、忽略作用域与匹配方式的双向转换契约。
#[test]
fn storage_conversions_cover_all_variants() {
    for (m, f) in [
        (ActivityModule::SmartCare, FfiActivityModule::SmartCare),
        (ActivityModule::Cleanup, FfiActivityModule::Cleanup),
        (ActivityModule::Protection, FfiActivityModule::Protection),
        (ActivityModule::Performance, FfiActivityModule::Performance),
        (
            ActivityModule::Applications,
            FfiActivityModule::Applications,
        ),
        (ActivityModule::Clutter, FfiActivityModule::Clutter),
        (ActivityModule::SpaceLens, FfiActivityModule::SpaceLens),
        (ActivityModule::Cloud, FfiActivityModule::Cloud),
        (ActivityModule::Email, FfiActivityModule::Email),
        (ActivityModule::System, FfiActivityModule::System),
    ] {
        assert_eq!(FfiActivityModule::from(m), f);
        assert_eq!(ActivityModule::from(f), m);
    }
    for (s, f) in [
        (ActivityStatus::Succeeded, FfiActivityStatus::Succeeded),
        (ActivityStatus::Partial, FfiActivityStatus::Partial),
        (ActivityStatus::Failed, FfiActivityStatus::Failed),
        (ActivityStatus::Cancelled, FfiActivityStatus::Cancelled),
    ] {
        assert_eq!(FfiActivityStatus::from(s), f);
        assert_eq!(ActivityStatus::from(f), s);
    }
    for (s, f) in [
        (IgnoreScope::Global, FfiIgnoreScope::Global),
        (IgnoreScope::Cleanup, FfiIgnoreScope::Cleanup),
        (IgnoreScope::Applications, FfiIgnoreScope::Applications),
        (IgnoreScope::Clutter, FfiIgnoreScope::Clutter),
        (IgnoreScope::Protection, FfiIgnoreScope::Protection),
        (IgnoreScope::Performance, FfiIgnoreScope::Performance),
    ] {
        assert_eq!(FfiIgnoreScope::from(s), f);
        assert_eq!(IgnoreScope::from(f), s);
    }
    assert_eq!(
        FfiIgnoreMatchKind::from(IgnoreMatchKind::ExactId),
        FfiIgnoreMatchKind::ExactId
    );
    assert_eq!(
        IgnoreMatchKind::from(FfiIgnoreMatchKind::ExactId),
        IgnoreMatchKind::ExactId
    );
}
