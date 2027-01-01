//! 验证 FFI 核心句柄接口、路径安全边界、清理配置读取与跨语言请求和错误类型契约。

use std::io;
use std::path::PathBuf;

use omm_domain::{
    BinaryArchitecture, CleanupActionKind, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CodeSignStatus, DomainError, InstallSource, NotarizationStatus, SoftwareItem,
};
use omm_engine::{BrewAdoptCaskRequest, BrewInstallRequest, LaunchItemToggleRequest};
use omm_ffi::{
    FfiActivityModule, FfiActivityStatus, FfiBrewAdoptCaskRequest, FfiBrewInstallRequest,
    FfiCleanupActionKind, FfiCleanupActionRequest, FfiCleanupCategory, FfiCleanupConfig,
    FfiCodeSignStatus, FfiError, FfiIgnoreMatchKind, FfiIgnoreScope, FfiLaunchItemScope,
    FfiLaunchItemToggleRequest, FfiNewActivityEvent, FfiNewIgnoreRule, FfiNotarizationStatus,
    FfiSmartCareDimension, FfiSmartCareDimensionStatus, FfiSmartCarePreferences, FfiSoftwareItem,
    OhMyMacCoreHandle,
};

/// 验证核心引擎句柄健康检查返回完整的版本、目标平台与提供方元信息。
#[test]
fn handle_health_reports_runtime_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let health = handle.health();

    assert!(!health.engine_version.is_empty());
    assert_eq!(health.host_arch, std::env::consts::ARCH);
    assert_eq!(
        health.rust_target,
        format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
    );
    assert!(
        health
            .registered_providers
            .iter()
            .any(|p| p == "app_bundle")
    );
    assert!(health.registered_providers.iter().any(|p| p == "homebrew"));

    let later = handle.health();
    assert!(later.uptime_ms >= health.uptime_ms);
    Ok(())
}

/// 验证核心引擎句柄初始缓存为空且清理配置与工具探测接口行为稳定。
#[test]
fn handle_initial_cache_and_cleanup_config_are_valid() -> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    assert!(handle.cached_software().is_empty());
    assert!(handle.cached_cleanup_report().is_none());

    let cfg = handle.cleanup_config();
    assert!(cfg.stale_project_days > 0);
    assert!(cfg.duplicate_min_bytes > 0);
    assert!(cfg.large_file_min_bytes > 0);
    assert!(!cfg.enabled_categories.is_empty());
    assert!(!cfg.enable_binary_slimming);
    assert!(cfg.preserved_languages.is_empty());

    let _brew_installed = handle.is_homebrew_installed();
    let _mas_installed = handle.is_mas_installed();
    Ok(())
}

/// 验证核心引擎句柄路径移除校验对合法路径放行并对受保护及空路径返回精确错误。
#[test]
fn handle_validate_removable_path_enforces_safety_boundary()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    for allowed in [
        "/Applications/ExampleTool.app",
        "/Users/example/Library/Caches/com.example.tool",
        "/private/tmp/ohmymac-ffi-safe-probe",
    ] {
        assert!(
            matches!(
                handle.validate_removable_path(allowed.to_string()),
                Ok(true)
            ),
            "expected valid path to pass: {allowed}"
        );
    }

    for blocked in [
        "/",
        "/System/Applications/Safari.app",
        "/Applications/../System/Library",
        "/Users/example/repo/.git/HEAD",
        "relative/path",
    ] {
        match handle.validate_removable_path(blocked.to_string()) {
            Err(FfiError::ProtectedPath { message }) => assert!(!message.is_empty()),
            other => panic!("expected ProtectedPath for {blocked}, got {other:?}"),
        }
    }

    for blank in ["", "   "] {
        match handle.validate_removable_path(blank.to_string()) {
            Err(FfiError::InvalidArgument { message }) => assert!(!message.is_empty()),
            other => panic!("expected InvalidArgument for {blank:?}, got {other:?}"),
        }
    }
    Ok(())
}

/// 验证取消不存在的任务标识时返回未命中状态且不产生副作用。
#[test]
fn handle_cancel_operation_returns_false_for_unknown_operation()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    assert!(!handle.cancel_operation("op-does-not-exist".to_string()));
    assert!(!handle.cancel_operation(String::new()));
    Ok(())
}

/// 验证异步查询未知应用与执行只读或废纸篓类清理动作时返回安全结果。
#[tokio::test]
async fn handle_async_queries_and_safe_cleanup_actions() -> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    assert!(matches!(
        handle
            .inspect_app_storage("unknown:app:id".to_string())
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .inspect_app_launch_items("unknown:app:id".to_string())
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));

    let advisory = handle
        .execute_cleanup_action(FfiCleanupActionRequest {
            item_id: "item-advisory".to_string(),
            action: FfiCleanupActionKind::AdvisoryOnly,
            resource_id: "res-1".to_string(),
            target_path: "/private/tmp/advisory".to_string(),
        })
        .await;
    assert_eq!(advisory.item_id, "item-advisory");
    assert!(!advisory.succeeded);
    assert_eq!(advisory.reclaimed_bytes, 0);
    assert!(!advisory.message.is_empty());

    let trash = handle
        .execute_cleanup_action(FfiCleanupActionRequest {
            item_id: "item-trash".to_string(),
            action: FfiCleanupActionKind::MoveToTrash,
            resource_id: "res-2".to_string(),
            target_path: "/private/tmp/trash-probe".to_string(),
        })
        .await;
    assert_eq!(trash.item_id, "item-trash");
    assert!(!trash.succeeded);
    assert_eq!(trash.reclaimed_bytes, 0);
    Ok(())
}

/// 验证启动项切换、Cask 接管与软件安装请求的类型契约及向引擎层的转换。
#[test]
fn ffi_request_types_preserve_contract_and_convert_to_engine_requests() {
    let scopes = [
        FfiLaunchItemScope::UserAgent,
        FfiLaunchItemScope::GlobalAgent,
        FfiLaunchItemScope::GlobalDaemon,
        FfiLaunchItemScope::LoginItem,
    ];
    for scope in scopes {
        let req = FfiLaunchItemToggleRequest {
            operation_id: "op-launch-1".to_string(),
            label: "com.example.agent".to_string(),
            plist_path: "/Users/example/Library/LaunchAgents/com.example.agent.plist".to_string(),
            scope,
            enabled: false,
        };
        assert_eq!(req, req.clone());
        let engine_req: LaunchItemToggleRequest = req.into();
        assert_eq!(engine_req.operation_id, "op-launch-1");
        assert_eq!(engine_req.label, "com.example.agent");
        assert_eq!(
            engine_req.plist_path,
            PathBuf::from("/Users/example/Library/LaunchAgents/com.example.agent.plist")
        );
        assert!(!engine_req.enabled);
    }

    let adopt = FfiBrewAdoptCaskRequest {
        operation_id: "op-adopt-1".to_string(),
        token: "visual-studio-code".to_string(),
        appdir: Some("/Applications".to_string()),
        force_overwrite: true,
    };
    assert_eq!(adopt, adopt.clone());
    let engine_adopt: BrewAdoptCaskRequest = adopt.into();
    assert_eq!(engine_adopt.operation_id, "op-adopt-1");
    assert_eq!(engine_adopt.token, "visual-studio-code");
    assert_eq!(engine_adopt.appdir, Some(PathBuf::from("/Applications")));
    assert!(engine_adopt.force_overwrite);

    let install = FfiBrewInstallRequest {
        operation_id: "op-install-1".to_string(),
        token: "ripgrep".to_string(),
        is_cask: false,
        appdir: None,
    };
    assert_eq!(install, install.clone());
    let engine_install: BrewInstallRequest = install.into();
    assert_eq!(engine_install.operation_id, "op-install-1");
    assert_eq!(engine_install.token, "ripgrep");
    assert!(!engine_install.is_cask);
    assert!(engine_install.appdir.is_none());
}

/// 验证深度清理配置与动作请求在 FFI 层和领域层之间的完整往返转换契约。
#[test]
fn ffi_cleanup_config_and_action_requests_round_trip() {
    let all_categories = vec![
        FfiCleanupCategory::StaleProjectArtifacts,
        FfiCleanupCategory::DuplicateFiles,
        FfiCleanupCategory::OldInstallers,
        FfiCleanupCategory::DockerSlimming,
        FfiCleanupCategory::DevToolCaches,
        FfiCleanupCategory::XcodeAppleDev,
        FfiCleanupCategory::AiModelsAndCaches,
        FfiCleanupCategory::OrphanedAppLeftovers,
        FfiCleanupCategory::LargeOldFiles,
        FfiCleanupCategory::SystemAndAppCaches,
    ];
    let config = FfiCleanupConfig {
        stale_project_days: 45,
        project_roots: vec!["~/Projects".to_string()],
        auto_detect_project_roots: true,
        scan_directories: vec!["~/Downloads".to_string()],
        duplicate_min_bytes: 5 * 1024 * 1024,
        large_file_min_bytes: 200 * 1024 * 1024,
        large_file_inactive_days: 90,
        docker_unused_days: 30,
        xcode_derived_data_days: 14,
        enabled_categories: all_categories,
        ignored_paths: vec!["~/Projects/keep".to_string()],
        enable_binary_slimming: true,
        preserved_languages: vec!["ja".to_string(), "zh-Hant".to_string()],
    };

    let domain_config: CleanupConfig = config.clone().into();
    assert_eq!(
        domain_config.enabled_categories.len(),
        CleanupCategory::all().len()
    );
    let round_tripped: FfiCleanupConfig = domain_config.into();
    assert_eq!(round_tripped, config);

    let action_pairs = [
        (
            FfiCleanupActionKind::MoveToTrash,
            CleanupActionKind::MoveToTrash,
        ),
        (
            FfiCleanupActionKind::DockerImageRemove,
            CleanupActionKind::DockerImageRemove,
        ),
        (
            FfiCleanupActionKind::DockerVolumeRemove,
            CleanupActionKind::DockerVolumeRemove,
        ),
        (
            FfiCleanupActionKind::DockerContainerRemove,
            CleanupActionKind::DockerContainerRemove,
        ),
        (
            FfiCleanupActionKind::DockerBuildCachePrune,
            CleanupActionKind::DockerBuildCachePrune,
        ),
        (
            FfiCleanupActionKind::OllamaModelRemove,
            CleanupActionKind::OllamaModelRemove,
        ),
        (
            FfiCleanupActionKind::XcodeUnavailableSimulatorsPrune,
            CleanupActionKind::XcodeUnavailableSimulatorsPrune,
        ),
        (
            FfiCleanupActionKind::EmptyTrashVolume,
            CleanupActionKind::EmptyTrashVolume,
        ),
        (
            FfiCleanupActionKind::TimeMachineThinSnapshots,
            CleanupActionKind::TimeMachineThinSnapshots,
        ),
        (
            FfiCleanupActionKind::RemoveAppLanguages,
            CleanupActionKind::RemoveAppLanguages,
        ),
        (
            FfiCleanupActionKind::ThinUniversalBinary,
            CleanupActionKind::ThinUniversalBinary,
        ),
        (
            FfiCleanupActionKind::AdvisoryOnly,
            CleanupActionKind::AdvisoryOnly,
        ),
    ];
    for (ffi_kind, expected_domain_kind) in action_pairs {
        let req = FfiCleanupActionRequest {
            item_id: "id-1".to_string(),
            action: ffi_kind,
            resource_id: "res-1".to_string(),
            target_path: "/private/tmp/x".to_string(),
        };
        let converted: CleanupActionRequest = req.into();
        assert_eq!(converted.action, expected_domain_kind);
    }
}

/// 验证领域错误到 FFI 错误枚举的映射覆盖全部错误分支并保持可读展示文本。
#[test]
fn ffi_error_maps_all_domain_error_variants() {
    let protected: FfiError = DomainError::ProtectedPath {
        path: PathBuf::from("/System"),
        reason: "critical root".to_string(),
    }
    .into();
    match protected {
        FfiError::ProtectedPath { ref message } => {
            assert!(message.contains("/System"));
            assert_eq!(protected.to_string(), *message);
        }
        other => panic!("expected FfiError::ProtectedPath, got {other:?}"),
    }

    let invalid: FfiError = DomainError::InvalidArgument("empty path".to_string()).into();
    match invalid {
        FfiError::InvalidArgument { ref message } => {
            assert!(message.contains("empty path"));
            assert_eq!(invalid.to_string(), *message);
        }
        other => panic!("expected FfiError::InvalidArgument, got {other:?}"),
    }

    let provider_err: FfiError = DomainError::ProviderFailure {
        provider: "homebrew".to_string(),
        message: "timeout".to_string(),
    }
    .into();
    match provider_err {
        FfiError::OperationFailed { ref message } => {
            assert!(message.contains("homebrew"));
            assert_eq!(provider_err.to_string(), *message);
        }
        other => panic!("expected FfiError::OperationFailed, got {other:?}"),
    }

    let io_err: FfiError = DomainError::Io {
        path: PathBuf::from("/private/tmp/missing"),
        source: io::Error::new(io::ErrorKind::NotFound, "missing file"),
    }
    .into();
    match io_err {
        FfiError::OperationFailed { ref message } => {
            assert!(message.contains("missing"));
            assert_eq!(io_err.to_string(), *message);
        }
        other => panic!("expected FfiError::OperationFailed for IO error, got {other:?}"),
    }
}

/// 验证隔离内存核心句柄的持久化活动历史、全局忽略清单与智能养护偏好完整往返契约。
#[test]
fn handle_in_memory_persistence_apis_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    let recorded = handle.record_activity(FfiNewActivityEvent {
        module: FfiActivityModule::Cleanup,
        action: "deep_cleanup".to_string(),
        title: "FFI 单元测试清理".to_string(),
        detail: Some("测试释放 1 MB".to_string()),
        reclaimed_bytes: 1_048_576,
        item_count: 2,
        status: FfiActivityStatus::Succeeded,
    })?;
    assert_eq!(recorded.reclaimed_bytes, 1_048_576);

    let events = handle.list_activities(20, Some(FfiActivityModule::Cleanup))?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, recorded.id);

    let summary = handle.activity_summary()?;
    assert_eq!(summary.total_events, 1);
    assert_eq!(summary.total_reclaimed_bytes, 1_048_576);

    let rule = handle.add_ignore_rule(FfiNewIgnoreRule {
        scope: FfiIgnoreScope::Global,
        match_kind: FfiIgnoreMatchKind::PathPrefix,
        target: "/Users/demo/KeepDir/".to_string(),
        note: Some("重要目录".to_string()),
    })?;
    assert_eq!(rule.target, "/Users/demo/KeepDir");
    assert_eq!(
        handle
            .list_ignore_rules(Some(FfiIgnoreScope::Global))?
            .len(),
        1
    );
    assert!(handle.remove_ignore_rule(rule.id)?);
    assert!(handle.list_ignore_rules(None)?.is_empty());

    let prefs = FfiSmartCarePreferences {
        include_cleanup: true,
        include_protection: false,
        include_performance: true,
        include_updates: true,
        include_clutter: false,
        deep_scan_enabled: true,
    };
    let saved = handle.save_smart_care_preferences(prefs.clone())?;
    assert_eq!(saved, prefs);
    assert_eq!(handle.smart_care_preferences()?, prefs);
    assert!(handle.load_persisted_software_snapshot()?.is_empty());
    assert!(handle.load_persisted_cleanup_report()?.is_none());
    Ok(())
}

/// 验证隔离内存核心句柄的智能养护五维编排扫描、快照持久化读取与健康评分接口契约。
#[tokio::test]
async fn handle_smart_care_scan_and_health_score_round_trip()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    assert!(handle.get_last_smart_care_report()?.is_none());

    let initial_score = handle.get_mac_health_score()?;
    assert!(initial_score.score <= 100);
    assert_eq!(initial_score.factors.len(), 5);

    let prefs = FfiSmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: false,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let report = handle
        .run_smart_care_scan(Some("ffi-sc-op".to_string()), Some(prefs), None)
        .await?;

    assert_eq!(report.cards.len(), 5);
    assert_eq!(report.cards[0].dimension, FfiSmartCareDimension::Clean);
    assert_eq!(report.cards[0].status, FfiSmartCareDimensionStatus::Skipped);
    assert_eq!(report.cards[1].dimension, FfiSmartCareDimension::Protect);
    assert_eq!(report.cards[1].target_section, "protection");
    assert_ne!(
        report.cards[1].status,
        FfiSmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].dimension, FfiSmartCareDimension::SpeedUp);
    assert_ne!(
        report.cards[2].status,
        FfiSmartCareDimensionStatus::PlannedSlot
    );
    assert_eq!(report.cards[2].target_section, "performance");
    assert_eq!(report.cards[3].dimension, FfiSmartCareDimension::Update);
    assert_eq!(report.cards[3].status, FfiSmartCareDimensionStatus::Skipped);
    assert_eq!(report.cards[4].dimension, FfiSmartCareDimension::Declutter);
    assert_eq!(report.cards[4].status, FfiSmartCareDimensionStatus::Skipped);
    assert!(report.health_score.score <= 100);
    assert!(!report.recommendations.is_empty());

    let persisted = handle.get_last_smart_care_report()?;
    assert_eq!(persisted, Some(report.clone()));

    let pruned = handle.prune_smart_care_report(vec!["nonexistent-id".to_string()])?;
    assert!(pruned.is_some());
    assert_eq!(
        pruned.as_ref().map(|item| item.cards.len()),
        Some(report.cards.len())
    );
    Ok(())
}

/// 验证软件静态安全元数据枚举、SoftwareItem 新增字段转换及空缓存安全采集句柄契约。
#[tokio::test]
async fn ffi_software_security_metadata_conversion_and_handle_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let sign_pairs = [
        (CodeSignStatus::SignedValid, FfiCodeSignStatus::SignedValid),
        (CodeSignStatus::AdHoc, FfiCodeSignStatus::AdHoc),
        (CodeSignStatus::Unsigned, FfiCodeSignStatus::Unsigned),
        (
            CodeSignStatus::BrokenSignature,
            FfiCodeSignStatus::BrokenSignature,
        ),
        (CodeSignStatus::Unknown, FfiCodeSignStatus::Unknown),
    ];
    for (domain_status, expected_ffi) in sign_pairs {
        let converted: FfiCodeSignStatus = domain_status.into();
        assert_eq!(converted, expected_ffi);
    }

    let nota_pairs = [
        (
            NotarizationStatus::Notarized,
            FfiNotarizationStatus::Notarized,
        ),
        (
            NotarizationStatus::NotNotarized,
            FfiNotarizationStatus::NotNotarized,
        ),
        (
            NotarizationStatus::SystemBuiltIn,
            FfiNotarizationStatus::SystemBuiltIn,
        ),
        (NotarizationStatus::Unknown, FfiNotarizationStatus::Unknown),
    ];
    for (domain_nota, expected_ffi) in nota_pairs {
        let converted: FfiNotarizationStatus = domain_nota.into();
        assert_eq!(converted, expected_ffi);
    }

    let item = SoftwareItem {
        id: "app:/Applications/LegacyRisk.app".to_string(),
        name: "LegacyRisk".to_string(),
        bundle_id: Some("com.example.legacyrisk".to_string()),
        version: Some("1.0.0".to_string()),
        bundle_version: Some("10".to_string()),
        source: InstallSource::AppBundle,
        install_path: "/Applications/LegacyRisk.app".to_string(),
        resolved_path: None,
        architecture: BinaryArchitecture::Intel,
        disk_bytes: Some(42_000_000),
        is_protected: false,
        brew_token: None,
        brew_tap: None,
        installed_on_request: None,
        is_pinned: false,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: Some(1_700_000_000),
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::BrokenSignature,
        signing_team_id: Some("TEAM998877".to_string()),
        notarization_status: NotarizationStatus::NotNotarized,
        is_legacy_32bit: true,
    };
    let ffi_item: FfiSoftwareItem = item.into();
    assert_eq!(
        ffi_item.code_sign_status,
        FfiCodeSignStatus::BrokenSignature
    );
    assert_eq!(ffi_item.signing_team_id.as_deref(), Some("TEAM998877"));
    assert_eq!(
        ffi_item.notarization_status,
        FfiNotarizationStatus::NotNotarized
    );
    assert!(ffi_item.is_legacy_32bit);

    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let empty_enriched = handle
        .enrich_software_security_metadata(None, Some("ffi-sec-empty".to_string()))
        .await?;
    assert!(empty_enriched.is_empty());
    Ok(())
}
