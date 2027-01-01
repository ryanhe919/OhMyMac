//! 全面覆盖 FFI 核心句柄的对账、清理、守护、恶意软件、包管理校验与持久化边界测试。

use std::fs;
use std::sync::{Arc, Mutex};

use omm_ffi::{
    FfiActivityModule, FfiActivityStatus, FfiBrewAdoptCaskRequest, FfiBrewInstallRequest,
    FfiCleanupCategory, FfiCleanupConfig, FfiError, FfiLaunchItemScope, FfiLaunchItemToggleRequest,
    FfiMalwareScanMode, FfiMalwareScanRequest, FfiNewActivityEvent, FfiOperationLogEvent,
    FfiScanProgressEvent, FfiScheduledTaskKind, FfiSmartCareDimension, FfiSmartCarePreferences,
    FfiSudoPromptRequest, OhMyMacCoreHandle, OperationLogListener, ScanProgressListener,
    SudoAskpassProvider,
};
use tempfile::tempdir_in;

/// 记录 FFI 扫描进度事件的测试监听器。
struct RecordingProgressListener {
    events: Arc<Mutex<Vec<FfiScanProgressEvent>>>,
}

impl ScanProgressListener for RecordingProgressListener {
    /// 捕获单条扫描进度事件写入共享缓冲区。
    fn on_progress(&self, event: FfiScanProgressEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

/// 记录 FFI 操作日志事件的测试监听器。
struct RecordingLogListener {
    events: Arc<Mutex<Vec<FfiOperationLogEvent>>>,
}

impl OperationLogListener for RecordingLogListener {
    /// 捕获单条操作日志事件写入共享缓冲区。
    fn on_log(&self, event: FfiOperationLogEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

/// 始终拒绝提权的测试密码提供方。
struct DecliningAskpassProvider;

impl SudoAskpassProvider for DecliningAskpassProvider {
    /// 模拟用户在提权对话框中点击取消并返回空密码。
    fn request_password(&self, _request: FfiSudoPromptRequest) -> Option<String> {
        None
    }
}

/// 验证指定文件路径初始化 SQLite 句柄的正反例与活动历史清空接口契约。
#[test]
fn handle_db_path_and_clear_activities_contract() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir_in("/tmp")?;
    let db_path = tmp.path().join("isolated-ffi.db");
    let handle = OhMyMacCoreHandle::new_with_db_path(db_path.to_string_lossy().to_string())?;

    handle.record_activity(FfiNewActivityEvent {
        module: FfiActivityModule::SmartCare,
        action: "scan".to_string(),
        title: "智能养护测试".to_string(),
        detail: None,
        reclaimed_bytes: 512,
        item_count: 1,
        status: FfiActivityStatus::Succeeded,
    })?;
    assert_eq!(handle.list_activities(10, None)?.len(), 1);
    let cleared = handle.clear_activities()?;
    assert_eq!(cleared, 1);
    assert!(handle.list_activities(10, None)?.is_empty());

    let bad_dir = tmp.path().to_string_lossy().to_string();
    assert!(matches!(
        OhMyMacCoreHandle::new_with_db_path(bad_dir),
        Err(FfiError::OperationFailed { .. })
    ));
    Ok(())
}

/// 验证深度清理配置保存、忽略路径追加与沙盒目录深度扫描进度回调契约。
#[tokio::test]
async fn handle_cleanup_config_and_sandbox_scan_with_listener()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let dup_a = tmp.path().join("dup_a.bin");
    let dup_b = tmp.path().join("dup_b.bin");
    let payload = vec![b'X'; 4096];
    fs::write(&dup_a, &payload)?;
    fs::write(&dup_b, &payload)?;

    let cfg = FfiCleanupConfig {
        stale_project_days: 30,
        project_roots: vec![],
        auto_detect_project_roots: false,
        scan_directories: vec![tmp.path().to_string_lossy().to_string()],
        duplicate_min_bytes: 1024,
        large_file_min_bytes: 1024 * 1024 * 1024,
        large_file_inactive_days: 365,
        docker_unused_days: 30,
        xcode_derived_data_days: 30,
        enabled_categories: vec![FfiCleanupCategory::DuplicateFiles],
        ignored_paths: vec![],
        enable_binary_slimming: false,
        preserved_languages: vec![],
    };
    let saved = handle.save_cleanup_config(cfg.clone())?;
    assert_eq!(saved.duplicate_min_bytes, 1024);

    let updated =
        handle.add_cleanup_ignored_path(tmp.path().join("keep").to_string_lossy().to_string())?;
    assert!(updated.ignored_paths.iter().any(|p| p.ends_with("/keep")));

    let progress = Arc::new(Mutex::new(Vec::new()));
    let listener = Box::new(RecordingProgressListener {
        events: Arc::clone(&progress),
    });
    let report = handle.scan_deep_cleanup(Some(cfg), Some(listener)).await?;
    assert!(report.items.len() >= 2);
    assert!(handle.cached_cleanup_report().is_some());
    assert!(handle.load_persisted_cleanup_report()?.is_some());
    let captured = progress.lock().map_err(|_| "lock failed")?;
    assert!(!captured.is_empty());
    Ok(())
}

/// 验证跨模块对账与智能养护实时维度及软件更新同步的全部 FFI 契约。
#[tokio::test]
async fn handle_reconcile_and_smart_care_sync_contract() -> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;

    assert!(
        handle
            .reconcile_removed_paths(vec![], vec![], false)?
            .is_none()
    );
    assert!(handle.reconcile_evicted_cloud_paths(vec![])?.is_none());
    assert!(
        handle
            .sync_smart_care_live_dimensions(false, 0)
            .await?
            .is_none()
    );

    let pre_sync = handle
        .sync_smart_care_software_updates(
            42,
            vec!["brew:ripgrep".to_string(), "mas:123".to_string()],
        )
        .await?;
    assert!(pre_sync.is_none());

    let prefs = FfiSmartCarePreferences {
        include_cleanup: false,
        include_protection: true,
        include_performance: true,
        include_updates: true,
        include_clutter: false,
        deep_scan_enabled: false,
    };
    let initial = handle
        .run_smart_care_scan(Some("ffi-reconcile-sc".to_string()), Some(prefs), None)
        .await?;
    assert_eq!(initial.cards.len(), 5);

    let after_removed = handle.reconcile_removed_paths(
        vec!["item-gone".to_string()],
        vec!["/private/tmp/gone-file".to_string()],
        true,
    )?;
    assert!(after_removed.is_some());

    let after_evict = handle.reconcile_evicted_cloud_paths(vec![
        "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/doc.pdf".to_string(),
    ])?;
    assert!(after_evict.is_some());

    let after_live = handle.sync_smart_care_live_dimensions(false, 1).await?;
    assert!(after_live.is_some());

    let after_updates = handle
        .sync_smart_care_software_updates(42, vec!["brew:ripgrep".to_string()])
        .await?;
    let synced = after_updates.ok_or("expected updated smart care report")?;
    let update_card = synced
        .cards
        .iter()
        .find(|c| c.dimension == FfiSmartCareDimension::Update)
        .ok_or("missing update card")?;
    assert_eq!(update_card.issue_count, 1);
    Ok(())
}

/// 验证启动项、TCC 与 defaults 在非法或受保护输入下的安全拦截。
#[tokio::test]
async fn handle_launch_tcc_and_defaults_negative_guards() -> Result<(), Box<dyn std::error::Error>>
{
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let logs = Arc::new(Mutex::new(Vec::new()));

    let launch_err = handle
        .set_launch_item_enabled(
            FfiLaunchItemToggleRequest {
                operation_id: "op-bad-launch".to_string(),
                label: "bad label with space".to_string(),
                plist_path: "/tmp/not-allowed.plist".to_string(),
                scope: FfiLaunchItemScope::UserAgent,
                enabled: false,
            },
            Some(Box::new(RecordingLogListener {
                events: Arc::clone(&logs),
            })),
            Some(Box::new(DecliningAskpassProvider)),
        )
        .await;
    assert!(matches!(launch_err, Err(FfiError::InvalidArgument { .. })));

    assert!(matches!(
        handle
            .reset_app_tcc_permission(
                "NotAllowedService".to_string(),
                "com.example.app".to_string()
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .reset_app_tcc_permission("Camera".to_string(), "com.apple.Safari".to_string())
            .await,
        Err(FfiError::ProtectedPath { .. })
    ));
    assert!(matches!(
        handle
            .clear_app_defaults_cache("invalid bundle id".to_string())
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .clear_app_defaults_cache("com.apple.finder".to_string())
            .await,
        Err(FfiError::ProtectedPath { .. })
    ));
    Ok(())
}

/// 验证 Homebrew、MAS 与 PKG 安装器在非法参数下的安全校验边界。
#[tokio::test]
async fn handle_package_and_installer_negative_guards() -> Result<(), Box<dyn std::error::Error>> {
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let logs = Arc::new(Mutex::new(Vec::new()));

    assert!(matches!(
        handle
            .run_brew_pin("bad;token".to_string(), false, true)
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .run_brew_cleanup_tokens(
                "op-clean".to_string(),
                vec!["bad;token".to_string()],
                Some(Box::new(RecordingLogListener {
                    events: Arc::clone(&logs),
                })),
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .run_mas_upgrade(
                "op-mas-empty".to_string(),
                vec![],
                Some(Box::new(RecordingLogListener {
                    events: Arc::clone(&logs),
                })),
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .run_brew_upgrade(
                "op-brew-up".to_string(),
                vec!["bad;token".to_string()],
                false,
                Some(Box::new(RecordingLogListener {
                    events: Arc::clone(&logs),
                })),
                Some(Box::new(DecliningAskpassProvider)),
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .run_brew_adopt_cask(
                FfiBrewAdoptCaskRequest {
                    operation_id: "op-adopt".to_string(),
                    token: "bad;token".to_string(),
                    appdir: Some("relative/apps".to_string()),
                    force_overwrite: false,
                },
                Some(Box::new(RecordingLogListener {
                    events: Arc::clone(&logs),
                })),
                Some(Box::new(DecliningAskpassProvider)),
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .run_brew_install(
                FfiBrewInstallRequest {
                    operation_id: "op-install".to_string(),
                    token: "bad;token".to_string(),
                    is_cask: true,
                    appdir: Some("relative/apps".to_string()),
                },
                Some(Box::new(RecordingLogListener {
                    events: Arc::clone(&logs),
                })),
                Some(Box::new(DecliningAskpassProvider)),
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle
            .run_pkg_installer(
                "op-pkg".to_string(),
                "relative/fake.pkg".to_string(),
                Some(Box::new(RecordingLogListener {
                    events: Arc::clone(&logs),
                })),
                Some(Box::new(DecliningAskpassProvider)),
            )
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    Ok(())
}

/// 验证后台守护废纸篓监听、残留提议、定时任务与恶意软件扫描及规则导入的 FFI 契约。
#[tokio::test]
async fn handle_daemon_malware_and_space_lens_extra_paths() -> Result<(), Box<dyn std::error::Error>>
{
    let handle = OhMyMacCoreHandle::new_in_memory()?;
    let tmp = tempdir_in("/tmp")?;
    let home_dir = tmp.path().join("home");
    let trash_dir = home_dir.join(".Trash");
    let app_bundle = trash_dir.join("GhostDemo.app");
    let contents_dir = app_bundle.join("Contents");
    let cache_dir = home_dir.join("Library/Caches/com.example.ghostdemo");
    fs::create_dir_all(&contents_dir)?;
    fs::create_dir_all(&cache_dir)?;
    fs::write(
        contents_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.ghostdemo</string>
<key>CFBundleName</key><string>GhostDemo</string>
</dict></plist>"#,
    )?;
    fs::write(cache_dir.join("blob.dat"), vec![1_u8; 2048])?;

    let started = handle.start_trash_app_watcher(
        Some(trash_dir.to_string_lossy().to_string()),
        Some(home_dir.to_string_lossy().to_string()),
    )?;
    assert!(started.is_running);
    assert!(handle.get_trash_app_watcher_status()?.is_running);

    let offer = handle.inspect_trashed_app_now(
        app_bundle.to_string_lossy().to_string(),
        Some(home_dir.to_string_lossy().to_string()),
    )?;
    let offer = offer.ok_or("expected trash leftover offer")?;
    assert_eq!(offer.bundle_id.as_deref(), Some("com.example.ghostdemo"));
    assert_eq!(handle.list_trash_app_leftover_offers(true)?.len(), 1);
    assert!(handle.dismiss_trash_app_leftover_offer(offer.id)?);
    assert!(handle.list_trash_app_leftover_offers(true)?.is_empty());
    assert!(!handle.stop_trash_app_watcher()?.is_running);

    let run_res = handle
        .execute_scheduled_task(FfiScheduledTaskKind::MalwareRuleDbCheck, 1_750_000_000)
        .await?;
    assert_eq!(run_res.files_deleted_count, 0);
    assert!(!handle.list_scheduled_task_runs(10)?.is_empty());
    let _due = handle.run_due_scheduled_tasks(1_750_000_000).await?;

    let scan_dir = tmp.path().join("malware_scan");
    fs::create_dir_all(&scan_dir)?;
    fs::write(scan_dir.join("benign.txt"), b"hello world")?;
    let progress = Arc::new(Mutex::new(Vec::new()));
    let mal_report = handle
        .scan_malware(
            FfiMalwareScanRequest {
                mode: FfiMalwareScanMode::Quick,
                custom_paths: vec![scan_dir.to_string_lossy().to_string()],
                include_default_targets: false,
            },
            Some("ffi-mal-op".to_string()),
            Some(Box::new(RecordingProgressListener {
                events: Arc::clone(&progress),
            })),
        )
        .await?;
    assert!(mal_report.threats.is_empty());
    assert!(handle.get_last_malware_scan_report().is_some());
    assert!(matches!(
        handle
            .update_malware_rules_from_url("http://127.0.0.1/rules.json".to_string())
            .await,
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        handle.import_malware_rule_bundle_file(
            tmp.path()
                .join("missing.bundle")
                .to_string_lossy()
                .to_string()
        ),
        Err(FfiError::InvalidArgument { .. } | FfiError::OperationFailed { .. })
    ));

    let sl_progress = Arc::new(Mutex::new(Vec::new()));
    let sl_summary = handle
        .scan_space_lens(
            scan_dir.to_string_lossy().to_string(),
            Some("ffi-sl-op".to_string()),
            Some(Box::new(RecordingProgressListener {
                events: Arc::clone(&sl_progress),
            })),
        )
        .await?;
    assert!(sl_summary.total_files >= 1);
    assert!(handle.space_lens_session_summary().is_some());
    Ok(())
}
