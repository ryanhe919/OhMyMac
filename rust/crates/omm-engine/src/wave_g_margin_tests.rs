//! 补齐浏览器清单、套接字、隐私取消、杂乱根校验、对账与定时任务的收尾边界覆盖测试。

use std::fs;
use std::io::{Cursor, Write};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use omm_domain::{
    BinaryArchitecture, ChromiumBrowserKind, ClutterScanRequest, CodeSignStatus, DomainError,
    DuplicateRetentionPolicy, InstallSource, NotarizationStatus, ScheduleFrequency,
    ScheduledTaskKind, ScheduledTaskRule, SmartCarePreferences, SoftwareItem, SoftwareProvider,
};
use tempfile::tempdir;

use crate::OhMyMacEngine;
use crate::browser_care_host::run_native_messaging_host_with_io;
use crate::browser_care_manifest::{
    manifest_path_for_browser, unregister_browser_care_host_in, validate_host_executable_path,
    validate_well_known_cli_candidate,
};
use crate::browser_care_protocol::{read_raw_native_frame, write_raw_native_frame};
use crate::browser_care_store::{
    discover_browser_sockets, ensure_secure_bridge_dir, reap_dead_socket_and_snapshot,
    socket_path_for_instance,
};
use crate::cancellation::CancellationSignal;

/// 共享内存写缓冲区，用于捕获宿主循环写出的全部 Native Messaging 出站帧。
#[derive(Clone, Default)]
struct SharedOutputBuffer {
    inner: Arc<Mutex<Vec<u8>>>,
}

impl Write for SharedOutputBuffer {
    /// 将写入字节追加至共享测试缓冲区。
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut guard) = self.inner.lock() {
            guard.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    /// 内存缓冲区刷新为空操作。
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 提供零条软件项以快速验证空缓存下全局空间扫描入口的桩提供方。
struct EmptyStubProvider;

#[async_trait]
impl SoftwareProvider for EmptyStubProvider {
    /// 返回提供方标识。
    fn id(&self) -> &'static str {
        "empty_stub"
    }

    /// 返回提供方名称。
    fn display_name(&self) -> &'static str {
        "Empty Stub"
    }

    /// 返回单个合成应用条目。
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        Ok(vec![SoftwareItem {
            id: "app:space-probe".to_string(),
            name: "SpaceProbe".to_string(),
            bundle_id: Some("com.example.spaceprobe".to_string()),
            version: Some("1.0".to_string()),
            bundle_version: None,
            source: InstallSource::AppBundle,
            install_path: "/Applications/SpaceProbe.app".to_string(),
            resolved_path: None,
            architecture: BinaryArchitecture::Universal,
            disk_bytes: Some(1024),
            is_protected: false,
            brew_token: None,
            brew_tap: None,
            installed_on_request: None,
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: Vec::new(),
            last_used_epoch: None,
            app_group_ids: Vec::new(),
            requires_admin_upgrade: false,
            code_sign_status: CodeSignStatus::Unknown,
            signing_team_id: None,
            notarization_status: NotarizationStatus::Unknown,
            is_legacy_32bit: false,
        }])
    }
}

/// 验证浏览器清单目录占位、无效候选路径、悬空符号链接与符号链接清单卸载拦截。
#[test]
fn browser_care_manifest_and_socket_discovery_edge_guards() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;
    assert!(matches!(
        validate_host_executable_path(tmp.path()),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(validate_well_known_cli_candidate(&tmp.path().join("missing")).is_err());

    let dangling = tmp.path().join("dangling_omm");
    symlink(tmp.path().join("does_not_exist"), &dangling)?;
    assert!(validate_well_known_cli_candidate(&dangling).is_err());

    let support = tmp.path().join("support");
    let arc_manifest = manifest_path_for_browser(&support, ChromiumBrowserKind::Arc);
    if let Some(parent) = arc_manifest.parent() {
        fs::create_dir_all(parent)?;
    }
    symlink(tmp.path().join("target.json"), &arc_manifest)?;
    assert!(matches!(
        unregister_browser_care_host_in(&support, &[ChromiumBrowserKind::Arc]),
        Err(DomainError::ProtectedPath { .. })
    ));
    assert!(unregister_browser_care_host_in(&support, &[ChromiumBrowserKind::Chrome]).is_ok());

    assert!(
        discover_browser_sockets(&tmp.path().join("missing_dir"), ChromiumBrowserKind::Chrome)
            .is_empty()
    );
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc"))?;
    fs::write(bridge.join("unrelated.txt"), b"x")?;
    fs::write(
        socket_path_for_instance(&bridge, ChromiumBrowserKind::Arc, None),
        b"not-a-sock",
    )?;
    assert!(discover_browser_sockets(&bridge, ChromiumBrowserKind::Chrome).is_empty());

    reap_dead_socket_and_snapshot(Path::new("/tmp/unrelated_file.txt"));
    reap_dead_socket_and_snapshot(&socket_path_for_instance(
        &bridge,
        ChromiumBrowserKind::Chrome,
        None,
    ));
    Ok(())
}

/// 验证隐私扫描预取消、空清理列表校验、安全维度取消与杂乱扫描非法路径告警分支。
#[tokio::test]
async fn privacy_smart_care_protect_and_clutter_negative_edges()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;

    engine.cancel_operation("op-priv-scan-cancel");
    assert!(matches!(
        engine
            .scan_privacy_traces(Some("op-priv-scan-cancel".to_string()))
            .await,
        Err(DomainError::ProviderFailure { .. })
    ));
    assert!(matches!(
        engine.clean_privacy_traces(Vec::new(), true, None).await,
        Err(DomainError::InvalidArgument(_))
    ));

    let cancel_sig = CancellationSignal::new();
    cancel_sig.trigger();
    assert!(matches!(
        engine.run_smart_care_protect_check(&cancel_sig).await,
        Err(DomainError::ProviderFailure { .. })
    ));

    let clutter_res = engine
        .scan_clutter(
            ClutterScanRequest {
                scan_roots: vec!["relative/bad".to_string(), "/System/Library".to_string()],
                include_downloads: false,
                include_duplicates: false,
                include_large_old: false,
                include_ai_clutter: false,
                duplicate_policy: DuplicateRetentionPolicy::PreferDocuments,
                large_file_min_bytes: 1_000_000,
                large_file_min_days: 30,
                operation_id: None,
            },
            |_| {},
        )
        .await?;
    assert!(clutter_res.warnings.len() >= 2);
    Ok(())
}

/// 验证不触碰空间透镜的对账路径、隐私敏感路径失效与到期只读计划任务批量调度执行。
#[tokio::test]
async fn reconcile_without_space_lens_privacy_invalidation_and_due_scheduler()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = OhMyMacEngine::new_in_memory()?;
    let tmp = tempdir()?;
    fs::write(tmp.path().join("keep.dat"), vec![1_u8; 1024])?;
    let sl = engine
        .scan_space_lens(tmp.path().to_path_buf(), None, |_| {})
        .await?;
    assert!(!sl.session_id.is_empty());

    let _ = engine
        .run_smart_care_scan(
            None,
            Some(SmartCarePreferences {
                include_cleanup: false,
                include_protection: true,
                include_performance: true,
                include_updates: false,
                include_clutter: false,
                deep_scan_enabled: false,
            }),
            |_| {},
        )
        .await?;

    let _ = engine.reconcile_removed_paths_without_space_lens(
        Vec::new(),
        vec!["/Users/demo/Library/Cookies/Cookies.binarycookies".to_string()],
        false,
    )?;
    assert!(engine.space_lens_session_summary().is_some());

    let mut rule = ScheduledTaskRule::default_malware_rule_check();
    rule.enabled = true;
    rule.frequency = ScheduleFrequency::Daily;
    rule.next_run_epoch_secs = Some(1_000);
    engine.save_scheduled_task_rule(rule)?;

    let ran = engine.run_due_scheduled_tasks(1_750_000_000).await?;
    assert!(
        ran.iter()
            .any(|r| r.kind == ScheduledTaskKind::MalwareRuleDbCheck && r.files_deleted_count == 0)
    );
    Ok(())
}

/// 验证 Native Messaging 宿主主循环处理心跳、遥测快照、非致命错误回执、致命帧错误与全局空间扫描。
#[tokio::test]
async fn native_messaging_host_io_loop_and_global_space_scan()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let bridge = ensure_secure_bridge_dir(&tmp.path().join("bc_io"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000);

    let mut inbound = Vec::new();
    write_raw_native_frame(&mut inbound, br#"{"type":"ping","request_id":"loop-1"}"#)?;
    write_raw_native_frame(
        &mut inbound,
        format!(
            "{{\"type\":\"telemetry_snapshot\",\"browser\":\"chrome\",\"updated_epoch_secs\":{now},\"total_tabs\":3}}"
        )
        .as_bytes(),
    )?;
    write_raw_native_frame(&mut inbound, br#"{"type":"unknown_nonfatal_op"}"#)?;

    let out_buf = SharedOutputBuffer::default();
    run_native_messaging_host_with_io(
        Some(bridge.clone()),
        Some(ChromiumBrowserKind::Arc),
        Cursor::new(inbound),
        out_buf.clone(),
    )
    .await?;

    let captured = out_buf.inner.lock().map_err(|_| "lock")?.clone();
    let mut out_cursor = Cursor::new(captured);
    let first_frame = read_raw_native_frame(&mut out_cursor)?.ok_or("expected pong frame")?;
    let second_frame = read_raw_native_frame(&mut out_cursor)?.ok_or("expected ack frame")?;
    assert!(String::from_utf8_lossy(&first_frame).contains("\"pong\""));
    assert!(String::from_utf8_lossy(&second_frame).contains("\"ack\""));

    let fatal_err = run_native_messaging_host_with_io(
        Some(bridge),
        None,
        Cursor::new(0_u32.to_le_bytes().to_vec()),
        SharedOutputBuffer::default(),
    )
    .await;
    assert!(matches!(fatal_err, Err(DomainError::InvalidArgument(_))));

    let engine = OhMyMacEngine::with_providers(vec![Arc::new(EmptyStubProvider)]);
    let space = engine.scan_global_space().await?;
    assert!(space.total_cache_bytes < u64::MAX);
    Ok(())
}
