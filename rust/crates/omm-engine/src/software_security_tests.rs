//! 异步应用签名元数据采集、防篡改指纹缓存失效、实时取消回收与旧版快照兼容测试。

use std::fs;
use std::path::Path;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::time::Duration;

use omm_domain::{CodeSignStatus, DomainError, InstallSource, NotarizationStatus, SoftwareItem};
use omm_providers::AppBundleProvider;
use omm_scanner::SoftwareSignatureMetadata;
use omm_storage::SqliteStorage;
use tokio::sync::Notify;

use crate::OhMyMacEngine;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 构造最小可执行 macOS 应用包夹具用于引擎端签名采集与防篡改缓存测试。
fn create_test_app_bundle(app_dir: &Path, name: &str, bundle_id: &str) -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    fs::create_dir_all(app_dir.join("Contents/Resources"))?;
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>{name}</string>\
         <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
         <key>CFBundleName</key><string>{name}</string>\
         <key>CFBundlePackageType</key><string>APPL</string>\
         <key>CFBundleShortVersionString</key><string>1.2.0</string>\
         </dict></plist>"
    );
    fs::write(app_dir.join("Contents/Info.plist"), plist)?;
    let bin = app_dir.join("Contents/MacOS").join(name);
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    let mut perms = fs::metadata(&bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms)?;
    fs::write(app_dir.join("Contents/Resources/data.txt"), b"sealed")?;
    Ok(())
}

/// 验证旧版不包含安全元数据字段的 SQLite 软件快照能无缝反序列化并回填默认值。
#[test]
fn legacy_sqlite_software_snapshot_deserializes_with_default_security_fields() -> TestResult {
    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let legacy_json = r#"[
        {
            "id": "app:/Applications/LegacyApp.app",
            "name": "LegacyApp",
            "bundle_id": "com.example.legacy",
            "version": "1.0.0",
            "bundle_version": "10",
            "source": "app_bundle",
            "install_path": "/Applications/LegacyApp.app",
            "resolved_path": null,
            "architecture": "intel",
            "disk_bytes": 1024000,
            "is_protected": false,
            "brew_token": null,
            "brew_tap": null,
            "installed_on_request": null,
            "is_pinned": false,
            "mas_app_id": null,
            "sparkle_feed_url": null,
            "sparkle_public_ed_key": null,
            "cask_zap_paths": [],
            "last_used_epoch": 1700000000,
            "app_group_ids": [],
            "requires_admin_upgrade": false
        }
    ]"#;
    storage.save_scan_snapshot("software_inventory", legacy_json)?;

    let engine = OhMyMacEngine::with_storage(vec![], Arc::clone(&storage));
    let loaded = engine
        .load_persisted_software_snapshot()?
        .ok_or("expected persisted legacy software snapshot")?;
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].code_sign_status, CodeSignStatus::Unknown);
    assert_eq!(loaded[0].signing_team_id, None);
    assert_eq!(loaded[0].notarization_status, NotarizationStatus::Unknown);
    assert!(!loaded[0].is_legacy_32bit);
    Ok(())
}

/// 验证首次扫描、异步采集、未变动复用以及篡改包内资源或主程序后自动失效缓存重检全链路。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn enrich_security_metadata_invalidates_stale_cache_on_bundle_tampering() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let unsigned_app = root.join("AlphaUnsigned.app");
    create_test_app_bundle(&unsigned_app, "AlphaUnsigned", "com.example.alpha")?;

    let adhoc_app = root.join("BetaAdHoc.app");
    create_test_app_bundle(&adhoc_app, "BetaAdHoc", "com.example.beta")?;
    let sign_out = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--"])
        .arg(&adhoc_app)
        .output()?;
    assert!(sign_out.status.success());

    let storage = Arc::new(SqliteStorage::open_in_memory()?);
    let provider = Arc::new(AppBundleProvider::with_roots(vec![root.clone()]));
    let engine = OhMyMacEngine::with_storage(vec![provider], Arc::clone(&storage));

    let initial = engine.scan_all(|_| {}).await?;
    assert_eq!(initial.len(), 2);
    assert!(
        initial
            .iter()
            .all(|item| item.code_sign_status == CodeSignStatus::Unknown)
    );

    let enriched = engine.enrich_software_security_metadata(None, None).await?;
    let beta = enriched
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc")?;
    assert_eq!(beta.code_sign_status, CodeSignStatus::AdHoc);

    let unchanged_rescan = engine.scan_all(|_| {}).await?;
    let beta_cached = unchanged_rescan
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc after unchanged rescan")?;
    assert_eq!(beta_cached.code_sign_status, CodeSignStatus::AdHoc);

    tokio::time::sleep(Duration::from_millis(20)).await;
    fs::write(adhoc_app.join("Contents/Resources/data.txt"), b"tamper")?;

    let after_tamper_scan = engine.scan_all(|_| {}).await?;
    let beta_invalidated = after_tamper_scan
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc after tamper rescan")?;
    assert_eq!(
        beta_invalidated.code_sign_status,
        CodeSignStatus::Unknown,
        "tampering with sealed resource must invalidate cached signature metadata"
    );

    let re_enriched = engine.enrich_software_security_metadata(None, None).await?;
    let beta_broken = re_enriched
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc after re-enrichment")?;
    assert_eq!(
        beta_broken.code_sign_status,
        CodeSignStatus::BrokenSignature
    );

    tokio::time::sleep(Duration::from_millis(20)).await;
    fs::write(
        adhoc_app.join("Contents/MacOS/BetaAdHoc"),
        "#!/bin/sh\nexit 1\n",
    )?;
    let after_bin_tamper = engine.scan_all(|_| {}).await?;
    let beta_bin_invalidated = after_bin_tamper
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc after binary tamper")?;
    assert_eq!(
        beta_bin_invalidated.code_sign_status,
        CodeSignStatus::Unknown
    );
    Ok(())
}

/// 验证正在运行的安全采集任务被外部取消时立即返回取消错误、不写脏缓存并由守卫注销令牌。
#[tokio::test]
async fn enrich_security_metadata_honors_live_cancellation_and_cleans_up_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = root.join("CancelApp.app");
    create_test_app_bundle(&app, "CancelApp", "com.example.cancel")?;

    let engine = Arc::new(OhMyMacEngine::with_providers(vec![Arc::new(
        AppBundleProvider::with_roots(vec![root]),
    )]));
    let _ = engine.scan_all(|_| {}).await?;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);

    let engine_task = Arc::clone(&engine);
    let op_id = "op-security-live-cancel".to_string();
    let op_id_task = op_id.clone();

    let enrich_handle = tokio::spawn(async move {
        engine_task
            .enrich_software_security_metadata_with(None, Some(op_id_task), move |_path| {
                let entered_inner = Arc::clone(&entered_cb);
                let release_inner = Arc::clone(&release_cb);
                async move {
                    entered_inner.notify_one();
                    release_inner.notified().await;
                    SoftwareSignatureMetadata {
                        code_sign_status: CodeSignStatus::SignedValid,
                        signing_team_id: Some("SHOULDNOTWRITE".to_string()),
                        notarization_status: NotarizationStatus::Notarized,
                    }
                }
            })
            .await
    });

    entered.notified().await;
    assert!(
        engine.cancel_operation(&op_id),
        "live operation must be registered and cancellable"
    );

    let outcome = enrich_handle.await?;
    assert!(matches!(outcome, Err(DomainError::ProviderFailure { .. })));
    assert!(
        !engine.cancel_operation(&op_id),
        "CancellationGuard must remove cancelled operation_id on drop"
    );

    let stored = engine.cached_software();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].code_sign_status, CodeSignStatus::Unknown);

    let formula_only = vec![SoftwareItem {
        id: "brew:formula:ripgrep".to_string(),
        name: "ripgrep".to_string(),
        bundle_id: None,
        version: Some("14.1.1".to_string()),
        bundle_version: None,
        source: InstallSource::HomebrewFormula,
        install_path: "/opt/homebrew/Cellar/ripgrep".to_string(),
        resolved_path: None,
        architecture: omm_domain::BinaryArchitecture::AppleSilicon,
        disk_bytes: Some(1024),
        is_protected: false,
        brew_token: Some("ripgrep".to_string()),
        brew_tap: None,
        installed_on_request: Some(true),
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
    }];
    engine.storage.replace_all(formula_only);
    let skipped = engine.enrich_software_security_metadata(None, None).await?;
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].code_sign_status, CodeSignStatus::Unknown);
    Ok(())
}

/// 验证新一次全量扫描推进代际号后，较早发起的异步安全采集绝不会覆盖较新扫描清单与缓存。
#[tokio::test]
async fn enrich_security_metadata_does_not_overwrite_newer_scan_generation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app_a = root.join("GenAlpha.app");
    create_test_app_bundle(&app_a, "GenAlpha", "com.example.genalpha")?;

    let engine = Arc::new(OhMyMacEngine::with_providers(vec![Arc::new(
        AppBundleProvider::with_roots(vec![root.clone()]),
    )]));
    let _ = engine.scan_all(|_| {}).await?;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);
    let engine_task = Arc::clone(&engine);

    let stale_handle = tokio::spawn(async move {
        engine_task
            .enrich_software_security_metadata_with(None, None, move |_path| {
                let entered_inner = Arc::clone(&entered_cb);
                let release_inner = Arc::clone(&release_cb);
                async move {
                    entered_inner.notify_one();
                    release_inner.notified().await;
                    SoftwareSignatureMetadata {
                        code_sign_status: CodeSignStatus::SignedValid,
                        signing_team_id: Some("STALEGEN".to_string()),
                        notarization_status: NotarizationStatus::Notarized,
                    }
                }
            })
            .await
    });

    entered.notified().await;
    let app_b = root.join("GenBeta.app");
    create_test_app_bundle(&app_b, "GenBeta", "com.example.genbeta")?;
    let newer_scan = engine.scan_all(|_| {}).await?;
    assert_eq!(newer_scan.len(), 2);

    release.notify_one();
    let stale_result = stale_handle.await??;
    assert_eq!(stale_result.len(), 2);

    let stored = engine.cached_software();
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .all(|item| item.code_sign_status == CodeSignStatus::Unknown),
        "stale generation enrichment must not overwrite newer scan inventory"
    );
    Ok(())
}
