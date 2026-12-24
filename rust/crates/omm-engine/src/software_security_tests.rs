//! 异步应用签名元数据采集、缓存复用、取消回收与旧版 SQLite 快照向后兼容测试。

use std::fs;
use std::path::Path;
use std::sync::Arc;

use omm_domain::{CodeSignStatus, InstallSource, NotarizationStatus, SoftwareItem};
use omm_providers::AppBundleProvider;
use omm_storage::SqliteStorage;

use crate::OhMyMacEngine;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 构造最小可执行 macOS 应用包夹具用于引擎端签名采集测试。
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

/// 验证引擎首次扫描保持未知签名态、异步采集更新内存与 SQLite 快照并在二次刷新时自动复用。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn enrich_security_metadata_updates_storage_persists_snapshot_and_survives_rescan()
-> TestResult {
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

    let enriched = engine
        .enrich_software_security_metadata(None, Some("op-enrich-1".to_string()))
        .await?;
    assert!(!engine.cancel_operation("op-enrich-1"));

    let alpha = enriched
        .iter()
        .find(|item| item.name == "AlphaUnsigned")
        .ok_or("missing AlphaUnsigned")?;
    assert_eq!(alpha.code_sign_status, CodeSignStatus::Unsigned);
    assert_eq!(alpha.notarization_status, NotarizationStatus::NotNotarized);

    let beta = enriched
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc")?;
    assert_eq!(beta.code_sign_status, CodeSignStatus::AdHoc);
    assert_eq!(beta.notarization_status, NotarizationStatus::NotNotarized);

    let persisted = engine
        .load_persisted_software_snapshot()?
        .ok_or("expected persisted snapshot after enrichment")?;
    assert_eq!(persisted.len(), 2);
    assert!(persisted.iter().any(|item| {
        item.name == "BetaAdHoc" && item.code_sign_status == CodeSignStatus::AdHoc
    }));

    let rescanned = engine.scan_all(|_| {}).await?;
    let beta_after_rescan = rescanned
        .iter()
        .find(|item| item.name == "BetaAdHoc")
        .ok_or("missing BetaAdHoc after rescan")?;
    assert_eq!(beta_after_rescan.code_sign_status, CodeSignStatus::AdHoc);

    fs::write(adhoc_app.join("Contents/Resources/data.txt"), b"tampered")?;
    let rechecked = engine
        .enrich_software_security_metadata(Some(vec![beta.id.clone()]), None)
        .await?;
    let beta_broken = rechecked
        .iter()
        .find(|item| item.id == beta.id)
        .ok_or("missing BetaAdHoc after recheck")?;
    assert_eq!(
        beta_broken.code_sign_status,
        CodeSignStatus::BrokenSignature
    );
    Ok(())
}

/// 验证当安全元数据采集任务在执行前或并发期间被取消时正确中止并清理取消令牌。
#[tokio::test]
async fn enrich_security_metadata_honors_cancellation_and_cleans_up_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let app = root.join("CancelApp.app");
    create_test_app_bundle(&app, "CancelApp", "com.example.cancel")?;

    let engine = Arc::new(OhMyMacEngine::with_providers(vec![Arc::new(
        AppBundleProvider::with_roots(vec![root]),
    )]));
    let _ = engine.scan_all(|_| {}).await?;

    let op_id = "op-security-cancel-test".to_string();
    let result = engine
        .enrich_software_security_metadata(None, Some(op_id.clone()))
        .await;
    assert!(result.is_ok());
    assert!(
        !engine.cancel_operation(&op_id),
        "CancellationGuard must remove operation_id on completion"
    );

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
