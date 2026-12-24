//! 深度清理核心服务与多分类扫描协同能力的单元测试。

use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use omm_domain::CleanupRiskLevel;

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

/// 验证完整清理服务可扫描自定义目录并遵守主副本与安全守卫约束。
#[tokio::test]
async fn full_service_scans_custom_dirs_and_respects_safety_guard() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs = root.join("Documents");
    let dl = root.join("Downloads");
    fs::create_dir_all(&docs)?;
    fs::create_dir_all(&dl)?;

    let payload = vec![9u8; 4096];
    fs::write(docs.join("spec.pdf"), &payload)?;
    fs::write(dl.join("spec (1).pdf"), &payload)?;
    fs::write(dl.join("MyApp-1.0.0.dmg"), vec![1u8; 4096])?;
    fs::write(dl.join("MyApp-1.2.0.dmg"), vec![2u8; 4096])?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.auto_detect_project_roots = false;
    cfg.project_roots = vec![];
    cfg.scan_directories = vec![
        docs.to_string_lossy().to_string(),
        dl.to_string_lossy().to_string(),
    ];
    cfg.duplicate_min_bytes = 1024;
    cfg.enabled_categories = vec![
        CleanupCategory::DuplicateFiles,
        CleanupCategory::OldInstallers,
    ];

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), cfg.clone());
    let report = service.scan(Some(cfg), |_| {}).await?;

    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == CleanupCategory::DuplicateFiles)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == CleanupCategory::OldInstallers)
    );
    assert!(report.total_reclaimable_bytes > 0);
    assert!(report.safe_reclaimable_bytes > 0);
    Ok(())
}

/// 验证开发者缓存、模型缓存、Xcode、残留应用、大文件及应用缓存各扫描模块协同正常。
#[test]
fn scans_dev_caches_ai_caches_xcode_orphans_and_large_old_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home_buf = fs::canonicalize(tmp.path())?;
    let home = home_buf.as_path();

    let uv_cache = home.join(".cache/uv");
    fs::create_dir_all(&uv_cache)?;
    fs::write(uv_cache.join("wheel.bin"), vec![1u8; 8192])?;

    let derived =
        home.join("Library/Developer/Xcode/DerivedData/MyApp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    fs::create_dir_all(&derived)?;
    fs::write(derived.join("build.dat"), vec![2u8; 8192])?;

    let hf_model = home.join(".cache/huggingface/hub/models--Qwen--Qwen2.5-7B");
    fs::create_dir_all(&hf_model)?;
    fs::write(hf_model.join("model.safetensors"), vec![3u8; 8192])?;

    let orphan = home.join("Library/Application Support/GhostOldApp");
    fs::create_dir_all(&orphan)?;
    fs::write(orphan.join("data.db"), vec![4u8; 8192])?;

    let dl = home.join("Downloads");
    fs::create_dir_all(&dl)?;
    let old_iso = dl.join("ubuntu-old.iso");
    fs::write(&old_iso, vec![5u8; 8192])?;
    let old_time = SystemTime::now() - Duration::from_secs(120 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&old_iso)?
        .set_modified(old_time)?;

    let chrome = home.join("Library/Caches/Google/Chrome");
    fs::create_dir_all(&chrome)?;
    fs::write(chrome.join("cache.bin"), vec![6u8; 8192])?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.large_file_min_bytes = 1024;
    cfg.large_file_inactive_days = 90;

    let dev_items = dev_caches::scan_dev_tool_caches_in(home, &cfg, 0);
    assert!(dev_items.iter().any(|i| i.title.contains("uv")));

    let xcode_items = xcode_apple::scan_xcode_apple_dev_in(home, &cfg, 0);
    assert!(xcode_items.iter().any(|i| i.title.contains("MyApp")));

    let ai_items = ai_caches::scan_ai_models_and_caches_in(home, &cfg, 0);
    let hf_item = ai_items
        .iter()
        .find(|i| i.title == "Qwen/Qwen2.5-7B")
        .ok_or("missing formatted HF model")?;
    assert_eq!(hf_item.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!hf_item.recommended_selected);

    let installed = orphaned_leftovers::InstalledSignatures::default();
    let orphan_items = orphaned_leftovers::scan_orphaned_leftovers_in(
        home,
        &installed,
        &cfg,
        &ActiveUsageSnapshot::default(),
        0,
    );
    assert!(orphan_items.iter().any(|i| i.title == "GhostOldApp"));

    let large_items = large_old_files::scan_large_old_files(&[dl], &cfg);
    assert!(large_items.iter().any(|i| i.title == "ubuntu-old.iso"));

    let sys_items = system_app_caches::scan_system_and_app_caches_in(home, &cfg, 0);
    assert!(sys_items.iter().any(|i| i.title.contains("Chrome")));
    Ok(())
}
