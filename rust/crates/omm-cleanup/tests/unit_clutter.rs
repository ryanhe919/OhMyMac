//! 覆盖下载扩展属性解析、四种重复保留策略、大旧文件多维分档、外置卷过滤与 AI 杂乱扩展的集成单元测试。

use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use omm_cleanup::ai_caches::scan_ai_models_and_caches_in;
use omm_cleanup::downloads_clutter::{
    classify_download_item_kind, classify_download_source, parse_quarantine_xattr,
    parse_where_froms_plist, scan_downloads_clutter_in,
};
use omm_cleanup::duplicates::scan_duplicate_files_with_policy;
use omm_cleanup::external_volumes::discover_external_volumes_under;
use omm_cleanup::large_old_files::scan_large_old_files_with_thresholds;
use omm_domain::{
    CleanupConfig, CleanupRiskLevel, ClutterAgeBucket, ClutterSizeBucket, DownloadItemKind,
    DownloadSourceKind, DuplicateRetentionPolicy, MacOsSafetyGuard,
};

type TestResult = Result<(), Box<dyn Error>>;

const BYTES_100_MIB: u64 = 100 * 1_048_576; // 100 MiB 测试体积阈值常量
const BYTES_500_MIB: u64 = 500 * 1_048_576; // 500 MiB 测试体积阈值常量
const BYTES_1_GIB: u64 = 1_073_741_824; // 1 GiB 测试体积阈值常量

/// 验证二进制属性列表 kMDItemWhereFroms 与隔离属性 com.apple.quarantine 完整解析及来源归类。
#[test]
fn unit_where_froms_plist_and_quarantine_parsers_cover_all_sources() -> TestResult {
    let safari_plist = plist::Value::Array(vec![plist::Value::String(
        "https://releases.example.com/tool.dmg".to_string(),
    )]);
    let mut binary_bytes = Vec::new();
    plist::to_writer_binary(&mut binary_bytes, &safari_plist)?;
    let parsed_urls = parse_where_froms_plist(&binary_bytes);
    assert_eq!(parsed_urls, vec!["https://releases.example.com/tool.dmg"]);

    let q_safari = parse_quarantine_xattr("0083;6760a100;Safari;1111-2222")
        .ok_or("failed to parse Safari quarantine")?;
    assert_eq!(q_safari.agent_name.as_deref(), Some("Safari"));
    assert_eq!(
        classify_download_source(q_safari.agent_name.as_deref(), &parsed_urls).0,
        DownloadSourceKind::Safari
    );

    let cases = [
        ("Arc", DownloadSourceKind::Arc),
        ("Microsoft Edge", DownloadSourceKind::Edge),
        ("Firefox", DownloadSourceKind::Firefox),
        ("Slack", DownloadSourceKind::Slack),
        ("微信", DownloadSourceKind::WeChat),
        ("Mail", DownloadSourceKind::Mail),
        ("AirDrop", DownloadSourceKind::AirDrop),
        ("App Store", DownloadSourceKind::AppStoreOrInstaller),
    ];
    for (agent, expected) in cases {
        let (kind, _) = classify_download_source(Some(agent), &[]);
        assert_eq!(kind, expected, "unexpected source kind for agent {agent}");
    }

    assert_eq!(
        classify_download_item_kind(Path::new("App.pkg")),
        DownloadItemKind::Installer
    );
    assert_eq!(
        classify_download_item_kind(Path::new("Backup.tar.gz")),
        DownloadItemKind::Archive
    );
    assert_eq!(
        classify_download_item_kind(Path::new("Spec.docx")),
        DownloadItemKind::Document
    );
    assert_eq!(
        classify_download_item_kind(Path::new("Clip.heic")),
        DownloadItemKind::Media
    );
    assert_eq!(
        classify_download_item_kind(Path::new("Blob.dat")),
        DownloadItemKind::Other
    );
    assert!(parse_where_froms_plist(b"not-a-plist").is_empty());
    assert!(parse_quarantine_xattr("invalid-only-one-part").is_none());
    Ok(())
}

/// 验证全部四种重复文件主副本保留策略均严格选出唯一受保护主副本。
#[test]
fn unit_all_four_duplicate_retention_policies_guarantee_unique_primary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let docs_nested = root.join("Documents/deep/folder");
    let short_dir = root.join("s");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&docs_nested)?;
    fs::create_dir_all(&short_dir)?;
    fs::create_dir_all(&downloads)?;

    let payload = vec![0x99u8; 24_576];
    let short_file = short_dir.join("f.bin");
    let docs_file = docs_nested.join("important.bin");
    let newest_file = downloads.join("fresh.bin");
    fs::write(&short_file, &payload)?;
    fs::write(&docs_file, &payload)?;
    fs::write(&newest_file, &payload)?;

    let now = SystemTime::now();
    fs::OpenOptions::new()
        .write(true)
        .open(&short_file)?
        .set_modified(now - Duration::from_secs(90 * 86_400))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&docs_file)?
        .set_modified(now - Duration::from_secs(30 * 86_400))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&newest_file)?
        .set_modified(now - Duration::from_secs(10))?;

    let mut cfg = CleanupConfig::default_macos();
    cfg.duplicate_min_bytes = 1024;
    let roots = vec![root];

    let checks = [
        (DuplicateRetentionPolicy::NewestModified, "fresh.bin"),
        (DuplicateRetentionPolicy::ShortestPath, "f.bin"),
        (DuplicateRetentionPolicy::PreferDocuments, "important.bin"),
    ];
    for (policy, expected_title) in checks {
        let items = scan_duplicate_files_with_policy(&roots, &cfg, policy);
        assert_eq!(items.len(), 3);
        let primaries: Vec<_> = items.iter().filter(|i| i.is_group_primary).collect();
        assert_eq!(primaries.len(), 1);
        assert_eq!(primaries[0].title, expected_title);
        assert!(!primaries[0].recommended_selected);
        assert_eq!(primaries[0].risk, CleanupRiskLevel::Protected);
        assert_eq!(items.iter().filter(|i| i.recommended_selected).count(), 2);
    }

    let oldest_items =
        scan_duplicate_files_with_policy(&roots, &cfg, DuplicateRetentionPolicy::OldestCreated);
    assert_eq!(oldest_items.len(), 3);
    assert_eq!(
        oldest_items.iter().filter(|i| i.is_group_primary).count(),
        1
    );
    Ok(())
}

/// 验证大旧文件体积分档、未活跃时间分档及多维阈值扫描准确度。
#[test]
fn unit_large_old_file_buckets_and_threshold_scan() -> TestResult {
    assert_eq!(ClutterSizeBucket::Over100MB.min_bytes(), BYTES_100_MIB);
    assert_eq!(ClutterSizeBucket::Over500MB.min_bytes(), BYTES_500_MIB);
    assert_eq!(ClutterSizeBucket::Over1GB.min_bytes(), BYTES_1_GIB);
    assert_eq!(ClutterAgeBucket::Over1Month.min_days(), 30);
    assert_eq!(ClutterAgeBucket::Over6Months.min_days(), 180);
    assert_eq!(ClutterAgeBucket::Over1Year.min_days(), 365);

    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let video = root.join("clip.mp4");
    let audio = root.join("mix.wav");
    let fresh = root.join("fresh.zip");
    fs::write(&video, vec![1u8; 8192])?;
    fs::write(&audio, vec![2u8; 4096])?;
    fs::write(&fresh, vec![3u8; 8192])?;

    let now = SystemTime::now();
    fs::OpenOptions::new()
        .write(true)
        .open(&video)?
        .set_modified(now - Duration::from_secs(400 * 86_400))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&audio)?
        .set_modified(now - Duration::from_secs(45 * 86_400))?;

    let cfg = CleanupConfig::default_macos();
    let over_one_month =
        scan_large_old_files_with_thresholds(std::slice::from_ref(&root), &cfg, 4096, 30);
    assert_eq!(over_one_month.len(), 2);

    let over_one_year = scan_large_old_files_with_thresholds(&[root], &cfg, 4096, 365);
    assert_eq!(over_one_year.len(), 1);
    assert_eq!(over_one_year[0].title, "clip.mp4");
    assert!(over_one_year[0].subcategory.contains("视频"));
    Ok(())
}

/// 验证外置卷列表发现、下载扫描过滤及 LM Studio / MLX / ComfyUI / AI 编程工具缓存识别。
#[test]
fn unit_external_volumes_and_expanded_ai_clutter_detection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;

    let volumes_dir = root.join("Volumes");
    fs::create_dir_all(volumes_dir.join("MediaSSD"))?;
    fs::create_dir_all(volumes_dir.join(".Spotlight-V100"))?;
    fs::create_dir_all(volumes_dir.join("Recovery"))?;
    let discovered = discover_external_volumes_under(&volumes_dir, false);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "MediaSSD");

    let home = root.join("home");
    let lmstudio = home.join(".lmstudio/models/qwen");
    let mlx = home.join(".cache/mlx/llama");
    let comfy_models = home.join("ComfyUI/models/checkpoints");
    let comfy_temp = home.join("ComfyUI/temp");
    let cursor_gpu = home.join("Library/Application Support/Cursor/GPUCache");
    let claude_cache = home.join("Library/Application Support/Claude/Cache");
    let downloads = home.join("Downloads");
    for dir in [
        &lmstudio,
        &mlx,
        &comfy_models,
        &comfy_temp,
        &cursor_gpu,
        &claude_cache,
        &downloads,
    ] {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("blob.bin"), vec![7u8; 8192])?;
    }

    let cfg = CleanupConfig::default_macos();
    let ai_items = scan_ai_models_and_caches_in(&home, &cfg, 1024);

    let lm = ai_items
        .iter()
        .find(|i| i.id == "ai:ext:lmstudio_models")
        .ok_or("missing LM Studio models")?;
    assert_eq!(lm.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!lm.recommended_selected);

    assert!(ai_items.iter().any(|i| i.id == "ai:ext:mlx_dot_cache"));
    let comfy_m = ai_items
        .iter()
        .find(|i| i.id == "ai:ext:comfyui_models")
        .ok_or("missing ComfyUI models")?;
    assert_eq!(comfy_m.risk, CleanupRiskLevel::ReviewRequired);
    assert!(!comfy_m.recommended_selected);

    let comfy_t = ai_items
        .iter()
        .find(|i| i.id == "ai:ext:comfyui_temp")
        .ok_or("missing ComfyUI temp")?;
    assert_eq!(comfy_t.risk, CleanupRiskLevel::Safe);
    assert!(comfy_t.recommended_selected);

    assert!(ai_items.iter().any(|i| i.id == "ai:ext:cursor_gpu_cache"));
    assert!(
        ai_items
            .iter()
            .any(|i| i.id == "ai:ext:claude_desktop_cache")
    );

    let dl_items = scan_downloads_clutter_in(&downloads, &cfg, &MacOsSafetyGuard);
    assert_eq!(dl_items.len(), 1);
    Ok(())
}
