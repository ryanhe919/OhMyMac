//! 深度清理模块压力与性能集成测试，验证高容量文件、安装包与休眠项目树的扫描精度与耗时边界。

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use omm_cleanup::DeepCleanupService;
use omm_cleanup::active_guard::ActiveUsageSnapshot;
use omm_cleanup::stale_projects::scan_stale_projects_with_threshold;
use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard,
};
use omm_scanner::now_epoch_secs;

type TestResult = Result<(), Box<dyn Error>>;

const DUPLICATE_GROUP_COUNT: usize = 150; // 重复文件压测分组总数
const COPIES_PER_DUPLICATE_GROUP: usize = 3; // 每个重复文件分组包含的副本份数
const UNIQUE_DECOY_FILE_COUNT: usize = 450; // 与重复组同体积的唯一干扰文件数量
const DUPLICATE_PAYLOAD_BYTES: usize = 4096; // 重复文件压测单个合成文件的字节大小
const DUPLICATE_MAX_SECS: u64 = 5; // 重复文件高容量压测允许的最大耗时秒数

const INSTALLER_APP_COUNT: usize = 30; // 多版本安装包压测覆盖的合成应用数量
const INSTALLER_VERSIONS_PER_APP: usize = 10; // 每个合成应用生成的安装包版本数量
const INSTALLER_MAX_SECS: u64 = 3; // 多版本安装包高容量压测允许的最大耗时秒数

const STALE_PROJECT_COUNT: usize = 25; // 休眠项目压测生成的嵌套工程目录数量
const PROTECTED_PROJECT_COUNT: usize = 2; // 休眠项目压测中模拟运行中受保护的工程数量
const SOURCE_FILES_PER_PROJECT: usize = 10; // 每个合成工程的源码文件数量
const ARTIFACT_FILES_PER_PROJECT: usize = 55; // 每个合成工程的产物文件数量
const STALE_PROJECT_AGE_DAYS: u64 = 60; // 合成休眠工程源码回拨的不活跃天数
const STALE_PROJECTS_MAX_SECS: u64 = 5; // 休眠项目高容量压测允许的最大耗时秒数

/// 根据种子标识生成固定长度的确定性二进制文件内容。
fn build_deterministic_payload(seed: u32, len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    let seed_bytes = seed.to_le_bytes();
    for (idx, byte) in data.iter_mut().enumerate() {
        *byte = seed_bytes[idx % 4].wrapping_add((idx as u8).wrapping_mul(31));
    }
    data
}

/// 将指定文件的最后修改时间回拨指定天数。
fn backdate_file(path: &Path, age_days: u64) -> TestResult {
    let target = SystemTime::now() - Duration::from_secs(age_days * 86_400);
    let file = fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(target)?;
    Ok(())
}

/// 在临时根目录下生成包含重复分组与唯一干扰文件的合成测试语料。
fn populate_duplicate_corpus(root: &Path) -> Result<usize, Box<dyn Error>> {
    let docs_dir = root.join("Documents");
    let downloads_dir = root.join("Downloads");
    let archive_dir = root.join("Archive");
    fs::create_dir_all(&docs_dir)?;
    fs::create_dir_all(&downloads_dir)?;
    fs::create_dir_all(&archive_dir)?;

    let mut total_files = 0usize;
    for group_idx in 0..DUPLICATE_GROUP_COUNT {
        let payload = build_deterministic_payload(group_idx as u32 + 1, DUPLICATE_PAYLOAD_BYTES);
        let bucket = group_idx % 10;
        let sub_docs = docs_dir.join(format!("batch_{bucket:02}"));
        let sub_dl = downloads_dir.join(format!("batch_{bucket:02}"));
        fs::create_dir_all(&sub_docs)?;
        fs::create_dir_all(&sub_dl)?;

        fs::write(
            sub_docs.join(format!("dataset_{group_idx:03}.bin")),
            &payload,
        )?;
        fs::write(
            sub_dl.join(format!("dataset_{group_idx:03} (1).bin")),
            &payload,
        )?;
        fs::write(
            sub_dl.join(format!("dataset_{group_idx:03} copy.bin")),
            &payload,
        )?;
        total_files += COPIES_PER_DUPLICATE_GROUP;
    }

    for decoy_idx in 0..UNIQUE_DECOY_FILE_COUNT {
        let payload = build_deterministic_payload(
            (DUPLICATE_GROUP_COUNT + decoy_idx + 1000) as u32,
            DUPLICATE_PAYLOAD_BYTES,
        );
        let sub_archive = archive_dir.join(format!("shard_{:02}", decoy_idx % 15));
        fs::create_dir_all(&sub_archive)?;
        fs::write(
            sub_archive.join(format!("unique_{decoy_idx:03}.bin")),
            &payload,
        )?;
        total_files += 1;
    }
    Ok(total_files)
}

/// 按分组编号聚合清理项以便执行主副本与数量完整性断言。
fn group_items_by_id(items: &[CleanupItem]) -> Result<HashMap<String, Vec<&CleanupItem>>, String> {
    let mut grouped: HashMap<String, Vec<&CleanupItem>> = HashMap::new();
    for item in items {
        let Some(ref group_id) = item.group_id else {
            return Err(format!("item {} missing group_id", item.id));
        };
        grouped.entry(group_id.clone()).or_default().push(item);
    }
    Ok(grouped)
}

/// 在临时根目录下生成单个合成休眠工程的清单、回拨源码与构建产物目录。
fn create_synthetic_stale_project(
    workspace_dir: &Path,
    project_idx: usize,
) -> Result<(PathBuf, PathBuf, usize), Box<dyn Error>> {
    let project_root = workspace_dir.join(format!("synth_project_{project_idx:02}"));
    let src_dir = project_root.join("src");
    fs::create_dir_all(&src_dir)?;

    let (manifest_name, artifact_name) = match project_idx % 3 {
        0 => ("Cargo.toml", "target"),
        1 => ("package.json", "node_modules"),
        _ => ("pyproject.toml", ".venv"),
    };
    let manifest_path = project_root.join(manifest_name);
    fs::write(&manifest_path, format!("name = 'proj-{project_idx}'\n"))?;
    backdate_file(&manifest_path, STALE_PROJECT_AGE_DAYS)?;
    let mut created_files = 1usize;

    for src_idx in 0..SOURCE_FILES_PER_PROJECT {
        let src_file = src_dir.join(format!("mod_{src_idx:02}.txt"));
        fs::write(&src_file, format!("source {project_idx}:{src_idx}"))?;
        backdate_file(&src_file, STALE_PROJECT_AGE_DAYS)?;
        created_files += 1;
    }

    let artifact_dir = project_root.join(artifact_name);
    let nested_dir = artifact_dir.join("nested_bundle");
    fs::create_dir_all(&nested_dir)?;
    if artifact_name == ".venv" {
        fs::write(artifact_dir.join("pyvenv.cfg"), "home = /usr/bin\n")?;
        created_files += 1;
    }
    for art_idx in 0..ARTIFACT_FILES_PER_PROJECT {
        let art_file = nested_dir.join(format!("artifact_{art_idx:02}.dat"));
        fs::write(&art_file, vec![(art_idx % 251) as u8; 512])?;
        created_files += 1;
    }

    Ok((project_root, artifact_dir, created_files))
}

/// 验证高容量 900 文件与 150 组重复文件场景下真实深度清理服务的扫描精度与性能。
#[tokio::test]
async fn stress_duplicate_files_900_files_150_groups() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let total_files = populate_duplicate_corpus(&root)?;
    assert_eq!(total_files, 900);

    let mut cfg = CleanupConfig::default_macos();
    cfg.auto_detect_project_roots = false;
    cfg.project_roots = vec![];
    cfg.scan_directories = vec![root.to_string_lossy().to_string()];
    cfg.duplicate_min_bytes = 1024;
    cfg.enabled_categories = vec![CleanupCategory::DuplicateFiles];

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), cfg.clone());
    let started = Instant::now();
    let report = service.scan(Some(cfg), |_| {}).await?;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(DUPLICATE_MAX_SECS),
        "duplicate stress scan exceeded {DUPLICATE_MAX_SECS}s: {elapsed:?}"
    );
    assert_eq!(
        report.items.len(),
        DUPLICATE_GROUP_COUNT * COPIES_PER_DUPLICATE_GROUP
    );
    let grouped = group_items_by_id(&report.items)?;
    assert_eq!(grouped.len(), DUPLICATE_GROUP_COUNT);

    for (group_id, members) in grouped {
        assert_eq!(
            members.len(),
            COPIES_PER_DUPLICATE_GROUP,
            "unexpected copy count for {group_id}"
        );
        let primaries = members.iter().filter(|item| item.is_group_primary).count();
        let recommended = members
            .iter()
            .filter(|item| item.recommended_selected)
            .count();
        assert_eq!(primaries, 1, "group {group_id} must keep exactly 1 primary");
        assert_eq!(
            recommended,
            COPIES_PER_DUPLICATE_GROUP - 1,
            "group {group_id} must recommend removing redundant copies"
        );
    }
    assert!(report.total_reclaimable_bytes > 0);
    assert_eq!(
        report.safe_reclaimable_bytes,
        report.total_reclaimable_bytes
    );
    Ok(())
}

/// 验证 300 个跨 30 个应用的多版本安装包全部归组、保留最新版本且耗时低于 3 秒。
#[tokio::test]
async fn stress_old_installers_300_files_30_apps() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mut total_installers = 0usize;

    for app_idx in 0..INSTALLER_APP_COUNT {
        let sub_dir = root.join(format!("vendor_{:02}", app_idx % 6));
        fs::create_dir_all(&sub_dir)?;
        for ver_idx in 0..INSTALLER_VERSIONS_PER_APP {
            let ext = if ver_idx.is_multiple_of(2) {
                "dmg"
            } else {
                "pkg"
            };
            let file_name = format!("SynthBenchApp{app_idx:02}-1.{ver_idx}.0.{ext}");
            let content = build_deterministic_payload((app_idx * 100 + ver_idx) as u32, 1024);
            fs::write(sub_dir.join(file_name), content)?;
            total_installers += 1;
        }
    }
    assert_eq!(total_installers, 300);

    let mut cfg = CleanupConfig::default_macos();
    cfg.auto_detect_project_roots = false;
    cfg.project_roots = vec![];
    cfg.scan_directories = vec![root.to_string_lossy().to_string()];
    cfg.enabled_categories = vec![CleanupCategory::OldInstallers];

    let service = DeepCleanupService::new(Arc::new(MacOsSafetyGuard), cfg.clone());
    let started = Instant::now();
    let report = service.scan(Some(cfg), |_| {}).await?;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(INSTALLER_MAX_SECS),
        "installer stress scan exceeded {INSTALLER_MAX_SECS}s: {elapsed:?}"
    );
    assert_eq!(report.items.len(), total_installers);

    let grouped = group_items_by_id(&report.items)?;
    assert_eq!(grouped.len(), INSTALLER_APP_COUNT);
    let newest_token = format!("1.{}.0", INSTALLER_VERSIONS_PER_APP - 1);

    for (group_id, members) in grouped {
        assert_eq!(
            members.len(),
            INSTALLER_VERSIONS_PER_APP,
            "unexpected installer count for {group_id}"
        );
        let primaries: Vec<&&CleanupItem> = members
            .iter()
            .filter(|item| item.is_group_primary)
            .collect();
        assert_eq!(primaries.len(), 1, "group {group_id} must keep 1 newest");
        assert!(
            primaries[0].title.contains(&newest_token),
            "newest installer must be primary in {group_id}, got {}",
            primaries[0].title
        );
        assert!(!primaries[0].recommended_selected);
        let old_recommended = members
            .iter()
            .filter(|item| !item.is_group_primary && item.recommended_selected)
            .count();
        assert_eq!(old_recommended, INSTALLER_VERSIONS_PER_APP - 1);
    }
    Ok(())
}

/// 验证 25 个嵌套休眠工程目录及超过 1500 个文件的扫描稳定性、保护准确性与耗时边界。
#[test]
fn stress_stale_projects_25_trees_over_1500_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = fs::canonicalize(tmp.path())?;
    let mut total_files = 0usize;
    let mut protected_refs = Vec::new();

    for project_idx in 0..STALE_PROJECT_COUNT {
        let workspace_dir = root.join(format!("workspace_{:02}", project_idx % 5));
        fs::create_dir_all(&workspace_dir)?;
        let (project_root, artifact_dir, files_created) =
            create_synthetic_stale_project(&workspace_dir, project_idx)?;
        total_files += files_created;
        if project_idx < PROTECTED_PROJECT_COUNT {
            protected_refs.push((artifact_dir, format!("运行中守护进程 worker-{project_idx}")));
        } else {
            let _ = project_root;
        }
    }
    assert!(
        total_files >= 1500,
        "expected >= 1500 synthetic files, got {total_files}"
    );

    let mut cfg = CleanupConfig::default_macos();
    cfg.stale_project_days = 30;
    let guard = ActiveUsageSnapshot::from_references(protected_refs);

    let started = Instant::now();
    let items = scan_stale_projects_with_threshold(&[root], &cfg, &guard, 0, now_epoch_secs());
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(STALE_PROJECTS_MAX_SECS),
        "stale projects stress scan exceeded {STALE_PROJECTS_MAX_SECS}s: {elapsed:?}"
    );
    assert_eq!(items.len(), STALE_PROJECT_COUNT);

    let protected_count = items
        .iter()
        .filter(|item| {
            item.risk == CleanupRiskLevel::Protected
                && item.action == CleanupActionKind::AdvisoryOnly
                && !item.recommended_selected
        })
        .count();
    let safe_count = items
        .iter()
        .filter(|item| {
            item.risk == CleanupRiskLevel::Safe
                && item.action == CleanupActionKind::MoveToTrash
                && item.recommended_selected
        })
        .count();
    assert_eq!(protected_count, PROTECTED_PROJECT_COUNT);
    assert_eq!(safe_count, STALE_PROJECT_COUNT - PROTECTED_PROJECT_COUNT);
    Ok(())
}
