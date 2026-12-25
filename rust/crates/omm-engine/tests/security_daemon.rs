//! 验证定时计划任务严格只读不变量（零删除、逐字节完整保留）与引擎构造零宿主机监听安全约束。

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{CleanupCategory, CleanupConfig, ScheduleFrequency, ScheduledTaskKind};
use omm_engine::OhMyMacEngine;

type TestResult = Result<(), Box<dyn Error>>;

/// 递归采集目录内全部常规文件的相对路径与完整字节内容快照，用于验证前后逐字节无篡改。
fn snapshot_directory_bytes(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, Box<dyn Error>> {
    let mut map = BTreeMap::new();
    collect_files_recursive(root, root, &mut map)?;
    Ok(map)
}

/// 深度遍历目录树将所有常规文件路径与字节快照写入有序映射。
fn collect_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root)?.to_path_buf();
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}

/// 验证 SmartCareSilentScan 与 MalwareRuleDbCheck 定时执行在充满可回收样本的沙盒中绝不删除或修改任何文件。
#[tokio::test]
async fn security_scheduled_tasks_are_strictly_read_only_and_never_delete_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sandbox_root = fs::canonicalize(tmp.path())?;
    let downloads = sandbox_root.join("Downloads");
    fs::create_dir_all(&downloads)?;

    let dup_payload = vec![0xABu8; 64 * 1024];
    fs::write(downloads.join("duplicate_copy_1.bin"), &dup_payload)?;
    fs::write(downloads.join("duplicate_copy_2.bin"), &dup_payload)?;
    fs::write(downloads.join("OldApp-1.0.dmg"), vec![0xCDu8; 16 * 1024])?;
    fs::write(downloads.join("OldApp-2.0.dmg"), vec![0xEFu8; 16 * 1024])?;
    fs::write(
        downloads.join("important_notes.txt"),
        b"must never be touched",
    )?;

    let before_snapshot = snapshot_directory_bytes(&sandbox_root)?;
    assert_eq!(before_snapshot.len(), 5);

    let engine = OhMyMacEngine::new_in_memory()?;
    let sandbox_cleanup_cfg = CleanupConfig {
        stale_project_days: 30,
        project_roots: Vec::new(),
        auto_detect_project_roots: false,
        scan_directories: vec![downloads.to_string_lossy().to_string()],
        duplicate_min_bytes: 1_024,
        large_file_min_bytes: 32 * 1024,
        large_file_inactive_days: 0,
        docker_unused_days: 30,
        xcode_derived_data_days: 14,
        enabled_categories: vec![
            CleanupCategory::DuplicateFiles,
            CleanupCategory::OldInstallers,
            CleanupCategory::LargeOldFiles,
        ],
        ignored_paths: Vec::new(),
        enable_binary_slimming: false,
        preserved_languages: Vec::new(),
    };

    let smart_res = engine
        .execute_scheduled_task_with_cleanup_config(
            ScheduledTaskKind::SmartCareSilentScan,
            1_770_300_000,
            Some(sandbox_cleanup_cfg),
        )
        .await?;
    assert_eq!(smart_res.status, "succeeded");
    assert_eq!(smart_res.files_deleted_count, 0);
    assert!(smart_res.reclaimable_bytes > 0);
    assert!(smart_res.findings_count > 0);

    let after_smart = snapshot_directory_bytes(&sandbox_root)?;
    assert_eq!(before_snapshot, after_smart);

    let rule_res = engine
        .execute_scheduled_task(ScheduledTaskKind::MalwareRuleDbCheck, 1_770_300_100)
        .await?;
    assert_eq!(rule_res.status, "succeeded");
    assert_eq!(rule_res.files_deleted_count, 0);

    let after_rule = snapshot_directory_bytes(&sandbox_root)?;
    assert_eq!(before_snapshot, after_rule);

    let activities = engine.list_activities(20, None)?;
    assert!(activities.iter().all(|a| a.reclaimed_bytes == 0));
    Ok(())
}

/// 验证任何调用方均无法通过规则保存接口关闭 `read_only_enforced` 只读保护开关。
#[test]
fn security_read_only_enforced_cannot_be_disabled() -> TestResult {
    let engine = OhMyMacEngine::new_in_memory()?;
    let rules = engine.list_scheduled_task_rules()?;
    for mut rule in rules {
        rule.enabled = true;
        rule.frequency = ScheduleFrequency::Daily;
        rule.read_only_enforced = false;
        let saved = engine.save_scheduled_task_rule(rule)?;
        assert!(saved.read_only_enforced);
    }

    let reloaded = engine.list_scheduled_task_rules()?;
    assert_eq!(reloaded.len(), 2);
    assert!(reloaded.iter().all(|r| r.read_only_enforced));
    Ok(())
}

/// 验证测试和内存态引擎构造绝不会自动启动废纸篓或宿主机目录监听以遵守无头 CI 安全规范。
#[test]
fn security_engine_constructors_never_auto_start_trash_watcher() -> TestResult {
    let in_mem = OhMyMacEngine::new_in_memory()?;
    assert!(!in_mem.trash_app_watcher_status()?.is_running);

    let custom = OhMyMacEngine::with_providers(Vec::new());
    assert!(!custom.trash_app_watcher_status()?.is_running);
    Ok(())
}
