//! 休眠项目依赖与构建产物的发现、活跃保护评估与清理项生成。

mod activity;
mod rules;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{calculate_path_size_bytes, days_since, is_macos_package_bundle, now_epoch_secs};
use rayon::prelude::*;

use crate::active_guard::ActiveUsageSnapshot;

use activity::compute_project_latest_activity;
use rules::{ArtifactRule, match_artifact_rule, should_skip_descent_dir};

const MAX_SEARCH_DEPTH: usize = 5; // 休眠项目根目录向下搜索的最大目录深度
const DEFAULT_MIN_ARTIFACT_BYTES: u64 = 1_048_576; // 生产扫描时项目产物纳入统计的最小体积阈值

/// 描述已匹配规则的单个候选项目产物及其所属项目根目录。
struct CandidateArtifact {
    project_root: PathBuf,
    artifact_path: PathBuf,
    rule: ArtifactRule,
}

/// 封装项目产物评估阶段所需的配置、保护快照与阈值参数。
struct EvaluateContext<'a> {
    config: &'a CleanupConfig,
    active_guard: &'a ActiveUsageSnapshot,
    min_artifact_bytes: u64,
    now_secs: i64,
    cancel_flag: Option<&'a AtomicBool>,
}

/// 扫描指定项目根目录集合中的休眠项目构建产物与依赖目录。
pub fn scan_stale_projects(
    roots: &[PathBuf],
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> Vec<CleanupItem> {
    scan_stale_projects_with_cancel(roots, config, active_guard, None)
}

/// 支持协作取消标志的休眠项目构建产物与依赖目录扫描入口。
pub fn scan_stale_projects_with_cancel(
    roots: &[PathBuf],
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    cancel_flag: Option<&AtomicBool>,
) -> Vec<CleanupItem> {
    scan_stale_projects_with_threshold_and_cancel(
        roots,
        config,
        active_guard,
        DEFAULT_MIN_ARTIFACT_BYTES,
        now_epoch_secs(),
        cancel_flag,
    )
}

/// 使用自定义最小体积阈值与基准时间扫描休眠项目产物。
pub fn scan_stale_projects_with_threshold(
    roots: &[PathBuf],
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_artifact_bytes: u64,
    now_secs: i64,
) -> Vec<CleanupItem> {
    scan_stale_projects_with_threshold_and_cancel(
        roots,
        config,
        active_guard,
        min_artifact_bytes,
        now_secs,
        None,
    )
}

/// 使用自定义最小体积阈值、基准时间与可选取消标志扫描休眠项目产物。
fn scan_stale_projects_with_threshold_and_cancel(
    roots: &[PathBuf],
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_artifact_bytes: u64,
    now_secs: i64,
    cancel_flag: Option<&AtomicBool>,
) -> Vec<CleanupItem> {
    let mut candidates = Vec::new();
    let mut visited_dirs = HashSet::new();

    for root in roots {
        if is_cancelled(cancel_flag) {
            return Vec::new();
        }
        if !root.is_dir() {
            continue;
        }
        discover_candidates(
            root,
            0,
            config,
            cancel_flag,
            &mut visited_dirs,
            &mut candidates,
        );
    }

    if is_cancelled(cancel_flag) {
        return Vec::new();
    }

    let mut seen_artifacts = HashSet::new();
    candidates.retain(|c| seen_artifacts.insert(c.artifact_path.clone()));

    let ctx = EvaluateContext {
        config,
        active_guard,
        min_artifact_bytes,
        now_secs,
        cancel_flag,
    };
    let mut items: Vec<CleanupItem> = candidates
        .into_par_iter()
        .filter_map(|cand| evaluate_candidate(cand, &ctx))
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

/// 检查可选协作取消标志是否已置位。
fn is_cancelled(cancel_flag: Option<&AtomicBool>) -> bool {
    cancel_flag.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// 递归遍历工作区目录以发现符合规则的项目构建与依赖产物目录。
fn discover_candidates(
    dir: &Path,
    depth: usize,
    config: &CleanupConfig,
    cancel_flag: Option<&AtomicBool>,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<CandidateArtifact>,
) {
    if is_cancelled(cancel_flag)
        || depth > MAX_SEARCH_DEPTH
        || config.is_ignored(&dir.to_string_lossy())
    {
        return;
    }
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(canon) {
        return;
    }

    let Some(entries) = partition_directory_entries(dir) else {
        return;
    };
    let matched_artifact_paths =
        collect_matched_artifacts(dir, &entries.file_names, &entries.child_dirs, config, out);

    for (child_name, child_path) in entries.child_dirs {
        if is_cancelled(cancel_flag) {
            return;
        }
        if matched_artifact_paths.contains(&child_path) || should_skip_descent_dir(&child_name) {
            continue;
        }
        discover_candidates(&child_path, depth + 1, config, cancel_flag, visited, out);
    }
}

/// 单个目录扫描后的普通文件名与子目录分类结果。
struct PartitionedDirectoryEntries {
    file_names: Vec<String>,
    child_dirs: Vec<(String, PathBuf)>,
}

/// 读取单个目录并将非符号链接条目划分为普通文件名列表与有效子目录列表。
fn partition_directory_entries(dir: &Path) -> Option<PartitionedDirectoryEntries> {
    let entries = fs::read_dir(dir).ok()?;
    let mut file_names = Vec::new();
    let mut child_dirs = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if meta.is_file() {
            file_names.push(name.to_string());
        } else if meta.is_dir()
            && name != ".git"
            && name != ".Trash"
            && !is_macos_package_bundle(&path)
        {
            child_dirs.push((name.to_string(), path));
        }
    }

    Some(PartitionedDirectoryEntries {
        file_names,
        child_dirs,
    })
}

/// 匹配当前项目目录下的产物子目录并返回已命中路径集合。
fn collect_matched_artifacts(
    dir: &Path,
    file_names: &[String],
    child_dirs: &[(String, PathBuf)],
    config: &CleanupConfig,
    out: &mut Vec<CandidateArtifact>,
) -> HashSet<PathBuf> {
    let mut matched = HashSet::new();
    for (child_name, child_path) in child_dirs {
        if config.is_ignored(&child_path.to_string_lossy()) {
            continue;
        }
        let Some(rule) = match_artifact_rule(child_name, file_names) else {
            continue;
        };
        if !is_valid_python_venv(&rule, child_path) {
            continue;
        }
        matched.insert(child_path.clone());
        out.push(CandidateArtifact {
            project_root: dir.to_path_buf(),
            artifact_path: child_path.clone(),
            rule,
        });
    }
    matched
}

/// 校验匹配到虚拟环境规则的目录是否确实包含有效的虚拟环境特征文件。
fn is_valid_python_venv(rule: &ArtifactRule, artifact_path: &Path) -> bool {
    if rule.language != "Python" || !matches!(rule.dir_name, ".venv" | "venv") {
        return true;
    }
    artifact_path.join("pyvenv.cfg").exists()
        || artifact_path.join("bin/python").exists()
        || artifact_path.join("bin/python3").exists()
}

/// 评估单个候选产物的项目休眠天数、空间占用及活跃服务保护状态。
fn evaluate_candidate(cand: CandidateArtifact, ctx: &EvaluateContext<'_>) -> Option<CleanupItem> {
    if is_cancelled(ctx.cancel_flag) {
        return None;
    }
    let latest_activity = compute_project_latest_activity(&cand.project_root)?;
    let inactive_days = days_since(latest_activity, ctx.now_secs);
    if inactive_days < ctx.config.stale_project_days {
        return None;
    }

    let size_bytes = calculate_path_size_bytes(&cand.artifact_path);
    if size_bytes < ctx.min_artifact_bytes {
        return None;
    }

    let project_name = cand
        .project_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Project")
        .to_string();
    let artifact_name = cand
        .artifact_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cand.rule.dir_name)
        .to_string();
    let artifact_path_str = cand.artifact_path.to_string_lossy().to_string();
    let project_root_str = cand.project_root.to_string_lossy().to_string();

    let protection = ctx
        .active_guard
        .check_protection(Some(&cand.project_root), &cand.artifact_path);
    let (risk, action, recommended_selected, reason) = classify_candidate_risk(
        &cand.rule,
        &project_name,
        &artifact_name,
        inactive_days,
        ctx.config.stale_project_days,
        protection.as_deref(),
    );

    let mut notes = vec![
        format!("语言/工具：{}", cand.rule.language),
        format!("项目目录：{project_root_str}"),
        format!("源码已休眠：{inactive_days} 天"),
    ];
    if protection.is_none() {
        notes.push("活跃检测：无运行进程、Launchd 服务或容器挂载".to_string());
    }

    Some(CleanupItem {
        id: format!("stale:{artifact_path_str}"),
        category: CleanupCategory::StaleProjectArtifacts,
        subcategory: format!("{} ({artifact_name})", cand.rule.language),
        title: format!("{project_name} / {artifact_name}"),
        target_path: artifact_path_str.clone(),
        resource_id: artifact_path_str,
        size_bytes,
        last_modified_epoch_secs: Some(latest_activity),
        inactive_days: Some(inactive_days),
        risk,
        action,
        recommended_selected,
        reason,
        rebuild_hint: Some(cand.rule.rebuild_hint.to_string()),
        group_id: Some(format!("project:{project_root_str}")),
        group_title: Some(format!(
            "休眠项目 · {project_name}（{inactive_days} 天未开发）"
        )),
        is_group_primary: false,
        project_root: Some(project_root_str),
        protection_reason: protection,
        metadata_notes: notes,
    })
}

/// 根据活跃保护状态与规则默认安全性判定候选产物的风险级别、动作与原因说明。
fn classify_candidate_risk(
    rule: &ArtifactRule,
    project_name: &str,
    artifact_name: &str,
    inactive_days: u32,
    stale_threshold_days: u32,
    protection: Option<&str>,
) -> (CleanupRiskLevel, CleanupActionKind, bool, String) {
    if let Some(prot) = protection {
        return (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            false,
            format!(
                "项目已 {inactive_days} 天未修改，但检测到正在运行或已配置为本地服务，已自动保护：{prot}"
            ),
        );
    }
    if rule.safe_by_default {
        return (
            CleanupRiskLevel::Safe,
            CleanupActionKind::MoveToTrash,
            true,
            format!(
                "项目「{project_name}」已 {inactive_days} 天未修改源码（阈值 {stale_threshold_days} 天），且无运行进程/常驻服务占用"
            ),
        );
    }
    (
        CleanupRiskLevel::ReviewRequired,
        CleanupActionKind::MoveToTrash,
        false,
        format!(
            "项目「{project_name}」已 {inactive_days} 天未修改，请确认 {artifact_name} 目录内无手工文件后再清理"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, SystemTime};

    /// 将指定测试文件的最后修改时间回拨指定天数。
    fn touch_with_age_days(path: &Path, age_days: u64) {
        let target = SystemTime::now() - Duration::from_secs(age_days * 86_400);
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(target).unwrap();
    }

    /// 验证休眠项目扫描能准确区分休眠产物、活跃项目与运行中受保护服务。
    #[test]
    fn detects_stale_python_and_node_artifacts_and_protects_live_service() {
        let tmp = tempfile::tempdir().unwrap();
        let now = now_epoch_secs();

        let py_proj = tmp.path().join("old-ml-script");
        fs::create_dir_all(py_proj.join(".venv/bin")).unwrap();
        fs::write(py_proj.join("pyproject.toml"), "[project]\nname='old'\n").unwrap();
        fs::write(py_proj.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        let mut wheel = fs::File::create(py_proj.join(".venv/lib_blob.bin")).unwrap();
        wheel.write_all(&vec![1u8; 4096]).unwrap();
        touch_with_age_days(&py_proj.join("pyproject.toml"), 60);

        let active_js = tmp.path().join("active-webapp");
        fs::create_dir_all(active_js.join("node_modules/pkg")).unwrap();
        fs::write(active_js.join("package.json"), "{}").unwrap();
        fs::write(
            active_js.join("node_modules/pkg/index.js"),
            "console.log(1)",
        )
        .unwrap();

        let live_svc = tmp.path().join("local-bot-service");
        fs::create_dir_all(live_svc.join(".venv/bin")).unwrap();
        fs::write(live_svc.join("requirements.txt"), "fastapi\n").unwrap();
        fs::write(live_svc.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        fs::write(live_svc.join(".venv/bin/python3"), "bin").unwrap();
        touch_with_age_days(&live_svc.join("requirements.txt"), 90);

        let guard = ActiveUsageSnapshot::from_references(vec![(
            live_svc.join(".venv/bin/python3"),
            "运行中进程 python3 (PID 9999)".into(),
        )]);

        let mut cfg = CleanupConfig::default_macos();
        cfg.stale_project_days = 30;

        let items =
            scan_stale_projects_with_threshold(&[tmp.path().to_path_buf()], &cfg, &guard, 0, now);

        let py_item = items
            .iter()
            .find(|i| i.title.contains("old-ml-script"))
            .expect("stale python detected");
        assert_eq!(py_item.risk, CleanupRiskLevel::Safe);
        assert_eq!(py_item.action, CleanupActionKind::MoveToTrash);
        assert!(py_item.recommended_selected);
        assert!(py_item.inactive_days.unwrap() >= 59);

        assert!(!items.iter().any(|i| i.title.contains("active-webapp")));

        let svc_item = items
            .iter()
            .find(|i| i.title.contains("local-bot-service"))
            .expect("protected service surfaced");
        assert_eq!(svc_item.risk, CleanupRiskLevel::Protected);
        assert_eq!(svc_item.action, CleanupActionKind::AdvisoryOnly);
        assert!(!svc_item.recommended_selected);
        assert!(svc_item.protection_reason.is_some());
    }
}
