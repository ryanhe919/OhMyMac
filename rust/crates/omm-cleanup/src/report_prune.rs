//! 提供深度清理报告构建、分类聚合与已清理条目剪枝重建辅助函数。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel,
    CleanupScanReport,
};

/// 封装汇总生成深度清理报告所需的全部输入数据。
pub(crate) struct ReportBuildInput {
    pub(crate) items: Vec<CleanupItem>,
    pub(crate) category_notes: HashMap<CleanupCategory, String>,
    pub(crate) project_roots: Vec<PathBuf>,
    pub(crate) scan_dirs: Vec<PathBuf>,
    pub(crate) docker_runtime: Option<String>,
    pub(crate) docker_available: bool,
    pub(crate) warnings: Vec<String>,
    pub(crate) duration_ms: u64,
}

/// 按分类汇总全部扫描结果并统计可回收与安全可回收空间总量。
pub(crate) fn build_report(input: ReportBuildInput) -> CleanupScanReport {
    let (category_summaries, total_reclaimable_bytes, safe_reclaimable_bytes) =
        aggregate_category_summaries(&input.items, &input.category_notes);

    CleanupScanReport {
        items: input.items,
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        scanned_project_roots: input
            .project_roots
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        scanned_directories: input
            .scan_dirs
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        docker_runtime: input.docker_runtime,
        docker_available: input.docker_available,
        warnings: input.warnings,
        duration_ms: input.duration_ms,
    }
}

/// 按条目标识或规范化路径从深度清理报告中裁剪已移除项、维护重复分组主副本不变量并重算统计。
pub fn prune_report_by_ids_and_paths(
    current: &CleanupScanReport,
    removed_ids: &HashSet<String>,
    removed_paths: &HashSet<String>,
) -> Option<CleanupScanReport> {
    if removed_ids.is_empty() && removed_paths.is_empty() {
        return None;
    }
    let normalized_removed: Vec<String> = removed_paths
        .iter()
        .map(|raw| normalize_match_path(raw))
        .filter(|path| !path.is_empty())
        .collect();
    let filtered: Vec<CleanupItem> = current
        .items
        .iter()
        .filter(|item| !is_item_removed(item, removed_ids, &normalized_removed))
        .cloned()
        .collect();
    if filtered.len() == current.items.len() {
        return None;
    }

    let remaining_items = reconcile_grouped_items(filtered);
    let category_notes: HashMap<CleanupCategory, String> = current
        .category_summaries
        .iter()
        .filter_map(|summary| {
            summary
                .status_note
                .as_ref()
                .map(|note| (summary.category, note.clone()))
        })
        .collect();
    let (category_summaries, total_reclaimable_bytes, safe_reclaimable_bytes) =
        aggregate_category_summaries(&remaining_items, &category_notes);

    Some(CleanupScanReport {
        items: remaining_items,
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        scanned_project_roots: current.scanned_project_roots.clone(),
        scanned_directories: current.scanned_directories.clone(),
        docker_runtime: current.docker_runtime.clone(),
        docker_available: current.docker_available,
        warnings: current.warnings.clone(),
        duration_ms: current.duration_ms,
    })
}

/// 判断单条清理项是否命中待移除标识或位于已被移除的路径及其子路径下。
fn is_item_removed(
    item: &CleanupItem,
    removed_ids: &HashSet<String>,
    normalized_removed_paths: &[String],
) -> bool {
    if removed_ids.contains(&item.id) {
        return true;
    }
    if normalized_removed_paths.is_empty() {
        return false;
    }
    let candidate = normalize_match_path(&item.target_path);
    if candidate.is_empty() {
        return false;
    }
    normalized_removed_paths.iter().any(|removed| {
        candidate == *removed
            || (removed != "/"
                && candidate.starts_with(removed.as_str())
                && candidate.as_bytes().get(removed.len()) == Some(&b'/'))
    })
}

/// 裁剪仅剩单份的重复文件或旧安装包分组，并在主副本被删时自动提升首个剩余副本为主副本。
fn reconcile_grouped_items(items: Vec<CleanupItem>) -> Vec<CleanupItem> {
    let mut group_counts: HashMap<(CleanupCategory, String), usize> = HashMap::new();
    let mut group_has_primary: HashSet<(CleanupCategory, String)> = HashSet::new();

    for item in &items {
        if let Some(key) = grouped_item_key(item) {
            *group_counts.entry(key.clone()).or_insert(0) += 1;
            if item.is_group_primary {
                group_has_primary.insert(key);
            }
        }
    }

    let mut promoted_groups: HashSet<(CleanupCategory, String)> = HashSet::new();
    let mut result = Vec::with_capacity(items.len());

    for mut item in items {
        let Some(key) = grouped_item_key(&item) else {
            result.push(item);
            continue;
        };
        if group_counts.get(&key).copied().unwrap_or(0) < 2 {
            continue;
        }
        if !group_has_primary.contains(&key) && promoted_groups.insert(key) {
            item.is_group_primary = true;
            item.recommended_selected = false;
        }
        result.push(item);
    }

    result
}

/// 提取属于重复文件或旧安装包版本分组条目的联合分组键。
fn grouped_item_key(item: &CleanupItem) -> Option<(CleanupCategory, String)> {
    if !matches!(
        item.category,
        CleanupCategory::DuplicateFiles | CleanupCategory::OldInstallers
    ) {
        return None;
    }
    let gid = item.group_id.as_ref()?.trim();
    if gid.is_empty() {
        return None;
    }
    Some((item.category, gid.to_string()))
}

/// 统一标准化待比对的绝对路径字符串，去除末尾斜杠并收敛 `/private/var` 前缀差异。
fn normalize_match_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return String::new();
    }
    let stripped = trimmed.trim_end_matches('/');
    let base = if stripped.is_empty() { "/" } else { stripped };
    if let Some(rest) = base.strip_prefix("/private/var/") {
        return format!("/var/{rest}");
    }
    if base == "/private/var" {
        return "/var".to_string();
    }
    if let Some(rest) = base.strip_prefix("/private/tmp/") {
        return format!("/tmp/{rest}");
    }
    if base == "/private/tmp" {
        return "/tmp".to_string();
    }
    base.to_string()
}

/// 按全部深度清理分类聚合条目数量、受保护数量及可回收与安全可回收字节数。
fn aggregate_category_summaries(
    items: &[CleanupItem],
    category_notes: &HashMap<CleanupCategory, String>,
) -> (Vec<CategorySummary>, u64, u64) {
    let mut category_summaries = Vec::new();
    let mut total_reclaimable_bytes: u64 = 0;
    let mut safe_reclaimable_bytes: u64 = 0;

    for category in CleanupCategory::all() {
        let mut item_count = 0u32;
        let mut reclaimable = 0u64;
        let mut protected_count = 0u32;

        for item in items.iter().filter(|i| i.category == category) {
            item_count = item_count.saturating_add(1);
            if item.risk == CleanupRiskLevel::Protected
                || item.action == CleanupActionKind::AdvisoryOnly
            {
                protected_count = protected_count.saturating_add(1);
                continue;
            }
            if item.is_group_primary {
                continue;
            }
            reclaimable = reclaimable.saturating_add(item.size_bytes);
            if item.recommended_selected {
                safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(item.size_bytes);
            }
        }

        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(reclaimable);
        category_summaries.push(CategorySummary {
            category,
            item_count,
            reclaimable_bytes: reclaimable,
            protected_count,
            status_note: category_notes.get(&category).cloned(),
        });
    }

    (
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
    )
}
