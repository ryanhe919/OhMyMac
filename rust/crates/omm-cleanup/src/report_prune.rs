//! 提供深度清理报告构建、分类聚合与已清理条目剪枝重建辅助函数。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel,
    CleanupScanReport, is_safe_one_click_item, normalize_reconcile_path,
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

/// 按分类汇总全部扫描结果、执行跨分类主副本保护与路径去重并统计可回收空间总量。
pub(crate) fn build_report(input: ReportBuildInput) -> CleanupScanReport {
    let items = reconcile_cross_category_overlaps(input.items);
    let (category_summaries, total_reclaimable_bytes, safe_reclaimable_bytes) =
        aggregate_category_summaries(&items, &input.category_notes);

    CleanupScanReport {
        items,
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
        .map(|raw| normalize_reconcile_path(raw))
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

    let remaining_items = reconcile_cross_category_overlaps(reconcile_grouped_items(filtered));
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

/// 判断单条清理项是否命中待移除标识（含 resource_id）或位于已被移除的路径及其子路径下。
fn is_item_removed(
    item: &CleanupItem,
    removed_ids: &HashSet<String>,
    normalized_removed_paths: &[String],
) -> bool {
    if removed_ids.contains(&item.id)
        || (!item.resource_id.is_empty() && removed_ids.contains(&item.resource_id))
    {
        return true;
    }
    if normalized_removed_paths.is_empty() {
        return false;
    }
    let candidate = normalize_reconcile_path(&item.target_path);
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
pub fn reconcile_grouped_items(items: Vec<CleanupItem>) -> Vec<CleanupItem> {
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
            if item.category == CleanupCategory::DuplicateFiles {
                item.risk = CleanupRiskLevel::Protected;
                item.action = CleanupActionKind::AdvisoryOnly;
                if item.protection_reason.is_none() {
                    item.protection_reason =
                        Some("原主副本已移除或忽略，自动提升为组内保留主副本".to_string());
                }
            }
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

/// 对跨分类共享同一路径的清理项实施主副本锁定、最高保护级别传播与一键清理去重。
pub(crate) fn reconcile_cross_category_overlaps(mut items: Vec<CleanupItem>) -> Vec<CleanupItem> {
    let mut locked_primaries: HashSet<String> = HashSet::new();
    let mut protected_reasons: HashMap<String, String> = HashMap::new();
    let mut review_required_paths: HashSet<String> = HashSet::new();

    for item in &items {
        let norm = normalize_fs_target_path(&item.target_path);
        if norm.is_empty() {
            continue;
        }
        if item.is_group_primary {
            locked_primaries.insert(norm.clone());
        } else if item.risk == CleanupRiskLevel::Protected
            || item.action == CleanupActionKind::AdvisoryOnly
        {
            let reason = item
                .protection_reason
                .clone()
                .unwrap_or_else(|| "已受其他分类的保护规则锁定，禁止自动清理".to_string());
            protected_reasons.entry(norm.clone()).or_insert(reason);
        } else if item.risk == CleanupRiskLevel::ReviewRequired
            && item.category != CleanupCategory::LargeOldFiles
        {
            review_required_paths.insert(norm);
        }
    }

    let mut seen_safe_paths: HashSet<String> = HashSet::new();
    for item in &mut items {
        let norm = normalize_fs_target_path(&item.target_path);
        if norm.is_empty() {
            continue;
        }
        if !item.is_group_primary && locked_primaries.contains(&norm) {
            item.risk = CleanupRiskLevel::Protected;
            item.action = CleanupActionKind::AdvisoryOnly;
            item.recommended_selected = false;
            item.protection_reason = Some("已受其他分类的主副本保护锁定，禁止自动清理".to_string());
        } else if item.risk != CleanupRiskLevel::Protected
            && item.action != CleanupActionKind::AdvisoryOnly
            && let Some(reason) = protected_reasons.get(&norm)
        {
            item.risk = CleanupRiskLevel::Protected;
            item.action = CleanupActionKind::AdvisoryOnly;
            item.recommended_selected = false;
            item.protection_reason = Some(reason.clone());
        } else if item.risk == CleanupRiskLevel::Safe && review_required_paths.contains(&norm) {
            item.risk = CleanupRiskLevel::ReviewRequired;
            item.recommended_selected = false;
        } else if is_safe_one_click_item(item) && !seen_safe_paths.insert(norm) {
            item.recommended_selected = false;
        }
    }

    items
}

/// 标准化指向本地绝对文件系统路径的目标字符串，非文件系统资源返回空串。
fn normalize_fs_target_path(raw: &str) -> String {
    if !raw.starts_with('/') {
        return String::new();
    }
    normalize_reconcile_path(raw)
}

/// 按规范路径及父子祖先覆盖关系对可回收条目去重并计算真实物理可回收字节总和。
fn sum_deduped_item_bytes(items: &[&CleanupItem]) -> u64 {
    let mut fs_entries: Vec<(String, u64)> = Vec::new();
    let mut non_fs_seen: HashSet<&str> = HashSet::new();
    let mut total: u64 = 0;

    for item in items {
        let norm = normalize_fs_target_path(&item.target_path);
        if norm.is_empty() {
            if non_fs_seen.insert(item.id.as_str()) {
                total = total.saturating_add(item.size_bytes);
            }
        } else {
            fs_entries.push((norm, item.size_bytes));
        }
    }

    fs_entries.sort_by(|a, b| {
        a.0.split('/')
            .cmp(b.0.split('/'))
            .then_with(|| b.1.cmp(&a.1))
    });
    let mut active_parent: Option<String> = None;
    for (path, size) in fs_entries {
        if let Some(ref parent) = active_parent
            && is_same_or_descendant_path(&path, parent)
        {
            continue;
        }
        total = total.saturating_add(size);
        active_parent = Some(path);
    }

    total
}

/// 判断候选规范路径是否与已计入的父路径完全一致或为其子孙路径。
fn is_same_or_descendant_path(candidate: &str, ancestor: &str) -> bool {
    candidate == ancestor
        || (ancestor != "/"
            && candidate.starts_with(ancestor)
            && candidate.as_bytes().get(ancestor.len()) == Some(&b'/'))
}

/// 按全部深度清理分类聚合条目数量、受保护数量及跨分类去重后的可回收与安全可回收字节数。
fn aggregate_category_summaries(
    items: &[CleanupItem],
    category_notes: &HashMap<CleanupCategory, String>,
) -> (Vec<CategorySummary>, u64, u64) {
    let mut category_summaries = Vec::new();
    let mut actionable_items: Vec<&CleanupItem> = Vec::new();
    let mut safe_items: Vec<&CleanupItem> = Vec::new();

    for category in CleanupCategory::all() {
        let mut item_count = 0u32;
        let mut protected_count = 0u32;
        let mut cat_actionable: Vec<&CleanupItem> = Vec::new();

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
            cat_actionable.push(item);
            actionable_items.push(item);
            if is_safe_one_click_item(item) {
                safe_items.push(item);
            }
        }

        category_summaries.push(CategorySummary {
            category,
            item_count,
            reclaimable_bytes: sum_deduped_item_bytes(&cat_actionable),
            protected_count,
            status_note: category_notes.get(&category).cloned(),
        });
    }

    let total_reclaimable_bytes = sum_deduped_item_bytes(&actionable_items);
    let safe_reclaimable_bytes = sum_deduped_item_bytes(&safe_items);

    (
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造用于跨分类重叠与路径祖先去重测试的最小清理项夹具。
    fn sample_item(
        id: &str,
        category: CleanupCategory,
        path: &str,
        size_bytes: u64,
        risk: CleanupRiskLevel,
        is_primary: bool,
    ) -> CleanupItem {
        CleanupItem {
            id: id.to_string(),
            category,
            subcategory: "test".to_string(),
            title: id.to_string(),
            target_path: path.to_string(),
            resource_id: path.to_string(),
            size_bytes,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk,
            action: CleanupActionKind::MoveToTrash,
            recommended_selected: risk == CleanupRiskLevel::Safe && !is_primary,
            reason: "test".to_string(),
            rebuild_hint: None,
            group_id: Some("grp:1".to_string()),
            group_title: None,
            is_group_primary: is_primary,
            project_root: None,
            protection_reason: None,
            metadata_notes: Vec::new(),
        }
    }

    /// 验证路径组件排序能够正确区分连字符兄弟目录与子目录且不重复统计子孙节点。
    #[test]
    fn dedup_totals_handles_hyphen_sibling_and_descendant_paths() {
        let dir = sample_item(
            "dir",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/a/b",
            10_000,
            CleanupRiskLevel::Safe,
            false,
        );
        let sibling = sample_item(
            "sib",
            CleanupCategory::SystemAndAppCaches,
            "/tmp/a/b-extra",
            4_000,
            CleanupRiskLevel::Safe,
            false,
        );
        let child = sample_item(
            "child",
            CleanupCategory::OrphanedAppLeftovers,
            "/tmp/a/b/nested.dat",
            3_000,
            CleanupRiskLevel::Safe,
            false,
        );
        let dup_same = sample_item(
            "dup",
            CleanupCategory::OldInstallers,
            "/tmp/a/b-extra",
            4_000,
            CleanupRiskLevel::Safe,
            false,
        );
        let report = build_report(ReportBuildInput {
            items: vec![dir, sibling, child, dup_same],
            category_notes: HashMap::new(),
            project_roots: Vec::new(),
            scan_dirs: Vec::new(),
            docker_runtime: None,
            docker_available: false,
            warnings: Vec::new(),
            duration_ms: 1,
        });
        assert_eq!(report.total_reclaimable_bytes, 14_000);
        assert_eq!(report.safe_reclaimable_bytes, 14_000);
    }
}
