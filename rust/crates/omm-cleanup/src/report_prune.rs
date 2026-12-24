//! 提供深度清理报告剪枝重建辅助函数，用于已清理条目同步移出内存缓存。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupItem, CleanupRiskLevel,
    CleanupScanReport,
};

/// 从已有深度清理报告中剔除已清理条目标识并重新汇总分类与全局可回收字节数。
pub(crate) fn prune_report_items(
    current: &CleanupScanReport,
    removed_ids: &HashSet<String>,
) -> Option<CleanupScanReport> {
    let remaining_items: Vec<CleanupItem> = current
        .items
        .iter()
        .filter(|item| !removed_ids.contains(&item.id))
        .cloned()
        .collect();
    if remaining_items.len() == current.items.len() {
        return None;
    }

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

    let mut category_summaries = Vec::new();
    let mut total_reclaimable_bytes: u64 = 0;
    let mut safe_reclaimable_bytes: u64 = 0;

    for category in CleanupCategory::all() {
        let mut item_count = 0u32;
        let mut reclaimable = 0u64;
        let mut protected_count = 0u32;

        for item in remaining_items.iter().filter(|i| i.category == category) {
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

    Some(CleanupScanReport {
        items: remaining_items,
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        scanned_project_roots: current
            .scanned_project_roots
            .iter()
            .map(PathBuf::from)
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        scanned_directories: current.scanned_directories.clone(),
        docker_runtime: current.docker_runtime.clone(),
        docker_available: current.docker_available,
        warnings: current.warnings.clone(),
        duration_ms: current.duration_ms,
    })
}
