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
