//! 实现智能养护清理报告互斥分区统计、路径安全过滤、剪枝重建与五维状态卡片构造逻辑。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path};

use omm_domain::{
    CategorySummary, CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem,
    CleanupRiskLevel, CleanupScanReport, MacOsSafetyGuard, MaintenanceOverview, SafetyGuard,
    SmartCareCard, SmartCareDimension, SmartCareDimensionStatus, SmartCarePreferences,
    clean_dimension_categories, declutter_dimension_categories, is_declutter_category,
};

use crate::maintenance::build_live_speed_up_card;
use crate::smart_care_protect::{ProtectCheckOutcome, build_live_protect_card};
use crate::smart_care_score::format_compact_bytes;

const DEEP_SCAN_STALE_DAYS_CAP: u32 = 14; // 深度扫描模式下休眠项目天数上限
const DEEP_SCAN_LARGE_DAYS_CAP: u32 = 30; // 深度扫描模式下大文件未修改天数上限

/// 封装智能养护单次清理扫描分区汇总统计结果。
#[derive(Debug, Default)]
pub(crate) struct PartitionMetrics {
    pub(crate) reclaimable_bytes: u64,
    pub(crate) safe_reclaimable_bytes: u64,
    pub(crate) issue_count: u32,
    pub(crate) safe_item_count: u32,
    pub(crate) safe_item_ids: Vec<String>,
}

/// 封装更新维度检查返回的软件总数、待更新数与部分或完整降级说明。
#[derive(Debug, Default)]
pub(crate) struct UpdateCheckOutcome {
    pub(crate) installed_count: usize,
    pub(crate) outdated_count: u32,
    pub(crate) unavailable_reason: Option<String>,
}

/// 以具名字段持有五维状态卡片集合，消除按数组下标脆弱访问。
#[derive(Debug)]
pub(crate) struct BuiltDimensionCards {
    pub(crate) clean: SmartCareCard,
    pub(crate) protect: SmartCareCard,
    pub(crate) speed_up: SmartCareCard,
    pub(crate) update: SmartCareCard,
    pub(crate) declutter: SmartCareCard,
}

impl BuiltDimensionCards {
    /// 按固定五维展示顺序转换为卡片向量。
    pub(crate) fn into_vec(self) -> Vec<SmartCareCard> {
        vec![
            self.clean,
            self.protect,
            self.speed_up,
            self.update,
            self.declutter,
        ]
    }
}

/// 根据智能养护偏好构造仅包含必要分类的单次深度清理配置。
pub(crate) fn build_smart_care_cleanup_config(
    mut base: CleanupConfig,
    prefs: &SmartCarePreferences,
) -> CleanupConfig {
    let mut enabled = BTreeSet::new();
    if prefs.include_cleanup {
        for cat in clean_dimension_categories() {
            enabled.insert(cat);
        }
    }
    if prefs.include_clutter {
        for cat in declutter_dimension_categories() {
            enabled.insert(cat);
        }
    }
    base.enabled_categories = CleanupCategory::all()
        .into_iter()
        .filter(|cat| enabled.contains(cat))
        .collect();
    if prefs.deep_scan_enabled {
        base.stale_project_days = base.stale_project_days.min(DEEP_SCAN_STALE_DAYS_CAP);
        base.large_file_inactive_days = base.large_file_inactive_days.min(DEEP_SCAN_LARGE_DAYS_CAP);
    }
    base
}

/// 将单次深度清理报告互斥划分为清理与杂乱整理两个维度的指标，杜绝重复统计。
pub(crate) fn partition_cleanup_report(
    report: Option<&CleanupScanReport>,
) -> (PartitionMetrics, PartitionMetrics) {
    let mut clean = PartitionMetrics::default();
    let mut declutter = PartitionMetrics::default();

    let Some(report) = report else {
        return (clean, declutter);
    };

    for item in &report.items {
        let bucket = if is_declutter_category(item.category) {
            &mut declutter
        } else {
            &mut clean
        };
        accumulate_partition_item(bucket, item);
    }

    (clean, declutter)
}

/// 从清理扫描报告中裁剪已移除条目并重新汇总各分类及全局可回收字节数。
pub(crate) fn rebuild_pruned_cleanup_report(
    report: &CleanupScanReport,
    removed_ids: &HashSet<String>,
) -> CleanupScanReport {
    let remaining_items: Vec<CleanupItem> = report
        .items
        .iter()
        .filter(|item| !removed_ids.contains(&item.id))
        .cloned()
        .collect();
    let old_notes: HashMap<CleanupCategory, String> = report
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
            status_note: old_notes.get(&category).cloned(),
        });
    }

    CleanupScanReport {
        items: remaining_items,
        category_summaries,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        scanned_project_roots: report.scanned_project_roots.clone(),
        scanned_directories: report.scanned_directories.clone(),
        docker_runtime: report.docker_runtime.clone(),
        docker_available: report.docker_available,
        warnings: report.warnings.clone(),
        duration_ms: report.duration_ms,
    }
}

/// 严格校验单条清理项的风险、可逆动作、规范化绝对路径及系统安全守卫边界。
pub(crate) fn is_safe_one_click_item(item: &CleanupItem) -> bool {
    if item.risk != CleanupRiskLevel::Safe
        || item.action != CleanupActionKind::MoveToTrash
        || !item.recommended_selected
        || item.is_group_primary
    {
        return false;
    }
    let trimmed = item.target_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return false;
    }
    let has_traversal = path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir));
    if has_traversal {
        return false;
    }
    MacOsSafetyGuard.validate_removable(path).is_ok()
}

/// 检查深度清理报告告警中是否包含受限目录或权限不足提示。
pub(crate) fn report_has_permission_warnings(report: &CleanupScanReport) -> bool {
    report.warnings.iter().any(|warning| {
        let lower = warning.to_ascii_lowercase();
        warning.contains("权限")
            || warning.contains("完全磁盘访问")
            || lower.contains("permission")
            || lower.contains("full disk access")
    })
}

/// 按固定五维顺序以具名结构组装智能养护状态卡片。
pub(crate) fn build_all_dimension_cards(
    prefs: &SmartCarePreferences,
    clean_metrics: &PartitionMetrics,
    declutter_metrics: &PartitionMetrics,
    update_outcome: &UpdateCheckOutcome,
    protect_outcome: Option<&ProtectCheckOutcome>,
    maintenance_overview: Option<&MaintenanceOverview>,
) -> BuiltDimensionCards {
    BuiltDimensionCards {
        clean: build_clean_card(prefs.include_cleanup, clean_metrics),
        protect: build_protect_card(prefs.include_protection, protect_outcome),
        speed_up: build_speed_up_card(prefs.include_performance, maintenance_overview),
        update: build_update_card(prefs.include_updates, update_outcome),
        declutter: build_declutter_card(prefs.include_clutter, declutter_metrics),
    }
}

/// 构建系统清理维度的状态卡片。
pub(crate) fn build_clean_card(enabled: bool, metrics: &PartitionMetrics) -> SmartCareCard {
    if !enabled {
        return skipped_card(
            SmartCareDimension::Clean,
            "已在 Smart Care 设置中关闭系统清理扫描。",
        );
    }
    let status = if metrics.issue_count > 0 {
        SmartCareDimensionStatus::Actionable
    } else {
        SmartCareDimensionStatus::Clean
    };
    let headline = if metrics.reclaimable_bytes > 0 {
        format!("可释放 {}", format_compact_bytes(metrics.reclaimable_bytes))
    } else {
        "未发现可清理垃圾".to_string()
    };
    let detail = if metrics.issue_count > 0 {
        format!(
            "共 {} 项缓存与开发垃圾，其中 {} 项（{}）支持一键安全移入废纸篓。",
            metrics.issue_count,
            metrics.safe_item_count,
            format_compact_bytes(metrics.safe_reclaimable_bytes)
        )
    } else {
        "系统缓存、开发缓存、Xcode、AI 缓存与应用残留均保持整洁。".to_string()
    };
    SmartCareCard {
        dimension: SmartCareDimension::Clean,
        status,
        headline,
        detail,
        reclaimable_bytes: metrics.reclaimable_bytes,
        safe_reclaimable_bytes: metrics.safe_reclaimable_bytes,
        issue_count: metrics.issue_count,
        safe_item_count: metrics.safe_item_count,
        target_section: SmartCareDimension::Clean.target_section().to_string(),
    }
}

/// 构建杂乱文件整理维度的状态卡片。
pub(crate) fn build_declutter_card(enabled: bool, metrics: &PartitionMetrics) -> SmartCareCard {
    if !enabled {
        return skipped_card(
            SmartCareDimension::Declutter,
            "已在 Smart Care 设置中关闭杂乱文件扫描。",
        );
    }
    let status = if metrics.issue_count > 0 {
        SmartCareDimensionStatus::Actionable
    } else {
        SmartCareDimensionStatus::Clean
    };
    let headline = if metrics.reclaimable_bytes > 0 {
        format!("可整理 {}", format_compact_bytes(metrics.reclaimable_bytes))
    } else {
        "未发现重复与陈旧杂乱文件".to_string()
    };
    let detail = if metrics.issue_count > 0 {
        format!(
            "发现 {} 项重复副本、旧安装包、大文件或休眠项目产物（{} 项可一键移入废纸篓）。",
            metrics.issue_count, metrics.safe_item_count
        )
    } else {
        "重复文件、旧安装包、陈旧大文件与休眠项目均未发现冗余。".to_string()
    };
    SmartCareCard {
        dimension: SmartCareDimension::Declutter,
        status,
        headline,
        detail,
        reclaimable_bytes: metrics.reclaimable_bytes,
        safe_reclaimable_bytes: metrics.safe_reclaimable_bytes,
        issue_count: metrics.issue_count,
        safe_item_count: metrics.safe_item_count,
        target_section: SmartCareDimension::Declutter.target_section().to_string(),
    }
}

/// 构建应用资产与软件更新维度的状态卡片，部分源失败时仍保留已发现的有效更新数。
pub(crate) fn build_update_card(enabled: bool, outcome: &UpdateCheckOutcome) -> SmartCareCard {
    if !enabled {
        return skipped_card(
            SmartCareDimension::Update,
            "已在 Smart Care 设置中关闭应用更新检查。",
        );
    }
    if outcome.outdated_count > 0 {
        let base_detail = format!(
            "已盘点 {} 项软件资产，其中 {} 项可前往应用管理一键更新。",
            outcome.installed_count, outcome.outdated_count
        );
        let detail = match outcome.unavailable_reason {
            Some(ref warning) => format!("{base_detail}（部分更新源受限：{warning}）"),
            None => base_detail,
        };
        return SmartCareCard {
            dimension: SmartCareDimension::Update,
            status: SmartCareDimensionStatus::Actionable,
            headline: format!("{} 项可用更新", outcome.outdated_count),
            detail,
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            issue_count: outcome.outdated_count,
            safe_item_count: 0,
            target_section: SmartCareDimension::Update.target_section().to_string(),
        };
    }
    if let Some(ref reason) = outcome.unavailable_reason {
        return SmartCareCard {
            dimension: SmartCareDimension::Update,
            status: SmartCareDimensionStatus::Unavailable,
            headline: "更新检查暂不可用".to_string(),
            detail: reason.clone(),
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            issue_count: 0,
            safe_item_count: 0,
            target_section: SmartCareDimension::Update.target_section().to_string(),
        };
    }
    SmartCareCard {
        dimension: SmartCareDimension::Update,
        status: SmartCareDimensionStatus::Clean,
        headline: "全部软件已是最新".to_string(),
        detail: format!(
            "已盘点 {} 项软件资产，当前未检测到待更新软件包。",
            outcome.installed_count
        ),
        reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        issue_count: 0,
        safe_item_count: 0,
        target_section: SmartCareDimension::Update.target_section().to_string(),
    }
}

/// 按安全与主副本保护规则累计单条清理项至对应维度指标。
fn accumulate_partition_item(bucket: &mut PartitionMetrics, item: &CleanupItem) {
    if item.risk == CleanupRiskLevel::Protected
        || item.action == CleanupActionKind::AdvisoryOnly
        || item.is_group_primary
    {
        return;
    }
    bucket.issue_count = bucket.issue_count.saturating_add(1);
    bucket.reclaimable_bytes = bucket.reclaimable_bytes.saturating_add(item.size_bytes);

    if is_safe_one_click_item(item) {
        bucket.safe_item_count = bucket.safe_item_count.saturating_add(1);
        bucket.safe_reclaimable_bytes = bucket
            .safe_reclaimable_bytes
            .saturating_add(item.size_bytes);
        bucket.safe_item_ids.push(item.id.clone());
    }
}

/// 构建安全防护维度的实时恶意软件查杀状态卡片。
fn build_protect_card(enabled: bool, outcome: Option<&ProtectCheckOutcome>) -> SmartCareCard {
    if !enabled {
        return skipped_card(
            SmartCareDimension::Protect,
            "已在 Smart Care 设置中关闭安全防护扫描。",
        );
    }
    match outcome {
        Some(live) => build_live_protect_card(live),
        None => SmartCareCard {
            dimension: SmartCareDimension::Protect,
            status: SmartCareDimensionStatus::Unavailable,
            headline: "安全防护概览暂不可用".to_string(),
            detail: "未能完成恶意软件快速检查，请前往安全与隐私工作区手动扫描。".to_string(),
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            issue_count: 0,
            safe_item_count: 0,
            target_section: SmartCareDimension::Protect.target_section().to_string(),
        },
    }
}

/// 构建性能优化维度的实时维护状态卡片。
fn build_speed_up_card(enabled: bool, overview: Option<&MaintenanceOverview>) -> SmartCareCard {
    if !enabled {
        return skipped_card(
            SmartCareDimension::SpeedUp,
            "已在 Smart Care 设置中关闭性能优化维护评估。",
        );
    }
    match overview {
        Some(ov) => build_live_speed_up_card(ov),
        None => SmartCareCard {
            dimension: SmartCareDimension::SpeedUp,
            status: SmartCareDimensionStatus::Unavailable,
            headline: "性能维护概览暂不可用".to_string(),
            detail: "未能获取系统维护任务概览，请前往性能优化页面手动查看。".to_string(),
            reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            issue_count: 0,
            safe_item_count: 0,
            target_section: SmartCareDimension::SpeedUp.target_section().to_string(),
        },
    }
}

/// 构造被用户偏好关闭跳过的维度卡片。
fn skipped_card(dimension: SmartCareDimension, detail: &str) -> SmartCareCard {
    SmartCareCard {
        dimension,
        status: SmartCareDimensionStatus::Skipped,
        headline: "已跳过".to_string(),
        detail: detail.to_string(),
        reclaimable_bytes: 0,
        safe_reclaimable_bytes: 0,
        issue_count: 0,
        safe_item_count: 0,
        target_section: dimension.target_section().to_string(),
    }
}

/// 从最新智能养护报告或深度清理缓存中提取健康评分所需指标。
pub(crate) fn extract_score_inputs(
    engine: &crate::OhMyMacEngine,
    latest: Option<&omm_domain::SmartCareReport>,
) -> (u64, u64, u32, u32, bool) {
    if let Some(report) = latest {
        let outdated_count = report
            .cards
            .iter()
            .find(|card| card.dimension == SmartCareDimension::Update)
            .map(|card| card.issue_count)
            .unwrap_or(0);
        let declutter_count = report
            .cards
            .iter()
            .find(|card| card.dimension == SmartCareDimension::Declutter)
            .map(|card| card.issue_count)
            .unwrap_or(0);
        let perm_warn = report
            .cleanup_report
            .as_ref()
            .is_some_and(report_has_permission_warnings);
        return (
            report.total_reclaimable_bytes,
            report.safe_reclaimable_bytes,
            outdated_count,
            declutter_count,
            perm_warn,
        );
    }

    let cleanup = engine
        .cached_cleanup_report()
        .or_else(|| engine.load_persisted_cleanup_report().ok().flatten());
    let reclaim = cleanup
        .as_ref()
        .map(|r| r.total_reclaimable_bytes)
        .unwrap_or(0);
    let safe = cleanup
        .as_ref()
        .map(|r| r.safe_reclaimable_bytes)
        .unwrap_or(0);
    let perm = cleanup.as_ref().is_some_and(report_has_permission_warnings);
    (reclaim, safe, 0, 0, perm)
}

/// 处理带超时的 Homebrew 过期检查结果并写入待更新列表或降级提示。
pub(crate) fn collect_brew_outdated_result(
    result: Result<
        Result<Vec<omm_domain::BrewOutdatedEntry>, omm_domain::DomainError>,
        tokio::time::error::Elapsed,
    >,
    ids: &mut Vec<String>,
    unavailable: &mut Option<String>,
) {
    match result {
        Ok(Ok(entries)) => {
            for entry in entries {
                if !entry.pinned && entry.installed_on_request {
                    let prefix = if entry.is_cask {
                        "brew:cask"
                    } else {
                        "brew:formula"
                    };
                    ids.push(format!("{prefix}:{}", entry.token));
                }
            }
        }
        Ok(Err(err)) => {
            append_warning_reason(unavailable, format!("Homebrew 更新检查暂时不可用：{err}"));
        }
        Err(_) => {
            append_warning_reason(
                unavailable,
                "Homebrew 更新检查超时，可前往应用管理手动刷新".to_string(),
            );
        }
    }
}

/// 处理带超时的 App Store 过期检查结果并写入待更新列表或降级提示。
pub(crate) fn collect_mas_outdated_result(
    result: Result<
        Result<Vec<omm_domain::MasOutdatedEntry>, omm_domain::DomainError>,
        tokio::time::error::Elapsed,
    >,
    ids: &mut Vec<String>,
    unavailable: &mut Option<String>,
) {
    match result {
        Ok(Ok(entries)) => {
            ids.extend(
                entries
                    .into_iter()
                    .map(|entry| format!("mas:{}", entry.app_id)),
            );
        }
        Ok(Err(err)) => {
            append_warning_reason(unavailable, format!("App Store 更新检查暂时不可用：{err}"));
        }
        Err(_) => {
            append_warning_reason(unavailable, "App Store 更新检查超时".to_string());
        }
    }
}

/// 合并多软件源的更新检查降级提示文本。
fn append_warning_reason(target: &mut Option<String>, message: String) {
    if let Some(existing) = target.as_mut() {
        existing.push('；');
        existing.push_str(&message);
    } else {
        *target = Some(message);
    }
}
