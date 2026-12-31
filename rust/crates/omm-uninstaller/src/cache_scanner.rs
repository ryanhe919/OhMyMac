//! 应用可安全清理缓存与独立更新暂存缓存扫描模块。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    AppCacheSummary, ArtifactCategory, AssociatedArtifact, ConfidenceLevel, InstallSource,
    MacOsSafetyGuard, SafetyGuard, SoftwareItem,
};
use rayon::prelude::*;

use crate::path_matching::{
    AppMatchContext, CandidateSpec, build_heuristic_keys, classify_path_category, expand_safe_glob,
    expand_tilde, insert_candidate, is_overly_broad_library_glob, match_directory_entry,
};

const MIN_APP_CACHE_SUMMARY_BYTES: u64 = 512 * 1024; // 单应用缓存汇总纳入报告的最小字节阈值
const MIN_SINGLE_CACHE_ARTIFACT_BYTES: u64 = 64 * 1024; // 单个应用缓存条目纳管的最小字节阈值
const MIN_QUICK_CLEAN_BYTES: u64 = 512 * 1024; // 独立快捷清理项纳入报告的最小字节阈值
const SAFE_CACHE_ROOTS: &[(&str, ArtifactCategory)] = &[
    // 全局应用缓存扫描覆盖的安全缓存与日志根目录（排除含 Cookie/LocalStorage 的 HTTPStorages 与 WebKit）
    ("Library/Caches", ArtifactCategory::Cache),
    ("Library/Logs", ArtifactCategory::Logs),
];

/// 表示预先读取一次的用户安全缓存根目录下单个子项记录。
struct PreloadedCacheEntry {
    name: String,
    path: PathBuf,
    category: ArtifactCategory,
}

/// 预先读取全部安全缓存根目录子项一次并统计根级权限受限计数，避免按应用数重复 `read_dir`。
fn preload_safe_cache_entries(home_path: &Path) -> (Vec<PreloadedCacheEntry>, u32) {
    let mut entries_out = Vec::new();
    let mut root_restricted = 0u32;
    for (rel, cat) in SAFE_CACHE_ROOTS {
        let dir = home_path.join(rel);
        if !dir.exists() {
            continue;
        }
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                root_restricted = root_restricted.saturating_add(u32::from(
                    err.kind() == std::io::ErrorKind::PermissionDenied,
                ));
                continue;
            }
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            entries_out.push(PreloadedCacheEntry {
                name: name.to_string(),
                path,
                category: *cat,
            });
        }
    }
    (entries_out, root_restricted)
}

/// 批量扫描全部已安装应用的可安全清理缓存、尊重同行应用边界并去重共享路径。
pub(crate) fn scan_app_caches_batch(
    guard: &dyn SafetyGuard,
    installed: &[SoftwareItem],
    home: Option<&Path>,
) -> (Vec<AppCacheSummary>, HashSet<String>, u32) {
    let Some(home_path) = home else {
        return (Vec::new(), HashSet::new(), 0);
    };
    let (preloaded_entries, root_restricted) = preload_safe_cache_entries(home_path);
    let all_bundles: HashSet<String> = installed
        .iter()
        .filter_map(|p| p.bundle_id.as_deref().map(str::to_ascii_lowercase))
        .collect();
    let app_targets: Vec<&SoftwareItem> = installed
        .iter()
        .filter(|i| i.source != InstallSource::HomebrewFormula)
        .collect();

    let per_app_results: Vec<(Option<AppCacheSummary>, u32)> = app_targets
        .par_iter()
        .map(|item| scan_app_caches_only(guard, item, home_path, &preloaded_entries, &all_bundles))
        .collect();

    let mut app_cache_summaries = Vec::new();
    let mut claimed_cache_paths: HashSet<String> = HashSet::new();
    let mut restricted_dir_count = root_restricted;

    for (summary_opt, r) in per_app_results {
        restricted_dir_count = restricted_dir_count.saturating_add(r);
        let Some(mut summary) = summary_opt else {
            continue;
        };
        summary
            .artifacts
            .retain(|art| claimed_cache_paths.insert(art.path.clone()));
        if summary.artifacts.is_empty() {
            continue;
        }
        summary.cache_bytes = summary
            .artifacts
            .iter()
            .map(|a| a.size_bytes.unwrap_or(0))
            .sum();
        summary.artifact_count = summary.artifacts.len() as u32;
        if summary.cache_bytes >= MIN_APP_CACHE_SUMMARY_BYTES {
            app_cache_summaries.push(summary);
        }
    }

    app_cache_summaries.sort_by_key(|s| std::cmp::Reverse(s.cache_bytes));
    (
        app_cache_summaries,
        claimed_cache_paths,
        restricted_dir_count,
    )
}

/// 扫描单个应用下精确匹配且可安全清理的缓存及日志目录。
fn scan_app_caches_only(
    guard: &dyn SafetyGuard,
    item: &SoftwareItem,
    home_path: &Path,
    preloaded_entries: &[PreloadedCacheEntry],
    all_bundles: &HashSet<String>,
) -> (Option<AppCacheSummary>, u32) {
    let bundle_lower = item.bundle_id.as_deref().map(str::to_ascii_lowercase);
    let group_lowers: Vec<String> = item
        .app_group_ids
        .iter()
        .map(|g| g.to_ascii_lowercase())
        .collect();
    let heuristic_keys = build_heuristic_keys(item);
    let empty_groups = HashSet::new();
    let ctx = AppMatchContext {
        bundle_lower: bundle_lower.as_deref(),
        group_lowers: &group_lowers,
        heuristic_keys: &heuristic_keys,
        peer_bundles: all_bundles,
        peer_group_ids: &empty_groups,
    };

    let mut candidates: HashMap<PathBuf, CandidateSpec> = HashMap::new();
    for entry in preloaded_entries {
        if let Some(spec) = match_directory_entry(&entry.name, entry.category, &ctx) {
            insert_candidate(&mut candidates, entry.path.clone(), spec);
        }
    }

    collect_safe_zap_cache_candidates(guard, item, home_path, &mut candidates);

    let (mut artifacts, cat_labels, total_bytes, eval_restricted) =
        evaluate_app_cache_candidates(guard, candidates);

    if total_bytes < MIN_APP_CACHE_SUMMARY_BYTES || artifacts.is_empty() {
        return (None, eval_restricted);
    }

    artifacts.sort_by_key(|a| std::cmp::Reverse(a.size_bytes.unwrap_or(0)));
    let summary_text = cat_labels.into_iter().collect::<Vec<_>>().join(" · ");

    (
        Some(AppCacheSummary {
            app_id: item.id.clone(),
            app_name: item.name.clone(),
            source: item.source,
            install_path: item.install_path.clone(),
            is_protected: item.is_protected,
            cache_bytes: total_bytes,
            artifact_count: artifacts.len() as u32,
            categories_summary: summary_text,
            artifacts,
        }),
        eval_restricted,
    )
}

/// 收集位于用户安全缓存根目录下的官方 Cask 清理候选路径。
fn collect_safe_zap_cache_candidates(
    guard: &dyn SafetyGuard,
    item: &SoftwareItem,
    home_path: &Path,
    candidates: &mut HashMap<PathBuf, CandidateSpec>,
) {
    for raw_pattern in &item.cask_zap_paths {
        if raw_pattern.contains("..") {
            continue;
        }
        let expanded = expand_tilde(raw_pattern, Some(home_path));
        if is_overly_broad_library_glob(&expanded, Some(home_path)) {
            continue;
        }
        for matched in expand_safe_glob(&expanded) {
            if !matched.exists() || guard.validate_removable(&matched).is_err() {
                continue;
            }
            let cat = classify_path_category(&matched, Some(home_path));
            if !cat.is_safe_cache() || !is_in_user_cache_root(&matched, home_path) {
                continue;
            }
            insert_candidate(
                candidates,
                matched,
                CandidateSpec {
                    category: cat,
                    confidence: ConfidenceLevel::Exact,
                    reason: "Homebrew Cask 官方缓存清理路径".to_string(),
                    known_size: None,
                    shared_with_peer: false,
                },
            );
        }
    }
}

/// 判断目标路径是否位于当前用户的安全缓存或日志目录之下。
fn is_in_user_cache_root(matched: &Path, home_path: &Path) -> bool {
    let lower_path = matched.to_string_lossy().to_ascii_lowercase();
    let home_lower = home_path.to_string_lossy().to_ascii_lowercase();
    [
        format!("{home_lower}/library/caches/"),
        format!("{home_lower}/library/logs/"),
    ]
    .iter()
    .any(|prefix| lower_path.starts_with(prefix))
}

/// 筛选高置信度的安全缓存候选并计算总占用与分类标签。
fn evaluate_app_cache_candidates(
    guard: &dyn SafetyGuard,
    candidates: HashMap<PathBuf, CandidateSpec>,
) -> (Vec<AssociatedArtifact>, BTreeSet<&'static str>, u64, u32) {
    let mut artifacts = Vec::new();
    let mut cat_labels = BTreeSet::new();
    let mut total_bytes = 0u64;
    let mut restricted = 0u32;

    for (path, spec) in candidates {
        if spec.confidence != ConfidenceLevel::Exact
            || guard.validate_removable(&path).is_err()
            || MacOsSafetyGuard::requires_admin(&path)
        {
            continue;
        }
        let usage = omm_scanner::calculate_disk_usage(&path);
        restricted = restricted.saturating_add(usage.restricted_dirs);
        if usage.bytes < MIN_SINGLE_CACHE_ARTIFACT_BYTES {
            continue;
        }
        total_bytes = total_bytes.saturating_add(usage.bytes);
        cat_labels.insert(spec.category.display_label());
        let path_str = path.to_string_lossy().to_string();
        let display_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cache")
            .to_string();

        artifacts.push(AssociatedArtifact {
            id: format!("artifact:{path_str}"),
            path: path_str,
            display_name,
            size_bytes: Some(usage.bytes),
            confidence: spec.confidence,
            category: spec.category,
            reason: spec.reason,
            is_protected: false,
            requires_admin: false,
            safe_to_clean: true,
        });
    }

    (artifacts, cat_labels, total_bytes, restricted)
}

/// 扫描独立的更新暂存缓存与 Homebrew 下载缓存项。
pub(crate) fn scan_quick_clean_caches(
    guard: &dyn SafetyGuard,
    home: Option<&Path>,
    claimed: &HashSet<String>,
) -> (Vec<AssociatedArtifact>, u32) {
    let Some(home_path) = home else {
        return (Vec::new(), 0);
    };
    let targets = collect_quick_clean_targets(home_path, claimed);

    let computed: Vec<(Option<AssociatedArtifact>, u32)> = targets
        .into_par_iter()
        .map(|(path, category, reason)| build_quick_clean_artifact(guard, path, category, reason))
        .collect();

    let mut items = Vec::new();
    let mut restricted = 0u32;
    for (item_opt, r) in computed {
        restricted = restricted.saturating_add(r);
        if let Some(item) = item_opt {
            items.push(item);
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes.unwrap_or(0)));
    (items, restricted)
}

/// 收集尚未被应用缓存认领的独立快捷清理目录候选。
fn collect_quick_clean_targets(
    home_path: &Path,
    claimed: &HashSet<String>,
) -> Vec<(PathBuf, ArtifactCategory, String)> {
    let caches_dir = home_path.join("Library/Caches");
    let Ok(entries) = fs::read_dir(&caches_dir) else {
        return Vec::new();
    };

    let mut targets = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let path_str = path.to_string_lossy().to_string();
        if claimed.contains(&path_str) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "homebrew" {
            targets.push((
                path,
                ArtifactCategory::HomebrewCache,
                "Homebrew 下载缓存与旧安装包（可随时重下）".to_string(),
            ));
        } else if lower.ends_with(".shipit") || lower.ends_with("-updater") {
            targets.push((
                path,
                ArtifactCategory::ShipItUpdater,
                "Electron / Squirrel 更新暂存包，清理不影响应用数据".to_string(),
            ));
        }
    }
    targets
}

/// 评估单个快捷清理缓存候选并构建可清理文件条目。
fn build_quick_clean_artifact(
    guard: &dyn SafetyGuard,
    path: PathBuf,
    category: ArtifactCategory,
    reason: String,
) -> (Option<AssociatedArtifact>, u32) {
    if guard.validate_removable(&path).is_err() {
        return (None, 0);
    }
    let usage = omm_scanner::calculate_disk_usage(&path);
    if usage.bytes < MIN_QUICK_CLEAN_BYTES {
        return (None, usage.restricted_dirs);
    }
    let path_str = path.to_string_lossy().to_string();
    let display_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cache")
        .to_string();
    (
        Some(AssociatedArtifact {
            id: format!("quick:{path_str}"),
            path: path_str,
            display_name,
            size_bytes: Some(usage.bytes),
            confidence: ConfidenceLevel::Exact,
            category,
            reason,
            is_protected: false,
            requires_admin: false,
            safe_to_clean: true,
        }),
        usage.restricted_dirs,
    )
}
