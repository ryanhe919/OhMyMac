//! 单个应用的全量磁盘占用分析与关联文件发现模块。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use omm_domain::{
    AppStorageBreakdown, ArtifactCategory, AssociatedArtifact, ConfidenceLevel, InstallSource,
    MacOsSafetyGuard, SafetyGuard, SoftwareItem,
};
use rayon::prelude::*;

use crate::path_matching::{
    AppMatchContext, CandidateSpec, build_heuristic_keys, category_sort_rank,
    classify_path_category, expand_safe_glob, expand_tilde, home_dir, insert_candidate,
    is_overly_broad_library_glob, scan_directory_for_app,
};

const USER_LIBRARY_ROOTS: &[(&str, ArtifactCategory)] = &[
    // 用户资源库中需要扫描的标准应用关联目录及默认分类（HTTPStorages/WebKit 含登录凭据与离线数据，归入用户数据）
    ("Library/Caches", ArtifactCategory::Cache),
    ("Library/HTTPStorages", ArtifactCategory::UserData),
    ("Library/Logs", ArtifactCategory::Logs),
    ("Library/WebKit", ArtifactCategory::UserData),
    ("Library/Application Support", ArtifactCategory::UserData),
    ("Library/Preferences", ArtifactCategory::Preferences),
    (
        "Library/Saved Application State",
        ArtifactCategory::UserData,
    ),
    ("Library/Cookies", ArtifactCategory::UserData),
    ("Library/Application Scripts", ArtifactCategory::UserData),
    ("Library/Containers", ArtifactCategory::Container),
    ("Library/Group Containers", ArtifactCategory::GroupContainer),
    ("Library/LaunchAgents", ArtifactCategory::LaunchAgent),
];
const SYSTEM_LIBRARY_ROOTS: &[(&str, ArtifactCategory)] = &[
    // 系统资源库中需要扫描的启动项与特权助手目录及默认分类
    ("/Library/LaunchAgents", ArtifactCategory::LaunchAgent),
    ("/Library/LaunchDaemons", ArtifactCategory::PrivilegedHelper),
    (
        "/Library/PrivilegedHelperTools",
        ArtifactCategory::PrivilegedHelper,
    ),
];

/// 结合同机其他已安装应用信息分析单个应用的全部关联文件及空间分布。
pub(crate) fn inspect_app_storage_with_peers(
    guard: &dyn SafetyGuard,
    item: &SoftwareItem,
    installed_peers: &[SoftwareItem],
) -> AppStorageBreakdown {
    let home = home_dir();
    inspect_app_storage_with_peers_in_home(guard, item, installed_peers, home.as_deref(), true)
}

/// 在显式指定主目录与是否包含系统资源库的前提下分析单个应用的关联文件及空间分布。
pub(crate) fn inspect_app_storage_with_peers_in_home(
    guard: &dyn SafetyGuard,
    item: &SoftwareItem,
    installed_peers: &[SoftwareItem],
    home: Option<&Path>,
    include_system_library: bool,
) -> AppStorageBreakdown {
    let mut candidates: HashMap<PathBuf, CandidateSpec> = HashMap::new();
    let peer_bundles: HashSet<String> = installed_peers
        .iter()
        .filter(|p| p.id != item.id)
        .filter_map(|p| p.bundle_id.as_deref().map(str::to_ascii_lowercase))
        .collect();
    let peer_group_ids: HashSet<String> = installed_peers
        .iter()
        .filter(|p| p.id != item.id)
        .flat_map(|p| p.app_group_ids.iter().map(|g| g.to_ascii_lowercase()))
        .collect();

    let app_path = PathBuf::from(&item.install_path);
    if app_path.exists() {
        candidates.insert(
            app_path.clone(),
            CandidateSpec {
                category: ArtifactCategory::AppBinary,
                confidence: ConfidenceLevel::Exact,
                reason: "应用本体安装路径".to_string(),
                known_size: item.disk_bytes,
                shared_with_peer: false,
            },
        );
    }

    collect_cask_zap_candidates(guard, item, home, &app_path, &mut candidates);
    let mut restricted_dirs = collect_library_candidates(
        item,
        home,
        (&peer_bundles, &peer_group_ids),
        include_system_library,
        &mut candidates,
    );

    let (artifacts, eval_restricted) = evaluate_storage_candidates(guard, candidates);
    restricted_dirs = restricted_dirs.saturating_add(eval_restricted);

    summarize_storage_breakdown(item.id.clone(), artifacts, restricted_dirs)
}

/// 收集软件声明的官方 Cask 清理清单中真实存在且合法的候选路径。
fn collect_cask_zap_candidates(
    guard: &dyn SafetyGuard,
    item: &SoftwareItem,
    home: Option<&Path>,
    app_path: &Path,
    candidates: &mut HashMap<PathBuf, CandidateSpec>,
) {
    for raw_pattern in &item.cask_zap_paths {
        if raw_pattern.contains("..") {
            continue;
        }
        let expanded = expand_tilde(raw_pattern, home);
        if is_overly_broad_library_glob(&expanded, home) {
            continue;
        }
        for matched in expand_safe_glob(&expanded) {
            if !matched.exists() || matched == app_path {
                continue;
            }
            if guard.validate_removable(&matched).is_err() {
                continue;
            }
            let category = classify_path_category(&matched, home);
            insert_candidate(
                candidates,
                matched,
                CandidateSpec {
                    category,
                    confidence: ConfidenceLevel::Exact,
                    reason: "Homebrew Cask 官方 zap 关联清单".to_string(),
                    known_size: None,
                    shared_with_peer: false,
                },
            );
        }
    }
}

/// 扫描用户与系统资源库中的标准应用关联目录并返回受限目录计数。
fn collect_library_candidates(
    item: &SoftwareItem,
    home: Option<&Path>,
    peers: (&HashSet<String>, &HashSet<String>),
    include_system_library: bool,
    candidates: &mut HashMap<PathBuf, CandidateSpec>,
) -> u32 {
    if item.source == InstallSource::HomebrewFormula && item.bundle_id.is_none() {
        return 0;
    }

    let (peer_bundles, peer_group_ids) = peers;
    let bundle_lower = item.bundle_id.as_deref().map(str::to_ascii_lowercase);
    let group_lowers: Vec<String> = item
        .app_group_ids
        .iter()
        .map(|g| g.to_ascii_lowercase())
        .collect();
    let heuristic_keys = build_heuristic_keys(item);
    let ctx = AppMatchContext {
        bundle_lower: bundle_lower.as_deref(),
        group_lowers: &group_lowers,
        heuristic_keys: &heuristic_keys,
        peer_bundles,
        peer_group_ids,
    };

    let mut restricted_dirs = 0u32;
    if let Some(home_path) = home {
        for (rel, default_cat) in USER_LIBRARY_ROOTS {
            let dir = home_path.join(rel);
            restricted_dirs += scan_directory_for_app(&dir, *default_cat, &ctx, candidates);
        }
    }
    if include_system_library {
        for (abs, cat) in SYSTEM_LIBRARY_ROOTS {
            restricted_dirs += scan_directory_for_app(Path::new(abs), *cat, &ctx, candidates);
        }
    }
    restricted_dirs
}

/// 计算候选关联文件的磁盘占用与权限属性并汇总为关联条目列表。
fn evaluate_storage_candidates(
    guard: &dyn SafetyGuard,
    candidates: HashMap<PathBuf, CandidateSpec>,
) -> (Vec<AssociatedArtifact>, u32) {
    let candidate_vec: Vec<(PathBuf, CandidateSpec)> = candidates.into_iter().collect();
    let results: Vec<(AssociatedArtifact, u32)> = candidate_vec
        .into_par_iter()
        .filter_map(|(path, spec)| build_storage_artifact(guard, path, spec))
        .collect();

    let mut artifacts = Vec::with_capacity(results.len());
    let mut restricted_dirs = 0u32;
    for (artifact, extra_restricted) in results {
        restricted_dirs = restricted_dirs.saturating_add(extra_restricted);
        artifacts.push(artifact);
    }
    (artifacts, restricted_dirs)
}

/// 评估单个候选路径的安全属性与空间大小并构建关联文件条目。
fn build_storage_artifact(
    guard: &dyn SafetyGuard,
    path: PathBuf,
    spec: CandidateSpec,
) -> Option<(AssociatedArtifact, u32)> {
    let guard_protected = guard.validate_removable(&path).is_err();
    if guard_protected && spec.category != ArtifactCategory::AppBinary {
        return None;
    }
    let is_protected = guard_protected || spec.shared_with_peer;

    let requires_admin = MacOsSafetyGuard::requires_admin(&path);
    let (size_bytes, extra_restricted) = if let Some(known) = spec.known_size {
        (Some(known), 0)
    } else {
        let usage = omm_scanner::calculate_disk_usage(&path);
        let reported_size = if usage.bytes == 0 && usage.restricted_dirs > 0 {
            None
        } else {
            Some(usage.bytes)
        };
        (reported_size, usage.restricted_dirs)
    };

    let display_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let path_str = path.to_string_lossy().to_string();
    let safe_to_clean = spec.category.is_safe_cache() && !is_protected && !requires_admin;

    Some((
        AssociatedArtifact {
            id: format!("artifact:{path_str}"),
            path: path_str,
            display_name,
            size_bytes,
            confidence: spec.confidence,
            category: spec.category,
            reason: spec.reason,
            is_protected,
            requires_admin,
            safe_to_clean,
        },
        extra_restricted,
    ))
}

/// 对关联文件列表排序并分类统计本体、缓存、用户数据与其他项的字节占用。
fn summarize_storage_breakdown(
    app_id: String,
    mut artifacts: Vec<AssociatedArtifact>,
    restricted_dir_count: u32,
) -> AppStorageBreakdown {
    artifacts.sort_by(|a, b| {
        category_sort_rank(a.category)
            .cmp(&category_sort_rank(b.category))
            .then_with(|| b.size_bytes.unwrap_or(0).cmp(&a.size_bytes.unwrap_or(0)))
            .then_with(|| a.display_name.cmp(&b.display_name))
    });

    let mut binary_bytes = 0u64;
    let mut cache_bytes = 0u64;
    let mut user_data_bytes = 0u64;
    let mut other_bytes = 0u64;

    for artifact in &artifacts {
        let sz = artifact.size_bytes.unwrap_or(0);
        match artifact.category {
            ArtifactCategory::AppBinary => binary_bytes = binary_bytes.saturating_add(sz),
            ArtifactCategory::Cache
            | ArtifactCategory::Logs
            | ArtifactCategory::ShipItUpdater
            | ArtifactCategory::HomebrewCache => cache_bytes = cache_bytes.saturating_add(sz),
            ArtifactCategory::UserData
            | ArtifactCategory::Preferences
            | ArtifactCategory::Container
            | ArtifactCategory::GroupContainer => {
                user_data_bytes = user_data_bytes.saturating_add(sz);
            }
            ArtifactCategory::LaunchAgent | ArtifactCategory::PrivilegedHelper => {
                other_bytes = other_bytes.saturating_add(sz);
            }
        }
    }

    AppStorageBreakdown {
        app_id,
        binary_bytes,
        cache_bytes,
        user_data_bytes,
        other_bytes,
        artifacts,
        restricted_dir_count,
    }
}
