use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use omm_domain::{
    AppCacheSummary, AppStorageBreakdown, ArtifactCategory, AssociatedArtifact, ConfidenceLevel,
    DomainError, GlobalSpaceReport, InstallSource, LaunchItemRecord, LaunchItemScope,
    MacOsSafetyGuard, OrphanLeftoverGroup, SafetyGuard, SoftwareItem,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

/// Planned set of files eligible to be moved to Trash by the Swift host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallPlan {
    pub target: SoftwareItem,
    pub artifacts: Vec<AssociatedArtifact>,
    pub skipped_protected_paths: Vec<String>,
}

/// Coordinates associated-file discovery, orphan leftover detection, and safety filtering.
pub struct UninstallerService {
    guard: Arc<dyn SafetyGuard>,
}

impl Default for UninstallerService {
    fn default() -> Self {
        Self::new(Arc::new(MacOsSafetyGuard))
    }
}

impl UninstallerService {
    pub fn new(guard: Arc<dyn SafetyGuard>) -> Self {
        Self { guard }
    }

    pub fn validate_path(&self, path: &Path) -> Result<(), DomainError> {
        self.guard.validate_removable(path)
    }

    pub fn build_plan(&self, target: SoftwareItem) -> Result<UninstallPlan, DomainError> {
        self.guard
            .validate_removable(Path::new(&target.install_path))?;

        let breakdown = self.inspect_app_storage(&target);
        let mut skipped_protected_paths = Vec::new();
        let mut artifacts = Vec::new();
        for artifact in breakdown.artifacts {
            if artifact.is_protected {
                skipped_protected_paths.push(artifact.path);
            } else {
                artifacts.push(artifact);
            }
        }

        Ok(UninstallPlan {
            target,
            artifacts,
            skipped_protected_paths,
        })
    }

    pub fn inspect_app_storage(&self, item: &SoftwareItem) -> AppStorageBreakdown {
        self.inspect_app_storage_with_peers(item, &[])
    }

    /// Deeply discovers all associated directories, caches, preferences, containers,
    /// launch agents, ShipIt updaters, and official Homebrew Cask `zap` entries for an app,
    /// excluding paths owned by a more specific sibling installed Bundle ID (e.g. `com.foo.bar.pro`).
    pub fn inspect_app_storage_with_peers(
        &self,
        item: &SoftwareItem,
        installed_peers: &[SoftwareItem],
    ) -> AppStorageBreakdown {
        let home = home_dir();
        let mut candidates: HashMap<PathBuf, CandidateSpec> = HashMap::new();
        let mut restricted_dirs = 0u32;

        let peer_bundles: HashSet<String> = installed_peers
            .iter()
            .filter(|p| p.id != item.id)
            .filter_map(|p| p.bundle_id.as_deref().map(str::to_ascii_lowercase))
            .collect();

        // 1. Application binary / package root itself
        let app_path = PathBuf::from(&item.install_path);
        if app_path.exists() {
            candidates.insert(
                app_path.clone(),
                CandidateSpec {
                    category: ArtifactCategory::AppBinary,
                    confidence: ConfidenceLevel::Exact,
                    reason: "应用本体安装路径".to_string(),
                    known_size: item.disk_bytes,
                },
            );
        }

        // 2. Official Homebrew Cask `zap` paths (highest accuracy, with strict traversal & broad-glob guards!)
        for raw_pattern in &item.cask_zap_paths {
            if raw_pattern.contains("..") {
                continue;
            }
            let expanded = expand_tilde(raw_pattern, home.as_deref());
            if is_overly_broad_library_glob(&expanded, home.as_deref()) {
                continue;
            }
            for matched in expand_safe_glob(&expanded) {
                if !matched.exists() || matched == app_path {
                    continue;
                }
                if self.guard.validate_removable(&matched).is_err() {
                    continue;
                }
                let category = classify_path_category(&matched, home.as_deref());
                insert_candidate(
                    &mut candidates,
                    matched,
                    CandidateSpec {
                        category,
                        confidence: ConfidenceLevel::Exact,
                        reason: "Homebrew Cask 官方 zap 关联清单".to_string(),
                        known_size: None,
                    },
                );
            }
        }

        // 3. Standard macOS ~/Library and /Library scans (skip for pure Homebrew Formulae without bundle ID)
        if item.source != InstallSource::HomebrewFormula || item.bundle_id.is_some() {
            let bundle_lower = item.bundle_id.as_deref().map(str::to_ascii_lowercase);
            let group_lowers: Vec<String> = item
                .app_group_ids
                .iter()
                .map(|g| g.to_ascii_lowercase())
                .collect();
            let heuristic_keys = build_heuristic_keys(item);

            if let Some(ref home_path) = home {
                let user_roots: &[(&str, ArtifactCategory)] = &[
                    ("Library/Caches", ArtifactCategory::Cache),
                    ("Library/HTTPStorages", ArtifactCategory::Cache),
                    ("Library/Logs", ArtifactCategory::Logs),
                    ("Library/WebKit", ArtifactCategory::Cache),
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

                for (rel, default_cat) in user_roots {
                    let dir = home_path.join(rel);
                    restricted_dirs += scan_directory_for_app(
                        &dir,
                        *default_cat,
                        bundle_lower.as_deref(),
                        &group_lowers,
                        &heuristic_keys,
                        &peer_bundles,
                        &mut candidates,
                    );
                }
            }

            // System-wide launch agents / privileged helpers (marked requires_admin).
            let system_roots: &[(&str, ArtifactCategory)] = &[
                ("/Library/LaunchAgents", ArtifactCategory::LaunchAgent),
                ("/Library/LaunchDaemons", ArtifactCategory::PrivilegedHelper),
                (
                    "/Library/PrivilegedHelperTools",
                    ArtifactCategory::PrivilegedHelper,
                ),
            ];
            for (abs, cat) in system_roots {
                restricted_dirs += scan_directory_for_app(
                    Path::new(abs),
                    *cat,
                    bundle_lower.as_deref(),
                    &group_lowers,
                    &heuristic_keys,
                    &peer_bundles,
                    &mut candidates,
                );
            }
        }

        // Remove any candidate whose path matches the top-level protected directory roots
        // (except the AppBinary itself, which we keep as `is_protected = true` for visibility).
        let candidate_vec: Vec<(PathBuf, CandidateSpec)> = candidates.into_iter().collect();

        // Compute APFS disk sizes in parallel across all discovered artifacts.
        let results: Vec<(AssociatedArtifact, u32)> = candidate_vec
            .into_par_iter()
            .filter_map(|(path, spec)| {
                let is_protected = self.guard.validate_removable(&path).is_err();
                // Skip non-binary protected roots (like `/System/...` leftovers) unless it's the binary itself.
                if is_protected && spec.category != ArtifactCategory::AppBinary {
                    return None;
                }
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
                let safe_to_clean =
                    spec.category.is_safe_cache() && !is_protected && !requires_admin;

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
            })
            .collect();

        let mut artifacts = Vec::with_capacity(results.len());
        for (artifact, r) in results {
            restricted_dirs = restricted_dirs.saturating_add(r);
            artifacts.push(artifact);
        }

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

        for a in &artifacts {
            let sz = a.size_bytes.unwrap_or(0);
            match a.category {
                ArtifactCategory::AppBinary => binary_bytes = binary_bytes.saturating_add(sz),
                ArtifactCategory::Cache
                | ArtifactCategory::Logs
                | ArtifactCategory::ShipItUpdater
                | ArtifactCategory::HomebrewCache => cache_bytes = cache_bytes.saturating_add(sz),
                ArtifactCategory::UserData
                | ArtifactCategory::Preferences
                | ArtifactCategory::Container
                | ArtifactCategory::GroupContainer => {
                    user_data_bytes = user_data_bytes.saturating_add(sz)
                }
                ArtifactCategory::LaunchAgent | ArtifactCategory::PrivilegedHelper => {
                    other_bytes = other_bytes.saturating_add(sz)
                }
            }
        }

        AppStorageBreakdown {
            app_id: item.id.clone(),
            binary_bytes,
            cache_bytes,
            user_data_bytes,
            other_bytes,
            artifacts,
            restricted_dir_count: restricted_dirs,
        }
    }

    /// Scans across all installed apps for safely cleanable caches, standalone ShipIt/Homebrew
    /// updater caches, and orphan leftovers from previously deleted applications.
    pub fn scan_global_space(&self, installed: &[SoftwareItem]) -> GlobalSpaceReport {
        let home = home_dir();
        let mut restricted_dir_count = 0u32;

        // 1. Per-app safe caches (parallel across all non-Formula apps)
        let app_targets: Vec<&SoftwareItem> = installed
            .iter()
            .filter(|i| i.source != InstallSource::HomebrewFormula)
            .collect();

        let per_app_results: Vec<(Option<AppCacheSummary>, u32)> = app_targets
            .par_iter()
            .map(|item| self.scan_app_caches_only(item, home.as_deref()))
            .collect();

        let mut app_cache_summaries = Vec::new();
        let mut claimed_cache_paths: HashSet<String> = HashSet::new();

        for (summary_opt, r) in per_app_results {
            restricted_dir_count = restricted_dir_count.saturating_add(r);
            if let Some(mut summary) = summary_opt {
                // Deduplicate shared cache paths across apps so total bytes & trash targets never double-count.
                summary
                    .artifacts
                    .retain(|art| claimed_cache_paths.insert(art.path.clone()));
                if !summary.artifacts.is_empty() {
                    summary.cache_bytes = summary
                        .artifacts
                        .iter()
                        .map(|a| a.size_bytes.unwrap_or(0))
                        .sum();
                    summary.artifact_count = summary.artifacts.len() as u32;
                    if summary.cache_bytes >= 512 * 1024 {
                        app_cache_summaries.push(summary);
                    }
                }
            }
        }
        app_cache_summaries.sort_by_key(|s| std::cmp::Reverse(s.cache_bytes));
        let total_cache_bytes: u64 = app_cache_summaries.iter().map(|s| s.cache_bytes).sum();

        // 2. Standalone Quick-Clean Caches: Electron *.ShipIt / *-updater & Homebrew download cache
        let (quick_clean_items, quick_restricted) =
            self.scan_quick_clean_caches(home.as_deref(), &claimed_cache_paths);
        restricted_dir_count = restricted_dir_count.saturating_add(quick_restricted);
        let total_quick_clean_bytes: u64 = quick_clean_items
            .iter()
            .map(|a| a.size_bytes.unwrap_or(0))
            .sum();

        // 3. Orphan Leftovers (directories in ~/Library belonging to apps no longer installed)
        let (orphan_groups, orphan_restricted) =
            self.scan_orphan_leftovers(installed, home.as_deref(), &claimed_cache_paths);
        restricted_dir_count = restricted_dir_count.saturating_add(orphan_restricted);
        let total_orphan_bytes: u64 = orphan_groups.iter().map(|g| g.total_bytes).sum();

        GlobalSpaceReport {
            total_cache_bytes,
            total_orphan_bytes,
            total_quick_clean_bytes,
            app_cache_summaries,
            orphan_groups,
            quick_clean_items,
            restricted_dir_count,
        }
    }

    fn scan_app_caches_only(
        &self,
        item: &SoftwareItem,
        home: Option<&Path>,
    ) -> (Option<AppCacheSummary>, u32) {
        let Some(home_path) = home else {
            return (None, 0);
        };
        let bundle_lower = item.bundle_id.as_deref().map(str::to_ascii_lowercase);
        let group_lowers: Vec<String> = item
            .app_group_ids
            .iter()
            .map(|g| g.to_ascii_lowercase())
            .collect();
        let heuristic_keys = build_heuristic_keys(item);

        let mut candidates: HashMap<PathBuf, CandidateSpec> = HashMap::new();
        let mut restricted = 0u32;

        // Only scan safe cache directories for the fast global leaderboard.
        let cache_roots: &[(&str, ArtifactCategory)] = &[
            ("Library/Caches", ArtifactCategory::Cache),
            ("Library/HTTPStorages", ArtifactCategory::Cache),
            ("Library/Logs", ArtifactCategory::Logs),
            ("Library/WebKit", ArtifactCategory::Cache),
        ];

        let empty_peers = HashSet::new();
        for (rel, cat) in cache_roots {
            let dir = home_path.join(rel);
            restricted += scan_directory_for_app(
                &dir,
                *cat,
                bundle_lower.as_deref(),
                &group_lowers,
                &heuristic_keys,
                &empty_peers,
                &mut candidates,
            );
        }

        // Also inspect official Cask zap entries that resolve inside user safe cache/logs folders.
        for raw_pattern in &item.cask_zap_paths {
            if raw_pattern.contains("..") {
                continue;
            }
            let expanded = expand_tilde(raw_pattern, Some(home_path));
            if is_overly_broad_library_glob(&expanded, Some(home_path)) {
                continue;
            }
            for matched in expand_safe_glob(&expanded) {
                if !matched.exists() {
                    continue;
                }
                if self.guard.validate_removable(&matched).is_err() {
                    continue;
                }
                let cat = classify_path_category(&matched, Some(home_path));
                if !cat.is_safe_cache() {
                    continue;
                }
                let lower_path = matched.to_string_lossy().to_ascii_lowercase();
                let home_lower = home_path.to_string_lossy().to_ascii_lowercase();
                let in_user_cache_root = [
                    format!("{home_lower}/library/caches/"),
                    format!("{home_lower}/library/logs/"),
                    format!("{home_lower}/library/httpstorages/"),
                    format!("{home_lower}/library/webkit/"),
                ]
                .iter()
                .any(|p| lower_path.starts_with(p));
                if !in_user_cache_root {
                    continue;
                }
                insert_candidate(
                    &mut candidates,
                    matched,
                    CandidateSpec {
                        category: cat,
                        confidence: ConfidenceLevel::Exact,
                        reason: "Homebrew Cask 官方缓存清理路径".to_string(),
                        known_size: None,
                    },
                );
            }
        }

        // Keep only Exact-confidence safe caches in the auto-recommended cache leaderboard.
        let mut artifacts = Vec::new();
        let mut cat_labels = BTreeSet::new();
        let mut total_bytes = 0u64;

        for (path, spec) in candidates {
            if spec.confidence != ConfidenceLevel::Exact {
                continue;
            }
            if self.guard.validate_removable(&path).is_err() {
                continue;
            }
            if MacOsSafetyGuard::requires_admin(&path) {
                continue;
            }
            let usage = omm_scanner::calculate_disk_usage(&path);
            restricted = restricted.saturating_add(usage.restricted_dirs);
            if usage.bytes < 64 * 1024 {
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

        if total_bytes < 512 * 1024 || artifacts.is_empty() {
            return (None, restricted);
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
            restricted,
        )
    }

    fn scan_quick_clean_caches(
        &self,
        home: Option<&Path>,
        claimed: &HashSet<String>,
    ) -> (Vec<AssociatedArtifact>, u32) {
        let Some(home_path) = home else {
            return (Vec::new(), 0);
        };
        let caches_dir = home_path.join("Library/Caches");
        let Ok(entries) = fs::read_dir(&caches_dir) else {
            return (Vec::new(), 0);
        };

        let mut targets: Vec<(PathBuf, ArtifactCategory, String)> = Vec::new();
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

        let computed: Vec<(Option<AssociatedArtifact>, u32)> = targets
            .into_par_iter()
            .map(|(path, category, reason)| {
                if self.guard.validate_removable(&path).is_err() {
                    return (None, 0);
                }
                let usage = omm_scanner::calculate_disk_usage(&path);
                if usage.bytes < 512 * 1024 {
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
            })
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

    fn scan_orphan_leftovers(
        &self,
        installed: &[SoftwareItem],
        home: Option<&Path>,
        claimed_cache_paths: &HashSet<String>,
    ) -> (Vec<OrphanLeftoverGroup>, u32) {
        let Some(home_path) = home else {
            return (Vec::new(), 0);
        };

        // Build lookup indices of EVERY installed app to avoid false positives.
        let mut installed_bundles: HashSet<String> = HashSet::new();
        let mut installed_tokens: HashSet<String> = HashSet::new();

        for item in installed {
            if let Some(ref bid) = item.bundle_id {
                let lower = bid.to_ascii_lowercase();
                installed_bundles.insert(lower.clone());
                for part in lower.split('.') {
                    if part.len() >= 4 && !is_generic_token(part) {
                        installed_tokens.insert(part.to_string());
                    }
                }
            }
            for key in build_heuristic_keys(item) {
                installed_tokens.insert(key);
            }
            // Add individual word tokens from app name & path stem (e.g. `epic` from `Epic Games Launcher`,
            // `claude` from `Claude Code URL Handler`) so active apps' support folders are never misclassified.
            for word in item
                .name
                .split(|c: char| !c.is_alphanumeric())
                .filter(|w| w.chars().count() >= 4)
            {
                let norm = normalize_name(word);
                if norm.len() >= 4 && !is_generic_token(&norm) {
                    installed_tokens.insert(norm);
                }
            }
            if let Some(ref token) = item.brew_token {
                installed_tokens.insert(normalize_name(token));
                for word in token.split(|c: char| !c.is_alphanumeric()) {
                    let norm = normalize_name(word);
                    if norm.len() >= 4 && !is_generic_token(&norm) {
                        installed_tokens.insert(norm);
                    }
                }
            }
            if let Some(stem) = Path::new(&item.install_path)
                .file_stem()
                .and_then(|s| s.to_str())
            {
                let norm = normalize_name(stem);
                if norm.len() >= 3 {
                    installed_tokens.insert(norm);
                }
                for word in stem.split(|c: char| !c.is_alphanumeric()) {
                    let wn = normalize_name(word);
                    if wn.len() >= 4 && !is_generic_token(&wn) {
                        installed_tokens.insert(wn);
                    }
                }
            }
        }

        // Only scan reverse-DNS bundle IDs inside `Application Support` (plain folder names in Application Support
        // are frequently active user projects, Electron profiles, or CLI tool data that must not be falsely flagged).
        let orphan_roots: &[(&str, ArtifactCategory, bool)] = &[
            (
                "Library/Application Support",
                ArtifactCategory::UserData,
                true,
            ),
            ("Library/Caches", ArtifactCategory::Cache, false),
            ("Library/Containers", ArtifactCategory::Container, true),
        ];

        let mut raw_candidates: Vec<(PathBuf, ArtifactCategory, String, bool)> = Vec::new();
        let mut restricted = 0u32;

        for (rel, cat, require_bundle_id) in orphan_roots {
            let dir = home_path.join(rel);
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(err) => {
                    if err.kind() == ErrorKind::PermissionDenied {
                        restricted += 1;
                    }
                    continue;
                }
            };

            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let path_str = path.to_string_lossy().to_string();
                if claimed_cache_paths.contains(&path_str) {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let lower = name.to_ascii_lowercase();

                // Skip Apple, system services, dev toolchains, ShipIt updaters (handled in quick clean), etc.
                if is_orphan_safelisted(&lower)
                    || lower.ends_with(".shipit")
                    || lower.ends_with("-updater")
                {
                    continue;
                }

                // Skip if it matches any installed bundle ID or app token.
                let is_reverse_dns = looks_like_bundle_id(&lower);
                if *require_bundle_id && !is_reverse_dns {
                    continue;
                }
                if matches_installed(
                    &lower,
                    is_reverse_dns,
                    &installed_bundles,
                    &installed_tokens,
                ) {
                    continue;
                }

                let group_key = if is_reverse_dns {
                    lower.clone()
                } else {
                    normalize_name(&lower)
                };
                if group_key.len() < 4 {
                    continue;
                }

                raw_candidates.push((path, *cat, group_key, is_reverse_dns));
            }
        }

        type SizedOrphanEntry = (Option<(String, bool, AssociatedArtifact)>, u32);

        // Compute sizes in parallel; filter out tiny folders (< 2 MB) to keep leftovers high-signal.
        let sized: Vec<SizedOrphanEntry> = raw_candidates
            .into_par_iter()
            .map(|(path, category, group_key, is_reverse_dns)| {
                if self.guard.validate_removable(&path).is_err() {
                    return (None, 0);
                }
                let usage = omm_scanner::calculate_disk_usage(&path);
                if usage.bytes < 2 * 1024 * 1024 {
                    return (None, usage.restricted_dirs);
                }
                let path_str = path.to_string_lossy().to_string();
                let display_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("leftover")
                    .to_string();
                let confidence = if is_reverse_dns {
                    ConfidenceLevel::Exact
                } else {
                    ConfidenceLevel::Heuristic
                };
                let reason = if is_reverse_dns {
                    "未在本机已安装应用中找到对应 Bundle ID".to_string()
                } else {
                    "疑似已卸载应用遗留目录，请人工确认后清理".to_string()
                };
                (
                    Some((
                        group_key,
                        is_reverse_dns,
                        AssociatedArtifact {
                            id: format!("orphan:{path_str}"),
                            path: path_str,
                            display_name,
                            size_bytes: Some(usage.bytes),
                            confidence,
                            category,
                            reason,
                            is_protected: false,
                            requires_admin: false,
                            safe_to_clean: category.is_safe_cache(),
                        },
                    )),
                    usage.restricted_dirs,
                )
            })
            .collect();

        let mut grouped: HashMap<String, (bool, Vec<AssociatedArtifact>)> = HashMap::new();
        for (entry_opt, r) in sized {
            restricted = restricted.saturating_add(r);
            if let Some((key, is_rdns, art)) = entry_opt {
                let slot = grouped.entry(key).or_insert_with(|| (is_rdns, Vec::new()));
                slot.0 = slot.0 || is_rdns;
                slot.1.push(art);
            }
        }

        let mut groups: Vec<OrphanLeftoverGroup> = grouped
            .into_iter()
            .map(|(key, (is_rdns, mut artifacts))| {
                artifacts.sort_by_key(|a| std::cmp::Reverse(a.size_bytes.unwrap_or(0)));
                let total_bytes: u64 = artifacts.iter().map(|a| a.size_bytes.unwrap_or(0)).sum();
                let inferred_name = if is_rdns {
                    humanize_bundle_id(&key)
                } else {
                    artifacts
                        .first()
                        .map(|a| a.display_name.clone())
                        .unwrap_or_else(|| key.clone())
                };
                OrphanLeftoverGroup {
                    id: format!("orphan-group:{key}"),
                    inferred_name,
                    bundle_id: is_rdns.then_some(key),
                    confidence: if is_rdns {
                        ConfidenceLevel::Exact
                    } else {
                        ConfidenceLevel::Heuristic
                    },
                    total_bytes,
                    artifacts,
                }
            })
            .collect();

        groups.sort_by_key(|g| std::cmp::Reverse(g.total_bytes));
        groups.truncate(40);
        (groups, restricted)
    }

    /// Inspects macOS `LaunchAgents`, `LaunchDaemons`, and embedded `LoginItems` associated with `item`.
    pub fn inspect_app_launch_items(&self, item: &SoftwareItem) -> Vec<LaunchItemRecord> {
        let mut records = Vec::new();
        let bundle_lower = item.bundle_id.as_deref().map(str::to_ascii_lowercase);
        let install_lower = item.install_path.to_ascii_lowercase();
        let home = home_dir();

        let (loaded_labels, disabled_overrides) = query_launchctl_user_state();

        let mut scan_dirs: Vec<(PathBuf, LaunchItemScope, bool)> = Vec::new();
        if let Some(ref h) = home {
            scan_dirs.push((
                h.join("Library/LaunchAgents"),
                LaunchItemScope::UserAgent,
                false,
            ));
        }
        scan_dirs.push((
            PathBuf::from("/Library/LaunchAgents"),
            LaunchItemScope::GlobalAgent,
            true,
        ));
        scan_dirs.push((
            PathBuf::from("/Library/LaunchDaemons"),
            LaunchItemScope::GlobalDaemon,
            true,
        ));

        let mut seen_paths = HashSet::new();

        for (dir, scope, requires_admin) in scan_dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("plist"))
                    != Some(true)
                {
                    continue;
                }
                let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&path) else {
                    continue;
                };
                let filename_lower = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();

                let label = dict
                    .get("Label")
                    .and_then(|v| v.as_string())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        path.file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("unknown")
                            .to_string()
                    });
                let label_lower = label.to_ascii_lowercase();

                let mut program_args: Vec<String> = Vec::new();
                if let Some(p) = dict.get("Program").and_then(|v| v.as_string()) {
                    program_args.push(p.to_string());
                }
                if let Some(plist::Value::Array(arr)) = dict.get("ProgramArguments") {
                    for v in arr {
                        if let Some(s) = v.as_string() {
                            program_args.push(s.to_string());
                        }
                    }
                }
                let program = program_args.first().cloned();

                let mut assoc_bundles: Vec<String> = Vec::new();
                match dict.get("AssociatedBundleIdentifiers") {
                    Some(plist::Value::String(s)) => assoc_bundles.push(s.to_ascii_lowercase()),
                    Some(plist::Value::Array(arr)) => {
                        for v in arr {
                            if let Some(s) = v.as_string() {
                                assoc_bundles.push(s.to_ascii_lowercase());
                            }
                        }
                    }
                    _ => {}
                }

                let matches_bundle = bundle_lower.as_deref().is_some_and(|bid| {
                    label_lower == bid
                        || label_lower.starts_with(&format!("{bid}."))
                        || filename_lower.starts_with(&format!("{bid}."))
                        || assoc_bundles
                            .iter()
                            .any(|b| b == bid || b.starts_with(&format!("{bid}.")))
                });
                let matches_path = item.install_path.ends_with(".app")
                    && program_args
                        .iter()
                        .any(|arg| arg.to_ascii_lowercase().starts_with(&install_lower));

                if !(matches_bundle || matches_path) {
                    continue;
                }

                let path_str = path.to_string_lossy().to_string();
                if !seen_paths.insert(path_str.clone()) {
                    continue;
                }

                let run_at_load = dict
                    .get("RunAtLoad")
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false);
                let keep_alive = match dict.get("KeepAlive") {
                    Some(plist::Value::Boolean(b)) => *b,
                    Some(plist::Value::Dictionary(_)) => true,
                    _ => false,
                };
                let plist_disabled = dict
                    .get("Disabled")
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false);
                let is_disabled = disabled_overrides
                    .get(&label)
                    .copied()
                    .unwrap_or(plist_disabled);
                let is_loaded = loaded_labels.contains(&label);

                records.push(LaunchItemRecord {
                    id: format!("launch:{path_str}"),
                    label,
                    plist_path: path_str,
                    scope,
                    program,
                    run_at_load,
                    keep_alive,
                    is_disabled,
                    is_loaded,
                    requires_admin,
                });
            }
        }

        // Also discover embedded LoginItems inside `<App>.app/Contents/Library/LoginItems`
        if item.install_path.ends_with(".app") {
            let login_items_dir =
                PathBuf::from(&item.install_path).join("Contents/Library/LoginItems");
            if let Ok(entries) = fs::read_dir(&login_items_dir) {
                for entry in entries.flatten() {
                    let helper_path = entry.path();
                    if helper_path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("app"))
                        != Some(true)
                    {
                        continue;
                    }
                    let meta = omm_scanner::parse_app_bundle_metadata(&helper_path);
                    let label = meta.bundle_id.or(meta.display_name).unwrap_or_else(|| {
                        helper_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("LoginItem")
                            .to_string()
                    });
                    let path_str = helper_path.to_string_lossy().to_string();
                    let is_loaded = loaded_labels.contains(&label);
                    let is_disabled = disabled_overrides.get(&label).copied().unwrap_or(false);

                    records.push(LaunchItemRecord {
                        id: format!("loginitem:{path_str}"),
                        label,
                        plist_path: path_str,
                        scope: LaunchItemScope::LoginItem,
                        program: meta.executable_name,
                        run_at_load: true,
                        keep_alive: false,
                        is_disabled,
                        is_loaded,
                        requires_admin: false,
                    });
                }
            }
        }

        records.sort_by(|a, b| a.label.cmp(&b.label));
        records
    }
}

fn query_launchctl_user_state() -> (HashSet<String>, HashMap<String, bool>) {
    let mut loaded = HashSet::new();
    let mut disabled = HashMap::new();
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}");
    let Ok(output) = std::process::Command::new("/bin/launchctl")
        .args(["print", &target])
        .output()
    else {
        return (loaded, disabled);
    };
    if !output.status.success() {
        return (loaded, disabled);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut in_services = false;
    let mut in_disabled = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "services = {" {
            in_services = true;
            in_disabled = false;
            continue;
        }
        if trimmed == "disabled services = {" {
            in_disabled = true;
            in_services = false;
            continue;
        }
        if trimmed == "}" {
            in_services = false;
            in_disabled = false;
            continue;
        }
        if in_services {
            // Format: `<pid> <exit> <label>`
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                loaded.insert(parts[2].to_string());
            }
        } else if in_disabled {
            // Format: `"com.example.agent" => enabled` or `=> disabled`
            if let Some((lhs, rhs)) = trimmed.split_once("=>") {
                let lbl = lhs.trim().trim_matches('"').to_string();
                let state = rhs.trim();
                if !lbl.is_empty() {
                    disabled.insert(lbl, state == "disabled");
                }
            }
        }
    }

    (loaded, disabled)
}

#[derive(Debug, Clone)]
struct CandidateSpec {
    category: ArtifactCategory,
    confidence: ConfidenceLevel,
    reason: String,
    known_size: Option<u64>,
}

fn insert_candidate(map: &mut HashMap<PathBuf, CandidateSpec>, path: PathBuf, spec: CandidateSpec) {
    match map.get(&path) {
        Some(existing)
            if existing.confidence == ConfidenceLevel::Exact
                && spec.confidence == ConfidenceLevel::Heuristic => {}
        _ => {
            map.insert(path, spec);
        }
    }
}

fn scan_directory_for_app(
    dir: &Path,
    default_cat: ArtifactCategory,
    bundle_lower: Option<&str>,
    group_lowers: &[String],
    heuristic_keys: &[String],
    peer_bundles: &HashSet<String>,
    out: &mut HashMap<PathBuf, CandidateSpec>,
) -> u32 {
    if !dir.exists() {
        return 0;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => return u32::from(err.kind() == ErrorKind::PermissionDenied),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let lower = name.to_ascii_lowercase();

        // 1. Exact App Group match (for Group Containers)
        if default_cat == ArtifactCategory::GroupContainer
            && group_lowers
                .iter()
                .any(|g| lower == *g || lower.ends_with(&format!(".{g}")))
        {
            insert_candidate(
                out,
                path,
                CandidateSpec {
                    category: ArtifactCategory::GroupContainer,
                    confidence: ConfidenceLevel::Exact,
                    reason: "精确匹配应用 App Group 共享容器".to_string(),
                    known_size: None,
                },
            );
            continue;
        }

        // 2. Exact Bundle ID match
        if let Some(bid) = bundle_lower {
            let is_shipit = default_cat == ArtifactCategory::Cache
                && (lower == format!("{bid}.shipit")
                    || lower.starts_with(&format!("{bid}.shipit.")));
            if is_shipit {
                insert_candidate(
                    out,
                    path,
                    CandidateSpec {
                        category: ArtifactCategory::ShipItUpdater,
                        confidence: ConfidenceLevel::Exact,
                        reason: "精确匹配应用 ShipIt 更新暂存缓存".to_string(),
                        known_size: None,
                    },
                );
                continue;
            }

            let exact_match = lower == bid
                || lower.starts_with(&format!("{bid}."))
                || (default_cat == ArtifactCategory::GroupContainer
                    && (lower.ends_with(&format!(".{bid}"))
                        || lower.contains(&format!(".{bid}."))));
            let owned_by_more_specific_peer = lower != bid
                && peer_bundles.iter().any(|peer| {
                    peer.len() > bid.len()
                        && (lower == *peer
                            || lower.starts_with(&format!("{peer}."))
                            || lower.trim_end_matches(".plist") == *peer)
                });
            if exact_match && !owned_by_more_specific_peer {
                insert_candidate(
                    out,
                    path,
                    CandidateSpec {
                        category: default_cat,
                        confidence: ConfidenceLevel::Exact,
                        reason: format!("精确匹配 Bundle ID ({bid})"),
                        known_size: None,
                    },
                );
                continue;
            }
        }

        // 3. Heuristic app name match (only for non-system user directories; never auto-checked)
        if matches!(
            default_cat,
            ArtifactCategory::Cache
                | ArtifactCategory::Logs
                | ArtifactCategory::UserData
                | ArtifactCategory::Preferences
        ) {
            let norm = normalize_name(name.trim_end_matches(".plist"));
            if norm.len() >= 4 && !is_generic_token(&norm) && heuristic_keys.contains(&norm) {
                insert_candidate(
                    out,
                    path,
                    CandidateSpec {
                        category: default_cat,
                        confidence: ConfidenceLevel::Heuristic,
                        reason: "按应用名称启发式匹配（请人工确认）".to_string(),
                        known_size: None,
                    },
                );
            }
        }
    }
    0
}

fn build_heuristic_keys(item: &SoftwareItem) -> Vec<String> {
    let mut keys = Vec::new();
    let push_if_valid = |raw: &str, out: &mut Vec<String>| {
        let norm = normalize_name(raw);
        if norm.len() >= 4 && !is_generic_token(&norm) && !out.contains(&norm) {
            out.push(norm);
        }
    };
    push_if_valid(&item.name, &mut keys);
    if let Some(stem) = Path::new(&item.install_path)
        .file_stem()
        .and_then(|s| s.to_str())
    {
        push_if_valid(stem, &mut keys);
    }
    if let Some(ref token) = item.brew_token {
        push_if_valid(token, &mut keys);
    }
    keys
}

fn normalize_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn is_generic_token(tok: &str) -> bool {
    matches!(
        tok,
        "apple"
            | "app"
            | "apps"
            | "mac"
            | "macos"
            | "desktop"
            | "client"
            | "helper"
            | "agent"
            | "daemon"
            | "service"
            | "updater"
            | "installer"
            | "cache"
            | "caches"
            | "data"
            | "core"
            | "cloud"
            | "system"
            | "tools"
            | "tool"
            | "utils"
            | "utility"
            | "notes"
            | "music"
            | "maps"
            | "mail"
            | "home"
            | "news"
            | "books"
            | "photos"
            | "preview"
            | "files"
            | "finder"
            | "terminal"
            | "settings"
            | "google"
            | "microsoft"
            | "com"
            | "org"
            | "net"
            | "dev"
    )
}

fn is_orphan_safelisted(lower: &str) -> bool {
    if lower.starts_with("com.apple.")
        || lower.starts_with("group.com.apple.")
        || lower.starts_with("org.swift.")
        || lower.starts_with("com.google.googleupdater")
        || lower.starts_with("apple")
    {
        return true;
    }
    const SAFE_EXACT_OR_PREFIX: &[&str] = &[
        "addressbook",
        "animoji",
        "anthropic",
        "appstore",
        "audiomidisetup",
        "avfoundation",
        "bird",
        "black",
        "callhistorydb",
        "callhistorytransactions",
        "cargo",
        "cef",
        "claude",
        "cloudkit",
        "clouddocs",
        "codesigning",
        "coredata",
        "coreduet",
        "crashreporter",
        "dtrace",
        "differentialprivacy",
        "dock",
        "docker",
        "electron-builder",
        "familycircle",
        "fileprovider",
        "fontconfig",
        "geoservices",
        "go-build",
        "google",
        "googleupdater",
        "homebrew",
        "huggingface",
        "icloud",
        "jetbrains",
        "knowledge",
        "larkshell",
        "mediaremote",
        "metal",
        "microsoft",
        "mobilesync",
        "mozilla",
        "ms-playwright",
        "node-gyp",
        "npm",
        "ohmymac",
        "ollama",
        "openai",
        "orca",
        "passkit",
        "pip",
        "playwright",
        "pnpm",
        "pylint",
        "python",
        "rustup",
        "sentrycrash",
        "sharedfilelist",
        "siri",
        "sirientitycache",
        "spotlight",
        "steam",
        "swiftpm",
        "syncservices",
        "trivy",
        "typescript",
        "unity",
        "uv",
        "yarn",
    ];
    let norm = normalize_name(lower);
    SAFE_EXACT_OR_PREFIX
        .iter()
        .any(|s| lower == *s || lower.starts_with(&format!("{s}.")) || norm == *s)
}

fn looks_like_bundle_id(lower: &str) -> bool {
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    matches!(
        parts[0],
        "com"
            | "org"
            | "net"
            | "io"
            | "dev"
            | "app"
            | "cn"
            | "eu"
            | "me"
            | "ru"
            | "co"
            | "ai"
            | "tv"
            | "us"
    ) && parts.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn matches_installed(
    lower: &str,
    is_rdns: bool,
    installed_bundles: &HashSet<String>,
    installed_tokens: &HashSet<String>,
) -> bool {
    if installed_bundles.contains(lower) {
        return true;
    }
    for bid in installed_bundles {
        if lower.starts_with(&format!("{bid}.")) || bid.starts_with(&format!("{lower}.")) {
            return true;
        }
    }
    let norm = normalize_name(lower);
    if installed_tokens.contains(&norm) {
        return true;
    }
    if is_rdns {
        // Check last segment of reverse-DNS (e.g. `com.figma.desktop` -> `figma` / `desktop`)
        for seg in lower.split('.').skip(1) {
            let sn = normalize_name(seg);
            if sn.len() >= 4 && !is_generic_token(&sn) && installed_tokens.contains(&sn) {
                return true;
            }
        }
    }
    false
}

fn humanize_bundle_id(bid: &str) -> String {
    let parts: Vec<&str> = bid.split('.').collect();
    let candidate = parts
        .iter()
        .rev()
        .find(|p| !is_generic_token(&p.to_ascii_lowercase()) && p.len() >= 2)
        .copied()
        .unwrap_or(bid);
    let mut chars = candidate.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => bid.to_string(),
    }
}

fn expand_tilde(raw: &str, home: Option<&Path>) -> String {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(h) = home
    {
        return h.join(rest).to_string_lossy().to_string();
    }
    raw.to_string()
}

fn is_overly_broad_library_glob(pattern: &str, home: Option<&Path>) -> bool {
    if !pattern.contains('*') && !pattern.contains('?') && !pattern.contains('[') {
        return false;
    }
    let Some(wildcard_pos) = pattern.find(['*', '?', '[']) else {
        return false;
    };
    let static_prefix = pattern[..wildcard_pos]
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let Some(h) = home else { return false };
    let home_lower = h
        .to_string_lossy()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let dangerous_roots = [
        home_lower.clone(),
        format!("{home_lower}/library"),
        format!("{home_lower}/library/caches"),
        format!("{home_lower}/library/logs"),
        format!("{home_lower}/library/preferences"),
        format!("{home_lower}/library/application support"),
        format!("{home_lower}/library/containers"),
        format!("{home_lower}/library/group containers"),
        format!("{home_lower}/library/launchagents"),
        "/library".to_string(),
        "/library/caches".to_string(),
        "/library/application support".to_string(),
        "/applications".to_string(),
    ];
    dangerous_roots.contains(&static_prefix)
}

fn expand_safe_glob(pattern: &str) -> Vec<PathBuf> {
    if pattern.contains("..") {
        return Vec::new();
    }
    if !pattern.contains('*') && !pattern.contains('?') && !pattern.contains('[') {
        return vec![PathBuf::from(pattern)];
    }
    let Ok(entries) = glob::glob(pattern) else {
        return Vec::new();
    };
    entries.flatten().take(64).collect()
}

fn classify_path_category(path: &Path, home: Option<&Path>) -> ArtifactCategory {
    let raw = path.to_string_lossy();
    let lower = raw.to_ascii_lowercase();

    if lower.contains("/library/caches/") {
        if lower.ends_with(".shipit") || lower.ends_with("-updater") {
            return ArtifactCategory::ShipItUpdater;
        }
        return ArtifactCategory::Cache;
    }
    if lower.contains("/library/httpstorages/") || lower.contains("/library/webkit/") {
        return ArtifactCategory::Cache;
    }
    if lower.contains("/library/logs/") {
        return ArtifactCategory::Logs;
    }
    if lower.contains("/library/preferences/") {
        return ArtifactCategory::Preferences;
    }
    if lower.contains("/library/group containers/") {
        return ArtifactCategory::GroupContainer;
    }
    if lower.contains("/library/containers/") {
        return ArtifactCategory::Container;
    }
    if lower.contains("/library/launchdaemons/")
        || lower.contains("/library/privilegedhelpertools/")
    {
        return ArtifactCategory::PrivilegedHelper;
    }
    if lower.contains("/library/launchagents/") {
        return ArtifactCategory::LaunchAgent;
    }
    if let Some(h) = home
        && path.starts_with(h)
    {
        return ArtifactCategory::UserData;
    }
    ArtifactCategory::UserData
}

fn category_sort_rank(cat: ArtifactCategory) -> u8 {
    match cat {
        ArtifactCategory::Cache => 0,
        ArtifactCategory::ShipItUpdater => 1,
        ArtifactCategory::Logs => 2,
        ArtifactCategory::HomebrewCache => 3,
        ArtifactCategory::UserData => 4,
        ArtifactCategory::Container => 5,
        ArtifactCategory::GroupContainer => 6,
        ArtifactCategory::Preferences => 7,
        ArtifactCategory::LaunchAgent => 8,
        ArtifactCategory::PrivilegedHelper => 9,
        ArtifactCategory::AppBinary => 10,
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use omm_domain::BinaryArchitecture;

    #[test]
    fn build_plan_rejects_system_app() {
        let service = UninstallerService::default();
        let safari = SoftwareItem {
            id: "app:/System/Applications/Safari.app".into(),
            name: "Safari".into(),
            bundle_id: Some("com.apple.Safari".into()),
            version: None,
            bundle_version: None,
            source: InstallSource::System,
            install_path: "/System/Applications/Safari.app".into(),
            resolved_path: None,
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: None,
            is_protected: true,
            brew_token: None,
            brew_tap: None,
            installed_on_request: None,
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: vec![],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: false,
        };

        assert!(service.build_plan(safari).is_err());
    }

    #[test]
    fn orphan_safelist_protects_apple_and_toolchains() {
        assert!(is_orphan_safelisted("com.apple.safari"));
        assert!(is_orphan_safelisted("homebrew"));
        assert!(is_orphan_safelisted("jetbrains"));
        assert!(!is_orphan_safelisted("com.figma.desktop"));
        assert!(looks_like_bundle_id("com.figma.desktop"));
        assert!(!looks_like_bundle_id("randomfolder"));
    }
}
