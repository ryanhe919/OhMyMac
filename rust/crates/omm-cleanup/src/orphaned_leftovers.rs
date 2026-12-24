use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    calculate_path_size_bytes, days_since, discover_app_bundles, list_child_directories,
    mtime_epoch_secs, now_epoch_secs, read_app_bundle_plist_info,
};
use rayon::prelude::*;

use crate::active_guard::ActiveUsageSnapshot;

const MIN_ORPHAN_BYTES: u64 = 5 * 1_048_576; // 5 MB

/// System, Apple, developer toolchain, and well-known shared runtime namespaces that should NEVER
/// be flagged as orphaned app leftovers.
const ALLOWLIST_EXACT_LOWER: &[&str] = &[
    "apple",
    "clouddocs",
    "addressbook",
    "mail",
    "safari",
    "calendars",
    "messages",
    "dock",
    "mobilesync",
    "knowledge",
    "fileprovider",
    "crashreporter",
    "callhistorydb",
    "callhistorytransactions",
    "caches",
    "ohmymac",
    "homebrew",
    "pip",
    "uv",
    "pypoetry",
    "yarn",
    "pnpm",
    "cocoapods",
    "ms-playwright",
    "google",
    "mozilla",
    "firefox",
    "microsoft",
    "adobe",
    "jetbrains",
    "docker",
    "orbstack",
    "colima",
    "rancher-desktop",
    "code",
    "cursor",
    "windsurf",
    "orca",
    "claude",
    "codex",
    "chatgpt",
    "openai",
    "anthropic",
    "surge",
    "tailscale",
    "raycast",
    "1password",
    "icloud",
    "syncservices",
    "accounts",
    "assistant",
    "biome",
    "coredata",
    "differentialprivacy",
    "faces",
    "familycircle",
    "group containers",
    "homed",
    "identityservices",
    "imessage",
    "itunes",
    "metadata",
    "network",
    "passkit",
    "photolibrary",
    "preferences",
    "proactive",
    "quick look",
    "reminders",
    "sharing",
    "siri",
    "spotlight",
    "suggestions",
    "systempreferences",
    "translation",
    "trial",
    "voice",
    "webkit",
    "xctest",
    "xcode",
    "developer",
];

const ALLOWLIST_PREFIX_LOWER: &[&str] = &[
    "com.apple.",
    "group.com.apple.",
    "org.swift.",
    "dev.ohmymac",
    "com.google.",
    "com.microsoft.",
    "com.jetbrains.",
    "com.adobe.",
    "com.docker.",
    "dev.kdrag0n.macvirt",
    "com.nssurge.",
    "io.tailscale.",
    "com.anthropic.",
    "com.openai.",
];

pub fn scan_orphaned_leftovers(
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    let installed = collect_installed_app_signatures(&home);
    scan_orphaned_leftovers_in(&home, &installed, config, active_guard, MIN_ORPHAN_BYTES)
}

#[derive(Debug, Default)]
pub struct InstalledSignatures {
    pub bundle_ids_lower: HashSet<String>,
    pub normalized_names: HashSet<String>,
    pub vendor_tokens: HashSet<String>,
}

impl InstalledSignatures {
    fn matches_entry(&self, entry_name: &str) -> bool {
        let lower = entry_name.to_lowercase();
        let trimmed_state = lower.strip_suffix(".savedstate").unwrap_or(&lower);

        if self.bundle_ids_lower.contains(trimmed_state) {
            return true;
        }
        // Prefix match for helper/group bundle IDs of an installed app
        for bid in &self.bundle_ids_lower {
            if trimmed_state.starts_with(&format!("{bid}."))
                || bid.starts_with(&format!("{trimmed_state}."))
            {
                return true;
            }
        }

        let norm = normalize_token(trimmed_state);
        if norm.len() >= 3 && self.normalized_names.contains(&norm) {
            return true;
        }
        // Reverse-DNS last segment match (e.g. "com.acme.WidgetApp" -> "widgetapp")
        if let Some(last) = trimmed_state.rsplit('.').next() {
            let last_norm = normalize_token(last);
            if last_norm.len() >= 3 && self.normalized_names.contains(&last_norm) {
                return true;
            }
        }
        false
    }
}

fn collect_installed_app_signatures(home: &Path) -> InstalledSignatures {
    let mut sigs = InstalledSignatures::default();
    let app_roots = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/Applications/Utilities"),
        PathBuf::from("/System/Applications"),
        PathBuf::from("/System/Applications/Utilities"),
        home.join("Applications"),
    ];

    for discovered in discover_app_bundles(&app_roots) {
        let bundle = &discovered.path;
        if let Some(stem) = bundle.file_stem().and_then(|s| s.to_str()) {
            let norm = normalize_token(stem);
            if !norm.is_empty() {
                sigs.normalized_names.insert(norm);
            }
        }
        if let Some(info) = read_app_bundle_plist_info(bundle) {
            if let Some(bid) = info.bundle_id {
                let lower = bid.to_lowercase();
                if let Some(last) = lower.rsplit('.').next() {
                    let norm = normalize_token(last);
                    if norm.len() >= 3 {
                        sigs.normalized_names.insert(norm);
                    }
                }
                sigs.bundle_ids_lower.insert(lower);
            }
            if let Some(dn) = info.display_name {
                let norm = normalize_token(&dn);
                if !norm.is_empty() {
                    sigs.normalized_names.insert(norm);
                }
            }
        }
    }

    // Also include Homebrew Cask names so CLI-installed tools aren't flagged
    for (cask_name, _) in list_child_directories(Path::new("/opt/homebrew/Caskroom")) {
        let norm = normalize_token(&cask_name);
        if !norm.is_empty() {
            sigs.normalized_names.insert(norm);
        }
    }

    sigs
}

pub fn scan_orphaned_leftovers_in(
    home: &Path,
    installed: &InstalledSignatures,
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let scan_roots = [
        (
            "Application Support",
            home.join("Library/Application Support"),
        ),
        ("Caches", home.join("Library/Caches")),
        ("Containers", home.join("Library/Containers")),
        (
            "Saved Application State",
            home.join("Library/Saved Application State"),
        ),
        ("HTTPStorages", home.join("Library/HTTPStorages")),
    ];

    let mut candidate_dirs: Vec<(&'static str, String, PathBuf)> = Vec::new();
    for (loc_label, root) in scan_roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || is_allowlisted(name) {
                continue;
            }
            let path_str = path.to_string_lossy().to_string();
            if config.is_ignored(&path_str) {
                continue;
            }
            if installed.matches_entry(name) {
                continue;
            }
            candidate_dirs.push((loc_label, name.to_string(), path));
        }
    }

    let mut items: Vec<CleanupItem> = candidate_dirs
        .into_par_iter()
        .filter_map(|(loc_label, name, path)| {
            // Skip if any running process / Launchd service references this directory
            if active_guard.is_path_in_use(&path).is_some() {
                return None;
            }
            let size_bytes = calculate_path_size_bytes(&path);
            if size_bytes < min_bytes {
                return None;
            }
            let path_str = path.to_string_lossy().to_string();
            let mtime = mtime_epoch_secs(&path);
            let inactive = mtime.map(|ts| days_since(ts, now));

            Some(CleanupItem {
                id: format!("orphan:{path_str}"),
                category: CleanupCategory::OrphanedAppLeftovers,
                subcategory: format!("Library/{loc_label}"),
                title: name.clone(),
                target_path: path_str.clone(),
                resource_id: path_str,
                size_bytes,
                last_modified_epoch_secs: mtime,
                inactive_days: inactive,
                risk: CleanupRiskLevel::ReviewRequired,
                action: CleanupActionKind::MoveToTrash,
                recommended_selected: false,
                reason: format!(
                    "在 ~/Library/{loc_label} 中发现疑似已卸载应用残留（未匹配本机已安装应用，启发式检测请人工确认）"
                ),
                rebuild_hint: Some("移入废纸篓可随时还原；若该目录属于独立 CLI 工具请点「加入忽略名单」".to_string()),
                group_id: None,
                group_title: None,
                is_group_primary: false,
                project_root: None,
                protection_reason: None,
                metadata_notes: vec![
                    format!("位置：~/Library/{loc_label}"),
                    "置信度：启发式（需人工复核）".to_string(),
                ],
            })
        })
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items.truncate(80);
    items
}

fn is_allowlisted(name: &str) -> bool {
    let lower = name.to_lowercase();
    if ALLOWLIST_EXACT_LOWER.contains(&lower.as_str()) {
        return true;
    }
    if ALLOWLIST_PREFIX_LOWER.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    // Skip UUID-only or Apple system helper directories
    if lower.starts_with("apple ") || lower.contains("apple.") {
        return true;
    }
    false
}

fn normalize_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}
