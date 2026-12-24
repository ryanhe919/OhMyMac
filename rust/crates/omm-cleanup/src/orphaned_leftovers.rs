//! 疑似已卸载应用残留目录的启发式扫描与白名单保护。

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

const MIN_ORPHAN_BYTES: u64 = 5 * 1_048_576; // 疑似残留目录纳入扫描的最小体积阈值
const MAX_ORPHAN_RESULTS: usize = 80; // 疑似残留目录扫描返回的最大条目数

const ALLOWLIST_EXACT_LOWER: &[&str] = &[
    // 系统与常用工具链精确名称白名单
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
    // 系统与常见厂商命名空间前缀白名单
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

/// 存储本机已安装应用程序的标识与名称签名集合。
#[derive(Debug, Default)]
pub struct InstalledSignatures {
    pub bundle_ids_lower: HashSet<String>,
    pub normalized_names: HashSet<String>,
    pub vendor_tokens: HashSet<String>,
}

/// 描述单个待评估的疑似残留候选目录。
struct OrphanCandidate {
    loc_label: &'static str,
    name: String,
    path: PathBuf,
}

impl InstalledSignatures {
    /// 判断指定目录名是否与任一已安装应用的标识或名称匹配。
    fn matches_entry(&self, entry_name: &str) -> bool {
        let lower = entry_name.to_lowercase();
        let trimmed_state = lower.strip_suffix(".savedstate").unwrap_or(&lower);

        if self.bundle_ids_lower.contains(trimmed_state) {
            return true;
        }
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
        if let Some(last) = trimmed_state.rsplit('.').next() {
            let last_norm = normalize_token(last);
            if last_norm.len() >= 3 && self.normalized_names.contains(&last_norm) {
                return true;
            }
        }
        false
    }
}

/// 扫描当前用户主目录下疑似已卸载应用的残留目录。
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

/// 在指定主目录、已安装签名与最小体积阈值下扫描疑似残留目录。
pub fn scan_orphaned_leftovers_in(
    home: &Path,
    installed: &InstalledSignatures,
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let candidates = collect_orphan_candidates(home, installed, config);

    let mut items: Vec<CleanupItem> = candidates
        .into_par_iter()
        .filter_map(|cand| build_orphan_item(cand, active_guard, min_bytes, now))
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items.truncate(MAX_ORPHAN_RESULTS);
    items
}

/// 采集本机已安装应用及包管理软件的名称与标识签名集合。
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
        insert_bundle_signatures(&discovered.path, &mut sigs);
    }

    for (cask_name, _) in list_child_directories(Path::new("/opt/homebrew/Caskroom")) {
        let norm = normalize_token(&cask_name);
        if !norm.is_empty() {
            sigs.normalized_names.insert(norm);
        }
    }

    sigs
}

/// 提取单个应用程序包对应的名称与标识符并写入签名集合。
fn insert_bundle_signatures(bundle: &Path, sigs: &mut InstalledSignatures) {
    if let Some(stem) = bundle.file_stem().and_then(|s| s.to_str()) {
        let norm = normalize_token(stem);
        if !norm.is_empty() {
            sigs.normalized_names.insert(norm);
        }
    }
    let Some(info) = read_app_bundle_plist_info(bundle) else {
        return;
    };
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

/// 收集用户资源库常见子目录中未命中白名单及已安装应用的候选目录。
fn collect_orphan_candidates(
    home: &Path,
    installed: &InstalledSignatures,
    config: &CleanupConfig,
) -> Vec<OrphanCandidate> {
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

    let mut candidates = Vec::new();
    for (loc_label, root) in scan_roots {
        collect_root_orphan_candidates(loc_label, &root, installed, config, &mut candidates);
    }
    candidates
}

/// 遍历单个资源库子根目录并追加未匹配的候选残留目录。
fn collect_root_orphan_candidates(
    loc_label: &'static str,
    root: &Path,
    installed: &InstalledSignatures,
    config: &CleanupConfig,
    out: &mut Vec<OrphanCandidate>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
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
        if config.is_ignored(&path.to_string_lossy()) || installed.matches_entry(name) {
            continue;
        }
        out.push(OrphanCandidate {
            loc_label,
            name: name.to_string(),
            path,
        });
    }
}

/// 校验候选目录活跃状态与体积并构造残留清理项。
fn build_orphan_item(
    cand: OrphanCandidate,
    active_guard: &ActiveUsageSnapshot,
    min_bytes: u64,
    now: i64,
) -> Option<CleanupItem> {
    if active_guard.is_path_in_use(&cand.path).is_some() {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(&cand.path);
    if size_bytes < min_bytes {
        return None;
    }
    let path_str = cand.path.to_string_lossy().to_string();
    let mtime = mtime_epoch_secs(&cand.path);
    let inactive = mtime.map(|ts| days_since(ts, now));

    Some(CleanupItem {
        id: format!("orphan:{path_str}"),
        category: CleanupCategory::OrphanedAppLeftovers,
        subcategory: format!("Library/{}", cand.loc_label),
        title: cand.name,
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: inactive,
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: format!(
            "在 ~/Library/{} 中发现疑似已卸载应用残留（未匹配本机已安装应用，启发式检测请人工确认）",
            cand.loc_label
        ),
        rebuild_hint: Some(
            "移入废纸篓可随时还原；若该目录属于独立 CLI 工具请点「加入忽略名单」".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("位置：~/Library/{}", cand.loc_label),
            "置信度：启发式（需人工复核）".to_string(),
        ],
    })
}

/// 判断目录名称是否属于受保护的系统或已知生态白名单。
fn is_allowlisted(name: &str) -> bool {
    let lower = name.to_lowercase();
    if ALLOWLIST_EXACT_LOWER.contains(&lower.as_str()) {
        return true;
    }
    if ALLOWLIST_PREFIX_LOWER.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    lower.starts_with("apple ") || lower.contains("apple.")
}

/// 将名称文本归一化为仅含小写字母和数字的比对标识。
fn normalize_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}
