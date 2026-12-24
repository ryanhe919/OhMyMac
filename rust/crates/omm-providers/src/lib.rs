use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use omm_domain::{
    BinaryArchitecture, DomainError, InstallSource, MacOsSafetyGuard, SafetyGuard, SoftwareItem,
    SoftwareProvider, compare_versions,
};
use rayon::prelude::*;
use serde_json::Value;

/// Discovers macOS `.app` bundles from `/Applications`, `~/Applications`, and `/System/Applications`
/// (including 1-level nested folders such as `Utilities/` and `PlayCover/`).
#[derive(Debug, Default)]
pub struct AppBundleProvider {
    roots: Vec<PathBuf>,
}

impl AppBundleProvider {
    pub fn default_macos() -> Self {
        let mut roots = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home).join("Applications"));
        }
        Self { roots }
    }

    pub fn with_roots(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }
}

#[async_trait]
impl SoftwareProvider for AppBundleProvider {
    fn id(&self) -> &'static str {
        "app_bundle"
    }

    fn display_name(&self) -> &'static str {
        "macOS 应用程序 (.app / 系统 / App Store)"
    }

    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        let roots = self.roots.clone();
        let items = tokio::task::spawn_blocking(move || {
            let discovered = omm_scanner::discover_app_bundles(&roots);
            let guard = MacOsSafetyGuard;

            discovered
                .into_par_iter()
                .map(|app| {
                    let display_path = app.path;
                    let canonical_path = app.resolved_path.as_deref().unwrap_or(&display_path);
                    let meta = omm_scanner::parse_app_bundle_metadata(canonical_path);

                    let fallback_name = display_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Unknown App")
                        .to_string();
                    let name = meta.display_name.unwrap_or(fallback_name);

                    let path_str = display_path.to_string_lossy().to_string();
                    let resolved_str = app
                        .resolved_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().to_string());

                    let is_system = path_str.starts_with("/System/")
                        || resolved_str
                            .as_deref()
                            .is_some_and(|r| r.starts_with("/System/"));
                    let is_protected = is_system || guard.validate_removable(&display_path).is_err();

                    let source = if is_system {
                        InstallSource::System
                    } else if meta.is_app_store {
                        InstallSource::AppStore
                    } else {
                        InstallSource::AppBundle
                    };

                    let arch = omm_scanner::detect_app_architecture(
                        canonical_path,
                        meta.executable_name.as_deref(),
                    );
                    let disk_usage = omm_scanner::calculate_disk_usage(canonical_path);
                    let last_used = omm_scanner::file_mtime_epoch(canonical_path);

                    SoftwareItem {
                        id: format!("app:{path_str}"),
                        name,
                        bundle_id: meta.bundle_id,
                        version: meta.version,
                        bundle_version: meta.bundle_version,
                        source,
                        install_path: path_str,
                        resolved_path: resolved_str,
                        architecture: arch,
                        disk_bytes: Some(disk_usage.bytes),
                        is_protected,
                        brew_token: None,
                        brew_tap: None,
                        installed_on_request: None,
                        is_pinned: false,
                        mas_app_id: None,
                        sparkle_feed_url: meta.sparkle_feed_url,
                        sparkle_public_ed_key: meta.sparkle_public_ed_key,
                        cask_zap_paths: Vec::new(),
                        last_used_epoch: last_used,
                        app_group_ids: meta.app_group_ids,
                        requires_admin_upgrade: false,
                    }
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: self.id().to_string(),
            message: err.to_string(),
        })?;

        Ok(items)
    }
}

/// Parsed metadata from a Homebrew Cask `INSTALL_RECEIPT.json`.
#[derive(Debug, Clone, Default)]
pub struct CaskReceiptMetadata {
    pub token: String,
    pub tap: Option<String>,
    pub version: Option<String>,
    pub installed_on_request: Option<bool>,
    pub app_names: Vec<String>,
    pub zap_paths: Vec<String>,
    pub arch: BinaryArchitecture,
    pub requires_admin_upgrade: bool,
}

/// Fast-path Homebrew metadata provider reading Cellar and Caskroom receipts directly.
#[derive(Debug, Clone)]
pub struct HomebrewProvider {
    prefixes: Vec<PathBuf>,
}

impl HomebrewProvider {
    pub fn default_apple_silicon() -> Self {
        let mut prefixes = Vec::new();
        let arm = PathBuf::from("/opt/homebrew");
        let intel = PathBuf::from("/usr/local");
        if arm.exists() {
            prefixes.push(arm);
        }
        if intel.join("Cellar").exists() || intel.join("Caskroom").exists() {
            prefixes.push(intel);
        }
        if prefixes.is_empty() {
            prefixes.push(PathBuf::from("/opt/homebrew"));
        }
        Self { prefixes }
    }

    pub fn with_prefix(prefix: PathBuf) -> Self {
        Self {
            prefixes: vec![prefix],
        }
    }

    /// Locates the `brew` binary on macOS (Apple Silicon first, Intel fallback).
    pub fn find_brew_binary() -> Option<PathBuf> {
        for candidate in ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    /// Locates the `mas` CLI binary on macOS when installed.
    pub fn find_mas_binary() -> Option<PathBuf> {
        for candidate in ["/opt/homebrew/bin/mas", "/usr/local/bin/mas"] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    /// Lists installed Mac App Store app IDs mapped by normalized app name via `mas list` (fast, bounded).
    pub fn list_mas_installed_map() -> HashMap<String, u64> {
        let Some(mas_bin) = Self::find_mas_binary() else {
            return HashMap::new();
        };
        let Ok(output) = std::process::Command::new(mas_bin)
            .arg("list")
            .output()
        else {
            return HashMap::new();
        };
        if !output.status.success() {
            return HashMap::new();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_mas_list_output(&stdout)
    }

    fn detect_pinned_names(prefixes: &[PathBuf]) -> HashSet<String> {
        let mut pinned = HashSet::new();
        for prefix in prefixes {
            let pinned_dir = prefix.join("var/homebrew/pinned");
            if let Ok(entries) = fs::read_dir(pinned_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        pinned.insert(name.to_ascii_lowercase());
                    }
                }
            }
        }
        pinned
    }
}

#[async_trait]
impl SoftwareProvider for HomebrewProvider {
    fn id(&self) -> &'static str {
        "homebrew"
    }

    fn display_name(&self) -> &'static str {
        "Homebrew (Formula & Cask)"
    }

    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        let prefixes = self.prefixes.clone();
        let items = tokio::task::spawn_blocking(move || {
            let mut formulae_dirs = Vec::new();
            let mut cask_dirs = Vec::new();
            let mut seen_formula = HashSet::new();
            let mut seen_cask = HashSet::new();

            for prefix in &prefixes {
                for (name, path) in omm_scanner::list_child_directories(&prefix.join("Cellar")) {
                    if seen_formula.insert(name.clone()) {
                        formulae_dirs.push((name, path));
                    }
                }
                for (name, path) in omm_scanner::list_child_directories(&prefix.join("Caskroom")) {
                    if seen_cask.insert(name.clone()) {
                        cask_dirs.push((name, path));
                    }
                }
            }

            let pinned_set = Self::detect_pinned_names(&prefixes);

            let formula_items: Vec<SoftwareItem> = formulae_dirs
                .into_par_iter()
                .map(|(name, path)| parse_formula_item(name, path, &pinned_set))
                .collect();

            let cask_items: Vec<SoftwareItem> = cask_dirs
                .into_par_iter()
                .map(|(token, path)| parse_cask_item(token, path, &pinned_set))
                .collect();

            let mut all = Vec::with_capacity(formula_items.len() + cask_items.len());
            all.extend(formula_items);
            all.extend(cask_items);
            all
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: self.id().to_string(),
            message: err.to_string(),
        })?;

        Ok(items)
    }
}

fn parse_formula_item(
    name: String,
    cellar_path: PathBuf,
    pinned_set: &HashSet<String>,
) -> SoftwareItem {
    let mut versions = omm_scanner::list_child_directories(&cellar_path);
    versions.sort_by(|a, b| compare_versions(&a.0, &b.0));

    let (latest_version, latest_dir) = versions
        .pop()
        .map(|(v, p)| (Some(v), Some(p)))
        .unwrap_or((None, None));

    let mut installed_on_request = None;
    let mut brew_tap = None;
    let mut arch = BinaryArchitecture::AppleSilicon;
    let mut last_used = omm_scanner::file_mtime_epoch(&cellar_path);

    if let Some(ref ver_dir) = latest_dir {
        let receipt_path = ver_dir.join("INSTALL_RECEIPT.json");
        if let Ok(raw) = fs::read_to_string(&receipt_path) {
            if let Ok(json) = serde_json::from_str::<Value>(&raw) {
                installed_on_request = json
                    .get("installed_on_request")
                    .and_then(|v| v.as_bool());
                brew_tap = json
                    .pointer("/source/tap")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                if let Some(t) = json.get("time").and_then(|v| v.as_u64()) {
                    last_used = Some(t);
                }
                if let Some(a) = json.get("arch").and_then(|v| v.as_str()) {
                    arch = parse_brew_arch(a);
                }
            }
        }
    }

    let disk_usage = omm_scanner::calculate_disk_usage(&cellar_path);
    let is_pinned = pinned_set.contains(&name.to_ascii_lowercase());

    SoftwareItem {
        id: format!("brew:formula:{name}"),
        name: name.clone(),
        bundle_id: None,
        version: latest_version,
        bundle_version: None,
        source: InstallSource::HomebrewFormula,
        install_path: cellar_path.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: arch,
        disk_bytes: Some(disk_usage.bytes),
        is_protected: false,
        brew_token: Some(name),
        brew_tap,
        installed_on_request,
        is_pinned,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: last_used,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
    }
}

fn parse_cask_item(
    token: String,
    cask_path: PathBuf,
    pinned_set: &HashSet<String>,
) -> SoftwareItem {
    let receipt = parse_cask_receipt(&token, &cask_path);
    let mut child_versions = omm_scanner::list_child_directories(&cask_path);
    child_versions.sort_by(|a, b| compare_versions(&a.0, &b.0));
    let fallback_version = child_versions.pop().map(|(ver, _)| ver);
    let version = receipt.version.or(fallback_version);
    let disk_usage = omm_scanner::calculate_disk_usage(&cask_path);
    let last_used = omm_scanner::file_mtime_epoch(&cask_path);
    let is_pinned = pinned_set.contains(&token.to_ascii_lowercase());

    SoftwareItem {
        id: format!("brew:cask:{token}"),
        name: token.clone(),
        bundle_id: None,
        version,
        bundle_version: None,
        source: InstallSource::HomebrewCask,
        install_path: cask_path.to_string_lossy().to_string(),
        resolved_path: receipt.app_names.first().cloned(),
        architecture: receipt.arch,
        disk_bytes: Some(disk_usage.bytes),
        is_protected: false,
        brew_token: Some(token),
        brew_tap: receipt.tap,
        installed_on_request: receipt.installed_on_request.or(Some(true)),
        is_pinned,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: receipt.zap_paths,
        last_used_epoch: last_used,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: receipt.requires_admin_upgrade,
    }
}

/// Parses Homebrew 4.x–6.x `Caskroom/<token>/.metadata/INSTALL_RECEIPT.json` to extract
/// installed version, linked `.app` bundle names, and official `zap` cleanup paths.
pub fn parse_cask_receipt(token: &str, cask_dir: &Path) -> CaskReceiptMetadata {
    let mut info = CaskReceiptMetadata {
        token: token.to_string(),
        arch: BinaryArchitecture::Unknown,
        ..Default::default()
    };

    let receipt_path = cask_dir.join(".metadata/INSTALL_RECEIPT.json");
    let Ok(raw) = fs::read_to_string(&receipt_path) else {
        return info;
    };
    let Ok(json) = serde_json::from_str::<Value>(&raw) else {
        return info;
    };

    info.installed_on_request = json.get("installed_on_request").and_then(|v| v.as_bool());
    info.tap = json
        .pointer("/source/tap")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    info.version = json
        .pointer("/source/version")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    if let Some(arch) = json.get("arch").and_then(|v| v.as_str()) {
        info.arch = parse_brew_arch(arch);
    }

    if let Some(artifacts) = json.get("uninstall_artifacts").and_then(|v| v.as_array()) {
        for entry in artifacts {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            if let Some(apps) = obj.get("app").and_then(|v| v.as_array()) {
                for app in apps {
                    if let Some(app_name) = app.as_str() {
                        info.app_names.push(app_name.to_string());
                    } else if let Some(pair) = app.as_array() {
                        if let Some(target) = pair
                            .get(1)
                            .and_then(|v| v.get("target"))
                            .and_then(|v| v.as_str())
                        {
                            info.app_names.push(target.to_string());
                        } else if let Some(first) = pair.first().and_then(|v| v.as_str()) {
                            info.app_names.push(first.to_string());
                        }
                    }
                }
            }
            if obj.contains_key("pkg") || obj.contains_key("installer") {
                info.requires_admin_upgrade = true;
            }
            if let Some(uninstall_entries) = obj.get("uninstall").and_then(|v| v.as_array()) {
                for u in uninstall_entries {
                    if uninstall_entry_requires_admin(u) {
                        info.requires_admin_upgrade = true;
                    }
                }
            }
            if let Some(zap_entries) = obj.get("zap").and_then(|v| v.as_array()) {
                for zap_entry in zap_entries {
                    extract_zap_paths(zap_entry, &mut info.zap_paths);
                }
            }
        }
    }

    // Deduplicate zap paths while preserving order.
    let mut seen = HashSet::new();
    info.zap_paths.retain(|p| seen.insert(p.clone()));
    info
}

fn uninstall_entry_requires_admin(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.contains_key("pkgutil")
        || obj.contains_key("script")
        || obj.contains_key("early_script")
        || obj.contains_key("kext")
    {
        return true;
    }
    for key in ["delete", "rmdir"] {
        if let Some(field) = obj.get(key) {
            let mut paths = Vec::new();
            match field {
                Value::String(s) => paths.push(s.as_str()),
                Value::Array(arr) => {
                    for v in arr {
                        if let Some(s) = v.as_str() {
                            paths.push(s);
                        }
                    }
                }
                _ => {}
            }
            if paths
                .iter()
                .any(|p| p.starts_with("/Library/") || p.starts_with("/usr/") || p.starts_with("/etc/"))
            {
                return true;
            }
        }
    }
    false
}

/// Only collects `trash` and `delete` entries from Cask `zap` stanzas.
/// Intentionally excludes `rmdir` because Cask `rmdir` stanzas routinely point to shared
/// vendor parent directories (e.g. `~/Library/Application Support/Google` or `JetBrains`).
fn extract_zap_paths(value: &Value, out: &mut Vec<String>) {
    let Some(obj) = value.as_object() else {
        return;
    };
    for key in ["trash", "delete"] {
        if let Some(field) = obj.get(key) {
            match field {
                Value::String(s) => out.push(s.clone()),
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            out.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn parse_mas_list_output(stdout: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(id_str) = parts.next() else { continue };
        let Ok(app_id) = id_str.parse::<u64>() else { continue };
        let Some(rest) = parts.next() else { continue };
        let rest = rest.trim();
        // Strip trailing ` (version)` from `mas list` lines, e.g. `497799835  Xcode  (16.2)`
        let name = match rest.rfind('(') {
            Some(idx) if rest.ends_with(')') => rest[..idx].trim(),
            _ => rest,
        };
        if !name.is_empty() {
            map.insert(name.to_ascii_lowercase(), app_id);
        }
    }
    map
}

fn parse_brew_arch(raw: &str) -> BinaryArchitecture {
    match raw.to_ascii_lowercase().as_str() {
        "arm64" | "aarch64" => BinaryArchitecture::AppleSilicon,
        "x86_64" | "intel" => BinaryArchitecture::Intel,
        "universal" => BinaryArchitecture::Universal,
        "all" => BinaryArchitecture::ArchIndependent,
        _ => BinaryArchitecture::Unknown,
    }
}

/// Merges Homebrew Cask entries with their corresponding `.app` bundles so an app installed
/// via `brew install --cask` appears once with its real icon, APFS size, `Info.plist` metadata,
/// newer version (preventing false outdated drift after in-app Sparkle self-update), and official
/// Cask `zap` cleanup paths.
pub fn merge_software_items(items: Vec<SoftwareItem>) -> Vec<SoftwareItem> {
    let mut apps_by_filename: HashMap<String, usize> = HashMap::new();
    let mut merged: Vec<SoftwareItem> = Vec::with_capacity(items.len());
    let mut deferred_casks: Vec<SoftwareItem> = Vec::new();

    for item in items {
        if item.source == InstallSource::HomebrewCask {
            deferred_casks.push(item);
        } else {
            if matches!(
                item.source,
                InstallSource::AppBundle | InstallSource::AppStore | InstallSource::System
            ) {
                if let Some(fname) = Path::new(&item.install_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                {
                    apps_by_filename.insert(fname.to_ascii_lowercase(), merged.len());
                }
            }
            merged.push(item);
        }
    }

    for mut cask in deferred_casks {
        let linked_app_name = cask.resolved_path.take();
        let matched_idx = linked_app_name
            .as_deref()
            .and_then(|name| {
                let fname = Path::new(name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(name);
                apps_by_filename.get(&fname.to_ascii_lowercase()).copied()
            });

        if let Some(idx) = matched_idx {
            let app = &mut merged[idx];
            // Never downgrade a protected system app.
            if !app.is_protected {
                app.source = InstallSource::HomebrewCask;
            }
            app.brew_token = cask.brew_token;
            app.brew_tap = cask.brew_tap;
            app.installed_on_request = cask.installed_on_request;
            app.is_pinned = cask.is_pinned;
            app.cask_zap_paths = cask.cask_zap_paths;
            app.requires_admin_upgrade = cask.requires_admin_upgrade;

            // Keep the newer version between real Info.plist and Caskroom receipt
            // (fixes real-world drift such as iTerm 3.7.10 Sparkle self-update vs Caskroom 3.6.11).
            app.version = match (&app.version, &cask.version) {
                (Some(app_ver), Some(cask_ver)) => {
                    if compare_versions(app_ver, cask_ver).is_ge() {
                        Some(app_ver.clone())
                    } else {
                        Some(cask_ver.clone())
                    }
                }
                (Some(v), None) | (None, Some(v)) => Some(v.clone()),
                (None, None) => None,
            };
        } else {
            // Standalone `.pkg` or CLI-only cask (e.g. `zerotier-one`, `prosys-opc-ua-browser`).
            merged.push(cask);
        }
    }

    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_cask_with_matching_app_and_keeps_newer_self_updated_version() {
        let app = SoftwareItem {
            id: "app:/Applications/iTerm.app".into(),
            name: "iTerm".into(),
            bundle_id: Some("com.googlecode.iterm2".into()),
            version: Some("3.7.10".into()),
            bundle_version: Some("3.7.10".into()),
            source: InstallSource::AppBundle,
            install_path: "/Applications/iTerm.app".into(),
            resolved_path: None,
            architecture: BinaryArchitecture::Universal,
            disk_bytes: Some(120_000_000),
            is_protected: false,
            brew_token: None,
            brew_tap: None,
            installed_on_request: None,
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: Some("https://iterm2.com/appcasts/final_modern.xml".into()),
            sparkle_public_ed_key: None,
            cask_zap_paths: vec![],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: false,
        };
        let cask = SoftwareItem {
            id: "brew:cask:iterm2".into(),
            name: "iterm2".into(),
            bundle_id: None,
            version: Some("3.6.11".into()),
            bundle_version: None,
            source: InstallSource::HomebrewCask,
            install_path: "/opt/homebrew/Caskroom/iterm2".into(),
            resolved_path: Some("iTerm.app".into()),
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: Some(1_000_000),
            is_protected: false,
            brew_token: Some("iterm2".into()),
            brew_tap: Some("homebrew/cask".into()),
            installed_on_request: Some(true),
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: vec!["~/Library/Preferences/com.googlecode.iterm2.plist".into()],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: false,
        };

        let merged = merge_software_items(vec![app, cask]);
        assert_eq!(merged.len(), 1);
        let item = &merged[0];
        assert_eq!(item.source, InstallSource::HomebrewCask);
        assert_eq!(item.brew_token.as_deref(), Some("iterm2"));
        assert_eq!(item.version.as_deref(), Some("3.7.10"));
        assert_eq!(item.install_path, "/Applications/iTerm.app");
        assert_eq!(item.cask_zap_paths.len(), 1);
    }

    #[test]
    fn keeps_pkg_cask_without_matching_app() {
        let pkg_cask = SoftwareItem {
            id: "brew:cask:zerotier-one".into(),
            name: "zerotier-one".into(),
            bundle_id: None,
            version: Some("1.16.2".into()),
            bundle_version: None,
            source: InstallSource::HomebrewCask,
            install_path: "/opt/homebrew/Caskroom/zerotier-one".into(),
            resolved_path: None,
            architecture: BinaryArchitecture::AppleSilicon,
            disk_bytes: Some(25_000_000),
            is_protected: false,
            brew_token: Some("zerotier-one".into()),
            brew_tap: Some("homebrew/cask".into()),
            installed_on_request: Some(true),
            is_pinned: false,
            mas_app_id: None,
            sparkle_feed_url: None,
            sparkle_public_ed_key: None,
            cask_zap_paths: vec!["~/Library/Preferences/com.zerotier.ZeroTier-One.plist".into()],
            last_used_epoch: None,
            app_group_ids: vec![],
            requires_admin_upgrade: true,
        };

        let merged = merge_software_items(vec![pkg_cask]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].brew_token.as_deref(), Some("zerotier-one"));
        assert!(merged[0].requires_admin_upgrade);
    }

    #[test]
    fn zap_extractor_excludes_shared_rmdir_and_parses_mas_list() {
        let zap: Value = serde_json::json!({
            "trash": ["~/Library/Caches/com.google.Chrome"],
            "delete": ["~/Library/Preferences/com.google.Chrome.plist"],
            "rmdir": ["~/Library/Application Support/Google"]
        });
        let mut out = Vec::new();
        extract_zap_paths(&zap, &mut out);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|p| !p.ends_with("/Google")));

        let mas = parse_mas_list_output("497799835  Xcode  (16.2)\n1295203466 Windows App (11.1.0)\n");
        assert_eq!(mas.get("xcode"), Some(&497799835));
        assert_eq!(mas.get("windows app"), Some(&1295203466));
    }
}
