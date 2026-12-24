use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    days_since, discover_app_bundles, file_disk_bytes, is_macos_package_bundle, mtime_epoch_secs,
    now_epoch_secs, read_app_bundle_plist_info,
};
use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedVersion {
    nums: Vec<u64>,
    /// True for stable releases (sorts higher than prereleases like beta/rc/alpha)
    is_stable: bool,
    raw: String,
}

#[derive(Debug, Clone)]
struct InstallerEntry {
    path: PathBuf,
    file_name: String,
    disk_size: u64,
    mtime_secs: Option<i64>,
    app_key: String,
    display_app: String,
    version: Option<ParsedVersion>,
    extension: String,
    looks_like_copy: bool,
}

#[derive(Debug, Clone)]
struct InstalledAppVersion {
    display_name: String,
    version: Option<ParsedVersion>,
    version_raw: Option<String>,
}

/// Scans configured directories (default ~/Documents & ~/Downloads) for:
/// 1. Multiple versions / duplicate downloads of the same installer (.dmg, .pkg, .mpkg, .iso, versioned archives)
/// 2. Legacy .dmg/.pkg installers whose app is already installed in /Applications (or ~/Applications)
pub fn scan_old_installers(directories: &[PathBuf], config: &CleanupConfig) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let entries = collect_installers(directories, config);
    if entries.is_empty() {
        return Vec::new();
    }

    let installed_apps = discover_installed_app_versions();

    let mut by_app: HashMap<String, Vec<InstallerEntry>> = HashMap::new();
    for entry in entries {
        by_app.entry(entry.app_key.clone()).or_default().push(entry);
    }

    let mut items = Vec::new();

    for (app_key, mut group) in by_app {
        if group.len() >= 2 {
            // Sort newest version first (then newest mtime, then non-copy filename)
            group.sort_by(|a, b| {
                b.version
                    .cmp(&a.version)
                    .then_with(|| b.mtime_secs.cmp(&a.mtime_secs))
                    .then_with(|| a.looks_like_copy.cmp(&b.looks_like_copy))
                    .then_with(|| a.file_name.cmp(&b.file_name))
            });

            let count = group.len();
            let display_app = group[0].display_app.clone();
            let newest_ver_label = group[0]
                .version
                .as_ref()
                .map(|v| format!("v{}", v.raw))
                .unwrap_or_else(|| "最新文件".to_string());
            let group_id = format!("installer:{app_key}");
            let group_title = format!("多版本安装包 · {display_app}（共 {count} 个）");

            for (idx, entry) in group.into_iter().enumerate() {
                let is_primary = idx == 0;
                let path_str = entry.path.to_string_lossy().to_string();
                let ver_str = entry
                    .version
                    .as_ref()
                    .map(|v| format!("v{}", v.raw))
                    .unwrap_or_else(|| "未识别版本号".to_string());
                let inactive = entry.mtime_secs.map(|ts| days_since(ts, now));

                let mut notes = vec![
                    format!("软件归组：{display_app}"),
                    format!("识别版本：{ver_str}"),
                    format!("格式：.{}", entry.extension),
                ];
                if let Some(installed) = installed_apps.get(&app_key) {
                    if let Some(ref iv) = installed.version_raw {
                        notes.push(format!("本机已安装：{} v{iv}", installed.display_name));
                    } else {
                        notes.push(format!("本机已安装：{}", installed.display_name));
                    }
                }

                let reason = if is_primary {
                    format!("该组共 {count} 个安装包，此文件为最新版本（{ver_str}），默认保留")
                } else {
                    format!(
                        "已存在更新版本安装包（{newest_ver_label}），此旧版本（{ver_str}）可移入废纸篓"
                    )
                };

                items.push(CleanupItem {
                    id: format!("installer:{path_str}"),
                    category: CleanupCategory::OldInstallers,
                    subcategory: if is_primary {
                        "最新安装包（保留）".to_string()
                    } else {
                        format!("旧版本安装包 (.{})", entry.extension)
                    },
                    title: entry.file_name,
                    target_path: path_str.clone(),
                    resource_id: path_str,
                    size_bytes: entry.disk_size,
                    last_modified_epoch_secs: entry.mtime_secs,
                    inactive_days: inactive,
                    risk: CleanupRiskLevel::Safe,
                    action: CleanupActionKind::MoveToTrash,
                    recommended_selected: !is_primary,
                    reason,
                    rebuild_hint: Some(
                        "移入废纸篓可随时恢复，需要时也可从官网或 Homebrew 重新获取".to_string(),
                    ),
                    group_id: Some(group_id.clone()),
                    group_title: Some(group_title.clone()),
                    is_group_primary: is_primary,
                    project_root: None,
                    protection_reason: None,
                    metadata_notes: notes,
                });
            }
        } else if let Some(entry) = group.into_iter().next() {
            // Single installer: only surface if it is a native macOS installer (.dmg/.pkg/.mpkg)
            // whose app is already installed in /Applications or ~/Applications.
            if matches!(entry.extension.as_str(), "dmg" | "pkg" | "mpkg")
                && let Some(installed) = installed_apps.get(&app_key)
            {
                let path_str = entry.path.to_string_lossy().to_string();
                let inactive = entry.mtime_secs.map(|ts| days_since(ts, now));
                let installed_is_newer_or_equal = match (&installed.version, &entry.version) {
                    (Some(iv), Some(ev)) => iv >= ev,
                    _ => true,
                };
                if installed_is_newer_or_equal {
                    let installed_ver_text = installed
                        .version_raw
                        .as_deref()
                        .map(|v| format!(" v{v}"))
                        .unwrap_or_default();
                    let installer_ver_text = entry
                        .version
                        .as_ref()
                        .map(|v| format!("v{}", v.raw))
                        .unwrap_or_else(|| "安装包".to_string());

                    items.push(CleanupItem {
                        id: format!("installer:installed:{path_str}"),
                        category: CleanupCategory::OldInstallers,
                        subcategory: format!("已安装应用的残留 .{}", entry.extension),
                        title: entry.file_name,
                        target_path: path_str.clone(),
                        resource_id: path_str,
                        size_bytes: entry.disk_size,
                        last_modified_epoch_secs: entry.mtime_secs,
                        inactive_days: inactive,
                        risk: CleanupRiskLevel::ReviewRequired,
                        action: CleanupActionKind::MoveToTrash,
                        recommended_selected: false,
                        reason: format!(
                            "本机已安装「{}{}」，该安装包（{installer_ver_text}）通常安装后即可清理",
                            installed.display_name, installed_ver_text
                        ),
                        rebuild_hint: Some("移入废纸篓可撤销；仅清理安装包不会影响已安装的应用程序".to_string()),
                        group_id: None,
                        group_title: None,
                        is_group_primary: false,
                        project_root: None,
                        protection_reason: None,
                        metadata_notes: vec![
                            format!("匹配已安装应用：{}{}", installed.display_name, installed_ver_text),
                            format!("安装包格式：.{}", entry.extension),
                        ],
                    });
                }
            }
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.group_id.cmp(&b.group_id))
            .then_with(|| b.is_group_primary.cmp(&a.is_group_primary))
    });

    items
}

fn collect_installers(directories: &[PathBuf], config: &CleanupConfig) -> Vec<InstallerEntry> {
    let mut result = Vec::new();
    let mut visited_dirs = HashSet::new();
    let mut visited_files = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = directories.iter().cloned().map(|d| (d, 0)).collect();
    const MAX_DEPTH: usize = 4;

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DEPTH || !dir.is_dir() || config.is_ignored(&dir.to_string_lossy()) {
            continue;
        }
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canon) {
            continue;
        }

        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if config.is_ignored(&path.to_string_lossy()) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if meta.is_dir() {
                if name == ".git" || name == ".Trash" || is_macos_package_bundle(&path) {
                    continue;
                }
                stack.push((path, depth + 1));
            } else if meta.is_file()
                && let Some(parsed) = parse_installer_file(&path, name, &meta)
            {
                let canon_file = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if visited_files.insert(canon_file) {
                    result.push(parsed);
                }
            }
        }
    }

    result
}

fn parse_installer_file(
    path: &Path,
    file_name: &str,
    meta: &fs::Metadata,
) -> Option<InstallerEntry> {
    let lower = file_name.to_lowercase();
    let (stem, ext, is_archive) = if let Some(s) = lower.strip_suffix(".tar.gz") {
        (&file_name[..s.len()], "tar.gz".to_string(), true)
    } else if let Some(s) = lower.strip_suffix(".tar.xz") {
        (&file_name[..s.len()], "tar.xz".to_string(), true)
    } else {
        let ext = path.extension()?.to_str()?.to_lowercase();
        let is_direct = matches!(
            ext.as_str(),
            "dmg" | "pkg" | "mpkg" | "iso" | "ipa" | "apk" | "appimage" | "exe" | "msi"
        );
        let is_arch = matches!(ext.as_str(), "zip" | "tgz");
        if !is_direct && !is_arch {
            return None;
        }
        let stem = path.file_stem()?.to_str()?;
        (stem, ext, is_arch)
    };

    let (app_key, display_app, version, looks_like_copy) = parse_app_and_version(stem)?;

    // For generic archives (.zip/.tar.gz), require an explicit semantic version so we don't group random project zips
    if is_archive && version.is_none() {
        return None;
    }

    Some(InstallerEntry {
        path: path.to_path_buf(),
        file_name: file_name.to_string(),
        disk_size: file_disk_bytes(meta),
        mtime_secs: mtime_epoch_secs(path),
        app_key,
        display_app,
        version,
        extension: ext,
        looks_like_copy,
    })
}

fn parse_app_and_version(stem: &str) -> Option<(String, String, Option<ParsedVersion>, bool)> {
    static COPY_RE: OnceLock<Regex> = OnceLock::new();
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    static ARCH_RE: OnceLock<Regex> = OnceLock::new();

    let copy_re = COPY_RE.get_or_init(|| Regex::new(r"(?i)(\s*\(\d+\)|\s+copy|\s*副本)$").unwrap());
    let ver_re = VER_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[-_.\s])v?(\d+(?:\.\d+){1,3})(?:[-_.]?(alpha|beta|rc|preview|nightly)[-_.]?\d*)?(?:[-_.+][0-9a-z]+)?(?:$|[-_.\s])").unwrap()
    });
    let arch_re = ARCH_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[-_.\s])(arm64|aarch64|x86_64|x64|amd64|intel|universal|apple[-_]?silicon|darwin|macos|mac|osx|osx64|setup|installer)(?:$|[-_.\s])").unwrap()
    });

    let looks_like_copy = copy_re.is_match(stem);
    let cleaned = copy_re.replace_all(stem, "").trim().to_string();

    let mut version: Option<ParsedVersion> = None;
    let mut name_part = cleaned.clone();

    if let Some(caps) = ver_re.captures(&cleaned) {
        let full_match = caps.get(0).unwrap();
        let num_str = caps.get(1).unwrap().as_str();
        let prerelease = caps.get(2).is_some();
        let nums: Vec<u64> = num_str
            .split('.')
            .filter_map(|p| p.parse::<u64>().ok())
            .collect();
        if !nums.is_empty() {
            version = Some(ParsedVersion {
                nums,
                is_stable: !prerelease,
                raw: num_str.to_string(),
            });
            // Keep everything before the version (plus anything meaningful after if prefix was empty)
            let before = cleaned[..full_match.start()].trim();
            if !before.is_empty() {
                name_part = before.to_string();
            } else {
                name_part = format!(
                    "{}{}",
                    &cleaned[..full_match.start()],
                    &cleaned[full_match.end()..]
                );
            }
        }
    }

    // Strip architecture / OS qualifiers iteratively
    let mut stripped = name_part;
    for _ in 0..4 {
        let next = arch_re.replace_all(&stripped, " ").to_string();
        if next == stripped {
            break;
        }
        stripped = next;
    }

    let display_app = stripped
        .split(['-', '_', '.'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    let app_key = normalize_app_key(&display_app);
    if app_key.len() < 2 {
        return None;
    }

    Some((app_key, display_app, version, looks_like_copy))
}

fn normalize_app_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn discover_installed_app_versions() -> HashMap<String, InstalledAppVersion> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Applications"));
    }

    let mut map = HashMap::new();
    for discovered in discover_app_bundles(&roots) {
        let bundle = &discovered.path;
        let stem = bundle
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let info = read_app_bundle_plist_info(bundle);
        let display_name = info
            .as_ref()
            .and_then(|i| i.display_name.clone())
            .unwrap_or_else(|| stem.clone());
        let version_raw = info.as_ref().and_then(|i| i.short_version.clone());
        let parsed_ver = version_raw.as_deref().and_then(parse_bare_version);

        let entry = InstalledAppVersion {
            display_name: display_name.clone(),
            version: parsed_ver,
            version_raw,
        };

        let k1 = normalize_app_key(&stem);
        if k1.len() >= 2 {
            map.insert(k1, entry.clone());
        }
        let k2 = normalize_app_key(&display_name);
        if k2.len() >= 2 {
            map.entry(k2).or_insert(entry);
        }
    }
    map
}

fn parse_bare_version(raw: &str) -> Option<ParsedVersion> {
    let cleaned = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let numeric_part = cleaned
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()?;
    let nums: Vec<u64> = numeric_part
        .split('.')
        .filter_map(|p| p.parse::<u64>().ok())
        .collect();
    if nums.is_empty() {
        return None;
    }
    let lower = cleaned.to_lowercase();
    let is_stable = !(lower.contains("beta") || lower.contains("alpha") || lower.contains("rc"));
    Some(ParsedVersion {
        nums,
        is_stable,
        raw: numeric_part.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_multi_version_installers_and_keeps_latest() {
        let tmp = tempfile::tempdir().unwrap();
        let dl = tmp.path().join("Downloads");
        fs::create_dir_all(&dl).unwrap();

        fs::write(dl.join("Docker-4.35.0-arm64.dmg"), vec![1u8; 4096]).unwrap();
        fs::write(dl.join("Docker-4.38.1-arm64.dmg"), vec![2u8; 4096]).unwrap();
        fs::write(dl.join("Docker-4.38.1-arm64 (1).dmg"), vec![2u8; 4096]).unwrap();
        fs::write(dl.join("Surge-5.10.0.dmg"), vec![3u8; 4096]).unwrap();
        fs::write(dl.join("Surge-5.11.2.dmg"), vec![4u8; 4096]).unwrap();

        let cfg = CleanupConfig::default_macos();
        let items = scan_old_installers(&[dl], &cfg);

        let docker_items: Vec<_> = items
            .iter()
            .filter(|i| i.title.starts_with("Docker"))
            .collect();
        assert_eq!(docker_items.len(), 3);
        let kept_docker = docker_items.iter().find(|i| i.is_group_primary).unwrap();
        assert_eq!(kept_docker.title, "Docker-4.38.1-arm64.dmg");
        assert!(!kept_docker.recommended_selected);
        assert_eq!(
            docker_items
                .iter()
                .filter(|i| i.recommended_selected)
                .count(),
            2
        );

        let surge_items: Vec<_> = items
            .iter()
            .filter(|i| i.title.starts_with("Surge"))
            .collect();
        assert_eq!(surge_items.len(), 2);
        let kept_surge = surge_items.iter().find(|i| i.is_group_primary).unwrap();
        assert_eq!(kept_surge.title, "Surge-5.11.2.dmg");
    }
}
