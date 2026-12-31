//! 多版本安装包归组去旧与已安装应用残留安装包识别。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    days_since, discover_app_bundles, file_disk_bytes, is_dataless_file, mtime_epoch_secs,
    now_epoch_secs, read_app_bundle_plist_info,
};
use regex::Regex;

use crate::config::is_skipped_scan_dir;

const MAX_INSTALLER_SCAN_DEPTH: usize = 4; // 安装包目录遍历的最大嵌套深度
const MAX_ARCH_STRIP_PASSES: usize = 4; // 剥离架构与平台修饰词的最大迭代次数

static COPY_SUFFIX_RE: OnceLock<Option<Regex>> = OnceLock::new(); // 副本后缀匹配正则缓存
static VERSION_TOKEN_RE: OnceLock<Option<Regex>> = OnceLock::new(); // 版本号片段匹配正则缓存
static ARCH_QUALIFIER_RE: OnceLock<Option<Regex>> = OnceLock::new(); // 架构与平台限定词匹配正则缓存

/// 表示可比较大小的结构化软件版本号信息。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedVersion {
    nums: Vec<u64>,
    is_stable: bool,
    raw: String,
}

/// 记录单个候选安装包文件的路径、归属应用与版本信息。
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
    is_archive: bool,
    in_documents: bool,
}

/// 记录本机已安装应用程序的名称与已解析版本号。
#[derive(Debug, Clone)]
struct InstalledAppVersion {
    display_name: String,
    version: Option<ParsedVersion>,
    version_raw: Option<String>,
}

/// 封装安装包遍历过程中的目录栈与去重状态。
struct InstallerCollectState<'a> {
    config: &'a CleanupConfig,
    visited_files: HashSet<PathBuf>,
    stack: Vec<(PathBuf, usize)>,
    result: Vec<InstallerEntry>,
}

/// 封装多版本安装包分组转换清理项时的共享上下文。
struct InstallerGroupContext<'a> {
    display_app: &'a str,
    newest_ver_label: &'a str,
    group_id: &'a str,
    group_title: &'a str,
    count: usize,
    installed: Option<&'a InstalledAppVersion>,
    now: i64,
}

/// 扫描指定目录中的多版本旧安装包及对应应用已安装的残留安装包。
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
    for (app_key, group) in by_app {
        if group.len() >= 2 {
            items.extend(build_multi_version_group_items(
                &app_key,
                group,
                &installed_apps,
                now,
            ));
        } else if let Some(entry) = group.into_iter().next()
            && let Some(item) = build_single_installed_item(&app_key, entry, &installed_apps, now)
        {
            items.push(item);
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

/// 对同一应用的多个安装包按版本、文稿目录优先与副本标识排序并生成同组清理项。
fn build_multi_version_group_items(
    app_key: &str,
    mut group: Vec<InstallerEntry>,
    installed_apps: &HashMap<String, InstalledAppVersion>,
    now: i64,
) -> Vec<CleanupItem> {
    group.sort_by(|a, b| {
        b.version
            .cmp(&a.version)
            .then_with(|| b.in_documents.cmp(&a.in_documents))
            .then_with(|| a.looks_like_copy.cmp(&b.looks_like_copy))
            .then_with(|| b.mtime_secs.cmp(&a.mtime_secs))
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
    let ctx = InstallerGroupContext {
        display_app: &display_app,
        newest_ver_label: &newest_ver_label,
        group_id: &group_id,
        group_title: &group_title,
        count,
        installed: installed_apps.get(app_key),
        now,
    };

    group
        .into_iter()
        .enumerate()
        .map(|(idx, entry)| build_group_installer_item(entry, idx == 0, &ctx))
        .collect()
}

/// 为多版本分组中的单个安装包构建清理项。
fn build_group_installer_item(
    entry: InstallerEntry,
    is_primary: bool,
    ctx: &InstallerGroupContext<'_>,
) -> CleanupItem {
    let path_str = entry.path.to_string_lossy().to_string();
    let ver_str = entry
        .version
        .as_ref()
        .map(|v| format!("v{}", v.raw))
        .unwrap_or_else(|| "未识别版本号".to_string());
    let inactive = entry.mtime_secs.map(|ts| days_since(ts, ctx.now));

    let mut notes = vec![
        format!("软件归组：{}", ctx.display_app),
        format!("识别版本：{ver_str}"),
        format!("格式：.{}", entry.extension),
    ];
    if let Some(installed) = ctx.installed {
        if let Some(ref iv) = installed.version_raw {
            notes.push(format!("本机已安装：{} v{iv}", installed.display_name));
        } else {
            notes.push(format!("本机已安装：{}", installed.display_name));
        }
    }

    let reason = if is_primary {
        format!(
            "该组共 {} 个安装包，此文件为最新版本（{ver_str}），默认保留",
            ctx.count
        )
    } else {
        format!(
            "已存在更新版本安装包（{}），此旧版本（{ver_str}）可移入废纸篓",
            ctx.newest_ver_label
        )
    };

    let allow_auto_safe = !entry.is_archive && !entry.in_documents;
    let (risk, recommended_selected) = if is_primary {
        (CleanupRiskLevel::Safe, false)
    } else if allow_auto_safe {
        (CleanupRiskLevel::Safe, true)
    } else {
        (CleanupRiskLevel::ReviewRequired, false)
    };

    CleanupItem {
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
        risk,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected,
        reason,
        rebuild_hint: Some(
            "移入废纸篓可随时恢复，需要时也可从官网或 Homebrew 重新获取".to_string(),
        ),
        group_id: Some(ctx.group_id.to_string()),
        group_title: Some(ctx.group_title.to_string()),
        is_group_primary: is_primary,
        project_root: None,
        protection_reason: None,
        metadata_notes: notes,
    }
}

/// 评估单个安装包是否对应已安装的同版本或更高版本应用。
fn build_single_installed_item(
    app_key: &str,
    entry: InstallerEntry,
    installed_apps: &HashMap<String, InstalledAppVersion>,
    now: i64,
) -> Option<CleanupItem> {
    if !matches!(entry.extension.as_str(), "dmg" | "pkg" | "mpkg") {
        return None;
    }
    let installed = installed_apps.get(app_key)?;
    let installed_is_newer_or_equal = match (&installed.version, &entry.version) {
        (Some(iv), Some(ev)) => iv >= ev,
        _ => true,
    };
    if !installed_is_newer_or_equal {
        return None;
    }

    let path_str = entry.path.to_string_lossy().to_string();
    let inactive = entry.mtime_secs.map(|ts| days_since(ts, now));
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

    Some(CleanupItem {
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
            format!(
                "匹配已安装应用：{}{}",
                installed.display_name, installed_ver_text
            ),
            format!("安装包格式：.{}", entry.extension),
        ],
    })
}

/// 在限定深度内遍历目录收集所有可识别的安装包条目。
fn collect_installers(directories: &[PathBuf], config: &CleanupConfig) -> Vec<InstallerEntry> {
    let mut visited_dirs = HashSet::new();
    let mut state = InstallerCollectState {
        config,
        visited_files: HashSet::new(),
        stack: directories.iter().cloned().map(|d| (d, 0)).collect(),
        result: Vec::new(),
    };

    while let Some((dir, depth)) = state.stack.pop() {
        if depth > MAX_INSTALLER_SCAN_DEPTH
            || !dir.is_dir()
            || config.is_ignored(&dir.to_string_lossy())
        {
            continue;
        }
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canon) {
            continue;
        }
        collect_dir_installers(&dir, depth, &mut state);
    }

    state.result
}

/// 读取单个目录项并按类型推进子目录遍历或记录安装包条目。
fn collect_dir_installers(dir: &Path, depth: usize, state: &mut InstallerCollectState<'_>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if state.config.is_ignored(&path.to_string_lossy()) {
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
            if !is_skipped_scan_dir(name, &path) {
                state.stack.push((path, depth + 1));
            }
        } else if meta.is_file()
            && !is_dataless_file(&meta)
            && let Some(parsed) = parse_installer_file(&path, name, &meta)
        {
            let canon_file = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if state.visited_files.insert(canon_file) {
                state.result.push(parsed);
            }
        }
    }
}

/// 判断路径中是否包含指定名称集合中的任意目录分段（忽略 ASCII 大小写）。
fn path_has_dir_component(path: &Path, names: &[&str]) -> bool {
    path.components().any(|comp| {
        comp.as_os_str()
            .to_str()
            .is_some_and(|seg| names.iter().any(|target| seg.eq_ignore_ascii_case(target)))
    })
}

/// 根据文件后缀和命名规则解析单个安装包文件条目。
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

    if is_archive && path_has_dir_component(path, &["Documents", "Desktop"]) {
        return None;
    }

    let (app_key, display_app, version, looks_like_copy) = parse_app_and_version(stem)?;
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
        is_archive,
        in_documents: path_has_dir_component(path, &["Documents"]),
    })
}

/// 返回用于识别下载副本后缀的正则表达式。
fn copy_suffix_regex() -> Option<&'static Regex> {
    COPY_SUFFIX_RE
        .get_or_init(|| Regex::new(r"(?i)(\s*\(\d+\)|\s+copy|\s*副本)$").ok())
        .as_ref()
}

/// 返回用于提取安装包文件名版本号片段的正则表达式。
fn version_token_regex() -> Option<&'static Regex> {
    VERSION_TOKEN_RE
        .get_or_init(|| {
            Regex::new(
                r"(?i)(?:^|[-_.\s])v?(\d+(?:\.\d+){1,3})(?:[-_.]?(alpha|beta|rc|preview|nightly)[-_.]?\d*)?(?:[-_.+][0-9a-z]+)?(?:$|[-_.\s])",
            )
            .ok()
        })
        .as_ref()
}

/// 返回用于剥离架构与平台修饰词的正则表达式。
fn arch_qualifier_regex() -> Option<&'static Regex> {
    ARCH_QUALIFIER_RE
        .get_or_init(|| {
            Regex::new(
                r"(?i)(?:^|[-_.\s])(arm64|aarch64|x86_64|x64|amd64|intel|universal|apple[-_]?silicon|darwin|macos|mac|osx|osx64|setup|installer)(?:$|[-_.\s])",
            )
            .ok()
        })
        .as_ref()
}

/// 从安装包主文件名中提取归组标识、展示应用名、版本号及副本标记。
fn parse_app_and_version(stem: &str) -> Option<(String, String, Option<ParsedVersion>, bool)> {
    let copy_re = copy_suffix_regex()?;
    let ver_re = version_token_regex()?;
    let arch_re = arch_qualifier_regex()?;

    let looks_like_copy = copy_re.is_match(stem);
    let cleaned = copy_re.replace_all(stem, "").trim().to_string();
    let (name_part, version) = extract_version_and_name(&cleaned, ver_re);

    let mut stripped = name_part;
    for _ in 0..MAX_ARCH_STRIP_PASSES {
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

/// 从清理后的文件名中分离应用名称部分与结构化版本号。
fn extract_version_and_name(cleaned: &str, ver_re: &Regex) -> (String, Option<ParsedVersion>) {
    let Some(caps) = ver_re.captures(cleaned) else {
        return (cleaned.to_string(), None);
    };
    let (Some(full_match), Some(num_match)) = (caps.get(0), caps.get(1)) else {
        return (cleaned.to_string(), None);
    };

    let num_str = num_match.as_str();
    let prerelease = caps.get(2).is_some();
    let nums: Vec<u64> = num_str
        .split('.')
        .filter_map(|p| p.parse::<u64>().ok())
        .collect();
    if nums.is_empty() {
        return (cleaned.to_string(), None);
    }

    let version = ParsedVersion {
        nums,
        is_stable: !prerelease,
        raw: num_str.to_string(),
    };
    let before = cleaned[..full_match.start()].trim();
    let name_part = if !before.is_empty() {
        before.to_string()
    } else {
        format!(
            "{}{}",
            &cleaned[..full_match.start()],
            &cleaned[full_match.end()..]
        )
    };
    (name_part, Some(version))
}

/// 将应用名称归一化为仅包含小写字母和数字的归组键。
fn normalize_app_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// 扫描本机已安装应用程序并构建归一化名称到版本信息的映射。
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

/// 解析应用配置中的纯版本字符串为可比较版本结构。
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
#[path = "installers_tests.rs"]
mod tests;
