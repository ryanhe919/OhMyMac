//! 已卸载应用孤立残留目录检测与分组汇总模块。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use omm_domain::{
    ArtifactCategory, AssociatedArtifact, ConfidenceLevel, OrphanLeftoverGroup, SafetyGuard,
    SoftwareItem, is_protected_orphan_identifier,
};
use rayon::prelude::*;

use crate::path_matching::{build_heuristic_keys, is_generic_token, normalize_name};

const MIN_ORPHAN_BYTES: u64 = 2 * 1024 * 1024; // 孤立残留目录纳入报告的最小字节阈值
const MAX_ORPHAN_GROUPS: usize = 40; // 孤立残留分组报告返回的最大条目上限
const ORPHAN_SCAN_ROOTS: &[(&str, ArtifactCategory, bool)] = &[
    // 孤立残留扫描的用户资源库根目录、默认分类及反向域名限制
    (
        "Library/Application Support",
        ArtifactCategory::UserData,
        true,
    ),
    ("Library/Caches", ArtifactCategory::Cache, false),
    ("Library/Containers", ArtifactCategory::Container, true),
];
const BUNDLE_ID_TLDS: &[&str] = &[
    // 反向域名应用标识支持的顶级域前缀集合
    "com", "org", "net", "io", "dev", "app", "cn", "eu", "me", "ru", "co", "ai", "tv", "us",
];

/// 用于快速排除现存已安装应用与系统内置守护进程的标识与关键词索引。
#[derive(Default)]
struct InstalledLookup {
    bundles: HashSet<String>,
    tokens: HashSet<String>,
    system_daemons: HashSet<String>,
}

/// 待计算空间占用的孤立残留目录候选信息。
struct OrphanCandidate {
    path: PathBuf,
    category: ArtifactCategory,
    group_key: String,
    is_reverse_dns: bool,
}

/// 已完成空间统计的单条孤立残留目录记录。
struct SizedOrphanEntry {
    group_key: String,
    is_reverse_dns: bool,
    artifact: AssociatedArtifact,
}

const AUXILIARY_BUNDLE_SUBDIRS: &[&str] = &[
    // 孤立残留排除时同步盘点的用户与系统级输入法、偏好面板及音频插件目录
    "Library/Input Methods",
    "Library/PreferencePanes",
    "Library/Audio/Plug-Ins/Components",
    "Library/Audio/Plug-Ins/VST",
    "Library/Audio/Plug-Ins/VST3",
    "Library/Audio/Plug-Ins/CLAP",
];
#[cfg(target_os = "macos")]
const SYSTEM_LAUNCH_DAEMON_DIRS: &[&str] = &[
    // 孤立残留排除时只读索引的 macOS 系统内置守护进程与代理配置目录
    "/System/Library/LaunchAgents",
    "/System/Library/LaunchDaemons",
];
#[cfg(any(target_os = "macos", test))]
const TRUSTED_SYSTEM_EXEC_PREFIXES: &[&str] =
    &["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/"]; // 允许提取系统内置守护进程可执行文件名的受保护系统只读路径前缀
#[cfg(any(target_os = "macos", test))]
const EXCLUDED_SYSTEM_EXEC_NAMES: &[&str] = &[
    // 不得作为系统守护进程独立缓存名排除的通用系统工具或普通词
    "true",
    "false",
    "locate",
    "commerce",
    "firewall",
    "ensemble",
    "xpcproxy",
    "launchctl",
    "cron",
];

/// 扫描并按应用标识分组汇总本机已卸载应用的孤立残留目录。
pub(crate) fn scan_orphan_leftovers(
    guard: &dyn SafetyGuard,
    installed: &[SoftwareItem],
    home: Option<&Path>,
    claimed_cache_paths: &HashSet<String>,
) -> (Vec<OrphanLeftoverGroup>, u32) {
    let Some(home_path) = home else {
        return (Vec::new(), 0);
    };

    let lookup = build_installed_lookup(installed, home_path);
    let mut raw_candidates = Vec::new();
    let mut restricted = 0u32;
    for root_spec in ORPHAN_SCAN_ROOTS {
        restricted += scan_orphan_root(
            *root_spec,
            home_path,
            &lookup,
            claimed_cache_paths,
            &mut raw_candidates,
        );
    }

    let sized: Vec<(Option<SizedOrphanEntry>, u32)> = raw_candidates
        .into_par_iter()
        .map(|candidate| evaluate_orphan_candidate(guard, candidate))
        .collect();

    let (groups, eval_restricted) = build_orphan_groups(sized);
    (groups, restricted.saturating_add(eval_restricted))
}

/// 为所有已安装软件、输入法、系统面板、音频插件与系统守护进程建立排除误判索引。
fn build_installed_lookup(installed: &[SoftwareItem], home_path: &Path) -> InstalledLookup {
    let mut lookup = InstalledLookup::default();
    for item in installed {
        index_installed_item(item, &mut lookup);
    }
    for rel in AUXILIARY_BUNDLE_SUBDIRS {
        index_auxiliary_bundle_dir(&home_path.join(rel), &mut lookup);
        index_auxiliary_bundle_dir(&Path::new("/").join(rel), &mut lookup);
    }
    lookup
        .system_daemons
        .extend(cached_system_daemon_exec_names().iter().cloned());
    lookup
}

/// 返回按进程级缓存的 macOS 系统内置 LaunchAgents 与 LaunchDaemons 可执行文件名集合。
fn cached_system_daemon_exec_names() -> &'static HashSet<String> {
    static SYSTEM_DAEMON_EXECS: OnceLock<HashSet<String>> = OnceLock::new();
    SYSTEM_DAEMON_EXECS.get_or_init(|| {
        #[cfg(target_os = "macos")]
        {
            let dirs: Vec<&Path> = SYSTEM_LAUNCH_DAEMON_DIRS.iter().map(Path::new).collect();
            collect_system_daemon_exec_names_from_dirs(&dirs)
        }
        #[cfg(not(target_os = "macos"))]
        {
            HashSet::new()
        }
    })
}

/// 遍历指定系统启动目录并解析所有内置守护进程的受信任系统可执行文件名。
#[cfg(any(target_os = "macos", test))]
fn collect_system_daemon_exec_names_from_dirs(dirs: &[&Path]) -> HashSet<String> {
    let mut names = HashSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            index_single_system_launch_plist(&entry.path(), &mut names);
        }
    }
    names
}

/// 解析单个系统启动项 plist 中的受信任系统可执行文件名并兼容非标准 Apple XML 头。
#[cfg(any(target_os = "macos", test))]
fn index_single_system_launch_plist(path: &Path, names: &mut HashSet<String>) {
    let is_plist = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("plist"));
    if !is_plist {
        return;
    }
    if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(path) {
        let exec = dict
            .get("Program")
            .and_then(plist::Value::as_string)
            .or_else(|| {
                dict.get("ProgramArguments")
                    .and_then(plist::Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(plist::Value::as_string)
            });
        if let Some(program) = exec {
            record_system_exec_path(program, names);
        }
    } else if let Ok(raw) = fs::read_to_string(path) {
        for segment in raw.split("<string>").skip(1) {
            if let Some((value, _)) = segment.split_once("</string>") {
                record_system_exec_path(value, names);
            }
        }
    }
}

/// 仅当可执行路径位于受信任 macOS 系统只读前缀时提取其文件名写入守护进程集合。
#[cfg(any(target_os = "macos", test))]
fn record_system_exec_path(raw_path: &str, names: &mut HashSet<String>) {
    let trimmed = raw_path.trim();
    if !TRUSTED_SYSTEM_EXEC_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return;
    }
    let Some(base) = Path::new(trimmed).file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let lower = base.to_ascii_lowercase();
    let valid = lower.len() >= 4
        && lower
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.');
    if !valid || is_generic_token(&lower) || EXCLUDED_SYSTEM_EXEC_NAMES.contains(&lower.as_str()) {
        return;
    }
    let norm = normalize_name(&lower);
    names.insert(lower);
    if norm.len() >= 4
        && !is_generic_token(&norm)
        && !EXCLUDED_SYSTEM_EXEC_NAMES.contains(&norm.as_str())
    {
        names.insert(norm);
    }
}

/// 扫描输入法、偏好面板与音频插件目录，将活跃包的 Bundle ID 与名称纳入排除索引避免误报孤儿。
fn index_auxiliary_bundle_dir(dir: &Path, lookup: &mut InstalledLookup) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        index_single_auxiliary_bundle(&entry.path(), lookup);
    }
}

/// 解析单个输入法、面板或插件目录的包标识与名称词元并写入已安装排除索引。
fn index_single_auxiliary_bundle(path: &Path, lookup: &mut InstalledLookup) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    if let Some(info) = omm_scanner::read_app_bundle_plist_info(path) {
        if let Some(bid) = info.bundle_id {
            index_bundle_id_tokens(&bid, lookup);
        }
        if let Some(name) = info.display_name {
            insert_word_tokens(&name, 4, &mut lookup.tokens);
        }
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        let norm = normalize_name(stem);
        if norm.len() >= 4 && !is_generic_token(&norm) {
            lookup.tokens.insert(norm);
        }
    }
}

/// 将单个 Bundle ID 及其有效分段词元写入已安装排除索引。
fn index_bundle_id_tokens(bid: &str, lookup: &mut InstalledLookup) {
    let lower = bid.to_ascii_lowercase();
    lookup.bundles.insert(lower.clone());
    for part in lower.split('.') {
        if part.len() >= 4 && !is_generic_token(part) {
            lookup.tokens.insert(part.to_string());
        }
    }
}

/// 提取单个已安装软件的标识、共享组与名称词元并写入索引。
fn index_installed_item(item: &SoftwareItem, lookup: &mut InstalledLookup) {
    if let Some(ref bid) = item.bundle_id {
        index_bundle_id_tokens(bid, lookup);
    }
    for group in &item.app_group_ids {
        let lower = group.to_ascii_lowercase();
        lookup.bundles.insert(lower);
    }
    for key in build_heuristic_keys(item) {
        lookup.tokens.insert(key);
    }
    insert_word_tokens(&item.name, 4, &mut lookup.tokens);

    if let Some(ref token) = item.brew_token {
        lookup.tokens.insert(normalize_name(token));
        insert_word_tokens(token, 0, &mut lookup.tokens);
    }
    if let Some(stem) = Path::new(&item.install_path)
        .file_stem()
        .and_then(|s| s.to_str())
    {
        let norm = normalize_name(stem);
        if norm.len() >= 3 {
            lookup.tokens.insert(norm);
        }
        insert_word_tokens(stem, 0, &mut lookup.tokens);
    }
}

/// 拆分文本中的有效字母数字词元并补充到已安装应用关键词集合。
fn insert_word_tokens(raw: &str, min_chars: usize, tokens: &mut HashSet<String>) {
    for word in raw.split(|c: char| !c.is_alphanumeric()) {
        if min_chars > 0 && word.chars().count() < min_chars {
            continue;
        }
        let norm = normalize_name(word);
        if norm.len() >= 4 && !is_generic_token(&norm) {
            tokens.insert(norm);
        }
    }
}

/// 扫描单个用户资源库目录以收集疑似孤立残留子目录并返回受限计数。
fn scan_orphan_root(
    root_spec: (&str, ArtifactCategory, bool),
    home_path: &Path,
    lookup: &InstalledLookup,
    claimed_cache_paths: &HashSet<String>,
    out: &mut Vec<OrphanCandidate>,
) -> u32 {
    let (rel, category, require_bundle_id) = root_spec;
    let dir = home_path.join(rel);
    let entries = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(err) => return u32::from(err.kind() == ErrorKind::PermissionDenied),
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
        if is_protected_orphan_identifier(&lower)
            || lower.ends_with(".shipit")
            || lower.ends_with("-updater")
        {
            continue;
        }

        let is_reverse_dns = looks_like_bundle_id(&lower);
        if require_bundle_id && !is_reverse_dns {
            continue;
        }
        if matches_installed(&lower, is_reverse_dns, lookup) {
            continue;
        }

        let group_key = if is_reverse_dns {
            lower
        } else {
            normalize_name(&lower)
        };
        if group_key.len() < 4 {
            continue;
        }

        out.push(OrphanCandidate {
            path,
            category,
            group_key,
            is_reverse_dns,
        });
    }
    0
}

/// 评估单个孤立残留候选目录的安全性与空间占用并构造结果条目。
fn evaluate_orphan_candidate(
    guard: &dyn SafetyGuard,
    candidate: OrphanCandidate,
) -> (Option<SizedOrphanEntry>, u32) {
    if guard.validate_removable(&candidate.path).is_err() {
        return (None, 0);
    }
    let usage = omm_scanner::calculate_disk_usage(&candidate.path);
    if usage.bytes < MIN_ORPHAN_BYTES {
        return (None, usage.restricted_dirs);
    }
    let path_str = candidate.path.to_string_lossy().to_string();
    let display_name = candidate
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("leftover")
        .to_string();
    let confidence = if candidate.is_reverse_dns {
        ConfidenceLevel::Exact
    } else {
        ConfidenceLevel::Heuristic
    };
    let reason = if candidate.is_reverse_dns {
        "未在本机已安装应用中找到对应 Bundle ID".to_string()
    } else {
        "疑似已卸载应用遗留目录，请人工确认后清理".to_string()
    };

    (
        Some(SizedOrphanEntry {
            group_key: candidate.group_key,
            is_reverse_dns: candidate.is_reverse_dns,
            artifact: AssociatedArtifact {
                id: format!("orphan:{path_str}"),
                path: path_str,
                display_name,
                size_bytes: Some(usage.bytes),
                confidence,
                category: candidate.category,
                reason,
                is_protected: false,
                requires_admin: false,
                safe_to_clean: candidate.category.is_safe_cache(),
            },
        }),
        usage.restricted_dirs,
    )
}

/// 按分组键聚合孤立残留条目、按空间大小排序并截断至展示上限。
fn build_orphan_groups(
    sized: Vec<(Option<SizedOrphanEntry>, u32)>,
) -> (Vec<OrphanLeftoverGroup>, u32) {
    let mut grouped: HashMap<String, (bool, Vec<AssociatedArtifact>)> = HashMap::new();
    let mut restricted = 0u32;

    for (entry_opt, r) in sized {
        restricted = restricted.saturating_add(r);
        if let Some(entry) = entry_opt {
            let slot = grouped
                .entry(entry.group_key)
                .or_insert_with(|| (entry.is_reverse_dns, Vec::new()));
            slot.0 = slot.0 || entry.is_reverse_dns;
            slot.1.push(entry.artifact);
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
    groups.truncate(MAX_ORPHAN_GROUPS);
    (groups, restricted)
}

/// 判断目录名称是否符合标准反向域名风格的 Bundle ID 形态。
fn looks_like_bundle_id(lower: &str) -> bool {
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    BUNDLE_ID_TLDS.contains(&parts[0])
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// 判断目录名称是否与任一当前已安装应用的标识或名称词元存在关联（零临时字符串分配）。
fn matches_installed(lower: &str, is_rdns: bool, lookup: &InstalledLookup) -> bool {
    if lookup.bundles.contains(lower) {
        return true;
    }
    for bid in &lookup.bundles {
        let matches_prefix = lower
            .strip_prefix(bid.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
            || bid
                .strip_prefix(lower)
                .is_some_and(|rest| rest.starts_with('.'));
        if matches_prefix {
            return true;
        }
    }
    let norm = normalize_name(lower);
    if !is_rdns && (lookup.system_daemons.contains(lower) || lookup.system_daemons.contains(&norm))
    {
        return true;
    }
    if lookup.tokens.contains(&norm) {
        return true;
    }
    if is_rdns {
        for seg in lower.split('.').skip(1) {
            let sn = normalize_name(seg);
            if sn.len() >= 4 && !is_generic_token(&sn) && lookup.tokens.contains(&sn) {
                return true;
            }
        }
    }
    false
}

/// 将反向域名风格的 Bundle ID 转换为更易读的展示名称。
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

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证孤立残留白名单保护苹果组件与常用开发工具且正确识别反向域名标识。
    #[test]
    fn orphan_safelist_protects_apple_and_toolchains() {
        assert!(is_protected_orphan_identifier("com.apple.safari"));
        assert!(is_protected_orphan_identifier("familycircled"));
        assert!(is_protected_orphan_identifier("homebrew"));
        assert!(is_protected_orphan_identifier("jetbrains"));
        assert!(!is_protected_orphan_identifier("com.figma.desktop"));
        assert!(!is_protected_orphan_identifier("cctclearcutlogger"));
        assert!(looks_like_bundle_id("com.figma.desktop"));
        assert!(!looks_like_bundle_id("randomfolder"));
    }

    /// 验证系统守护进程索引兼容标准 XML、二进制 plist 与非标准 Apple XML 头并过滤第三方路径。
    #[test]
    fn system_daemon_plist_index_handles_xml_binary_and_malformed_plists()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let xml_ok = "<plist version=\"1.0\"><dict><key>Program</key><string>/System/Library/PrivateFrameworks/FileProvider.framework/Support/fileproviderd</string></dict></plist>";
        let xml_bad = "<?xml version=1.0 encoding=UTF-8?><plist version=1.0><dict><key>Program</key><string>/System/Library/PrivateFrameworks/FamilyCircle.framework/Resources/familycircled</string></dict></plist>";
        let xml_3p = "<plist version=\"1.0\"><dict><key>Program</key><string>/Applications/ThirdParty.app/Contents/MacOS/thirdpartyd</string></dict></plist>";
        fs::write(dir.path().join("com.apple.fileprovider.plist"), xml_ok)?;
        fs::write(dir.path().join("com.apple.familycircled.plist"), xml_bad)?;
        fs::write(dir.path().join("com.thirdparty.evil.plist"), xml_3p)?;

        let mut bin = plist::Dictionary::new();
        bin.insert(
            "ProgramArguments".to_string(),
            plist::Value::Array(vec![plist::Value::String(
                "/usr/libexec/rapportd".to_string(),
            )]),
        );
        plist::Value::Dictionary(bin)
            .to_file_binary(dir.path().join("com.apple.rapportd-user.plist"))?;

        let names = collect_system_daemon_exec_names_from_dirs(&[dir.path()]);
        assert!(names.contains("fileproviderd"));
        assert!(names.contains("familycircled"));
        assert!(names.contains("rapportd"));
        assert!(!names.contains("thirdpartyd"));
        Ok(())
    }
}
