//! 应用冗余语言包（.lproj）与通用二进制非宿主机架构切片扫描器。

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{
    CodeSignPosture, calculate_path_size_bytes, current_host_macho_arch, discover_app_bundles,
    inspect_app_codesign_posture, inspect_fat_binary, mtime_epoch_secs, parse_app_bundle_metadata,
};
use rayon::prelude::*;

use crate::active_guard::ActiveUsageSnapshot;
use crate::binary_slimming_lang::is_safe_bundle_relative_path;
pub use crate::binary_slimming_lang::{
    build_preserved_language_set, detect_system_preferred_languages,
    detect_system_preferred_languages_from, is_language_preserved, is_valid_lproj_dirname,
};

pub const DEFAULT_MIN_SLIMMING_BYTES: u64 = 512 * 1024; // 生产扫描纳入瘦身候选的最小可释放字节阈值
const MAX_BUNDLE_WALK_DEPTH: usize = 12; // 遍历应用包内通用二进制的最大目录深度
const MAX_UNIVERSAL_BINARIES_PER_APP: usize = 64; // 单个应用包最多纳入瘦身的通用二进制文件数
const SKIPPED_NON_BINARY_EXTS: &[&str] = &[
    // 扫描通用二进制时跳过读取的非可执行资源文件后缀列表
    "asar", "bmp", "car", "css", "gif", "h", "hpp", "htm", "html", "icns", "ico", "jpeg", "jpg",
    "js", "json", "lproj", "m", "map", "md", "mo", "mp3", "mp4", "nib", "otf", "pak", "pdf",
    "plist", "png", "py", "rtf", "sh", "strings", "svg", "swift", "tbd", "tif", "tiff", "ttf",
    "txt", "wav", "webp", "woff", "woff2", "xib", "xml", "yaml", "yml", "zip",
];

/// 封装应用语言包与通用二进制瘦身扫描结果及非致命告警信息。
#[derive(Debug, Default)]
pub struct BinarySlimmingScanOutput {
    /// 发现的全部可瘦身与受保护只读估算候选项。
    pub items: Vec<CleanupItem>,
    /// 扫描过程中采集的非致命告警列表。
    pub warnings: Vec<String>,
}

/// 封装应用语言包与通用二进制瘦身扫描的可注入上下文参数。
pub struct BinarySlimmingScanOptions<'a> {
    /// 待扫描的应用程序根目录列表。
    pub app_roots: &'a [PathBuf],
    /// 当前生效的深度清理扫描配置。
    pub config: &'a CleanupConfig,
    /// 当前系统活跃进程与常驻服务保护快照。
    pub active_guard: &'a ActiveUsageSnapshot,
    /// 目标宿主机 Mach-O 架构名称（如 arm64 或 x86_64）。
    pub host_arch: &'a str,
    /// 检测到的系统首选语言列表。
    pub system_preferred_languages: &'a [String],
    /// 纳入候选项展示的最小可释放字节阈值。
    pub min_bytes: u64,
}

/// 描述应用包内单个可裁剪的冗余语言包目录。
#[derive(Debug, Clone, PartialEq, Eq)]
struct RedundantLprojEntry {
    name: String,
    size_bytes: u64,
}

/// 描述应用包内单个包含非宿主机架构切片的通用二进制文件。
#[derive(Debug, Clone, PartialEq, Eq)]
struct UniversalBinaryEntry {
    rel_path: String,
    foreign_bytes: u64,
    foreign_arches: Vec<String>,
}

/// 封装单应用候选项构造共用的基础元信息与安全分级结果。
struct AppSlimmingContext<'a> {
    app_path_str: &'a str,
    app_name: &'a str,
    mtime: Option<i64>,
    posture: &'a CodeSignPosture,
    config: &'a CleanupConfig,
}

/// 按默认 macOS 应用目录执行应用冗余语言包与通用二进制架构瘦身扫描。
pub fn scan_binary_slimming(
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> BinarySlimmingScanOutput {
    if !config.enable_binary_slimming {
        return BinarySlimmingScanOutput::default();
    }
    let app_roots = default_application_roots();
    let preferred = detect_system_preferred_languages();
    let options = BinarySlimmingScanOptions {
        app_roots: &app_roots,
        config,
        active_guard,
        host_arch: current_host_macho_arch(),
        system_preferred_languages: &preferred,
        min_bytes: DEFAULT_MIN_SLIMMING_BYTES,
    };
    scan_binary_slimming_with_inspector(&options, &inspect_app_codesign_posture)
}

/// 使用可注入的扫描参数与代码签名检测回调执行确定性瘦身扫描。
pub fn scan_binary_slimming_with_inspector<F>(
    options: &BinarySlimmingScanOptions<'_>,
    codesign_inspector: &F,
) -> BinarySlimmingScanOutput
where
    F: Fn(&Path) -> CodeSignPosture + Sync,
{
    if !options.config.enable_binary_slimming {
        return BinarySlimmingScanOutput::default();
    }
    let bundles = discover_app_bundles(options.app_roots);
    if bundles.is_empty() {
        return BinarySlimmingScanOutput::default();
    }

    let preserved_languages = build_preserved_language_set(
        options.system_preferred_languages,
        &options.config.preserved_languages,
    );

    let mut items: Vec<CleanupItem> = bundles
        .par_iter()
        .flat_map(|discovered| {
            let target = discovered
                .resolved_path
                .as_deref()
                .unwrap_or(&discovered.path);
            scan_single_app_bundle(target, options, &preserved_languages, codesign_inspector)
        })
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });

    BinarySlimmingScanOutput {
        items,
        warnings: Vec::new(),
    }
}

/// 返回默认参与应用瘦身扫描的 macOS 应用程序根目录列表。
pub fn default_application_roots() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME") {
        let user_apps = PathBuf::from(home).join("Applications");
        if user_apps.is_dir() {
            roots.push(user_apps);
        }
    }
    roots
}

/// 检查目标应用包当前是否处于运行状态并返回中文保护提示。
pub(crate) fn check_app_running_protection(
    app_path: &Path,
    bundle_id: Option<&str>,
    app_name: &str,
    active_guard: &ActiveUsageSnapshot,
) -> Option<String> {
    if let Some(hit) = active_guard.is_path_in_use(app_path) {
        return Some(format!("应用正在运行（{hit}），请先完全退出后再执行瘦身"));
    }
    if let Some(bid) = bundle_id
        && let Some(hit) = active_guard.match_running_app_for_entry(bid, app_path)
    {
        return Some(format!("应用正在运行（{hit}），请先完全退出后再执行瘦身"));
    }
    if let Some(hit) = active_guard.match_running_app_for_entry(app_name, app_path) {
        return Some(format!("应用正在运行（{hit}），请先完全退出后再执行瘦身"));
    }
    None
}

/// 扫描单个应用程序包中的冗余语言包与通用二进制切片并生成对应清理条目。
fn scan_single_app_bundle<F>(
    app_path: &Path,
    options: &BinarySlimmingScanOptions<'_>,
    preserved_languages: &HashSet<String>,
    codesign_inspector: &F,
) -> Vec<CleanupItem>
where
    F: Fn(&Path) -> CodeSignPosture,
{
    let app_path_str = app_path.to_string_lossy().to_string();
    if options.config.is_ignored(&app_path_str) {
        return Vec::new();
    }

    let redundant_lprojs = collect_redundant_lprojs(app_path, preserved_languages);
    let lproj_bytes: u64 = redundant_lprojs
        .iter()
        .fold(0u64, |acc, entry| acc.saturating_add(entry.size_bytes));
    let has_lproj = !redundant_lprojs.is_empty() && lproj_bytes >= options.min_bytes;

    let universal_bins = collect_universal_binaries(app_path, options.host_arch);
    let binary_bytes: u64 = universal_bins
        .iter()
        .fold(0u64, |acc, entry| acc.saturating_add(entry.foreign_bytes));
    let has_universal = !universal_bins.is_empty() && binary_bytes >= options.min_bytes;

    if !has_lproj && !has_universal {
        return Vec::new();
    }

    let metadata = parse_app_bundle_metadata(app_path);
    let app_name = metadata
        .display_name
        .clone()
        .unwrap_or_else(|| fallback_app_name(app_path));
    let posture = resolve_app_posture(
        app_path,
        metadata.bundle_id.as_deref(),
        &app_name,
        options.active_guard,
        codesign_inspector,
    );
    let ctx = AppSlimmingContext {
        app_path_str: &app_path_str,
        app_name: &app_name,
        mtime: mtime_epoch_secs(app_path),
        posture: &posture,
        config: options.config,
    };

    let mut items = Vec::new();
    if has_lproj && let Some(item) = build_lproj_item(&ctx, &redundant_lprojs, lproj_bytes) {
        items.push(item);
    }
    if has_universal
        && let Some(item) =
            build_universal_binary_item(&ctx, &universal_bins, binary_bytes, options.host_arch)
    {
        items.push(item);
    }
    items
}

/// 结合活跃进程快照与代码签名检测回调确定应用最终安全分级状态。
fn resolve_app_posture<F>(
    app_path: &Path,
    bundle_id: Option<&str>,
    app_name: &str,
    active_guard: &ActiveUsageSnapshot,
    codesign_inspector: &F,
) -> CodeSignPosture
where
    F: Fn(&Path) -> CodeSignPosture,
{
    if let Some(reason) = check_app_running_protection(app_path, bundle_id, app_name, active_guard)
    {
        return CodeSignPosture::Protected { reason };
    }
    codesign_inspector(app_path)
}

/// 收集应用包 Contents/Resources 下全部非保留且非符号链接的冗余语言包目录。
fn collect_redundant_lprojs(
    app_path: &Path,
    preserved_languages: &HashSet<String>,
) -> Vec<RedundantLprojEntry> {
    let resources_dir = app_path.join("Contents/Resources");
    let Ok(res_meta) = fs::symlink_metadata(&resources_dir) else {
        return Vec::new();
    };
    if res_meta.file_type().is_symlink() || !res_meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&resources_dir) else {
        return Vec::new();
    };

    let mut found = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_valid_lproj_dirname(name) || is_language_preserved(name, preserved_languages) {
            continue;
        }
        let size_bytes = calculate_path_size_bytes(&child);
        if size_bytes > 0 {
            found.push(RedundantLprojEntry {
                name: name.to_string(),
                size_bytes,
            });
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    found
}

/// 扫描应用包 Contents 目录树内同时包含宿主机与外来架构切片的通用二进制文件。
fn collect_universal_binaries(app_path: &Path, host_arch: &str) -> Vec<UniversalBinaryEntry> {
    let contents_dir = app_path.join("Contents");
    let Ok(contents_meta) = fs::symlink_metadata(&contents_dir) else {
        return Vec::new();
    };
    if contents_meta.file_type().is_symlink() || !contents_meta.is_dir() {
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut stack = vec![(contents_dir, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_BUNDLE_WALK_DEPTH || found.len() >= MAX_UNIVERSAL_BINARIES_PER_APP {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if found.len() >= MAX_UNIVERSAL_BINARIES_PER_APP {
                break;
            }
            inspect_bundle_walk_entry(
                app_path,
                &entry.path(),
                depth,
                host_arch,
                &mut stack,
                &mut found,
            );
        }
    }
    found.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    found
}

/// 检查应用包遍历过程中的单个目录项，按需下钻或执行通用二进制头部解析。
fn inspect_bundle_walk_entry(
    app_path: &Path,
    child: &Path,
    depth: usize,
    host_arch: &str,
    stack: &mut Vec<(PathBuf, usize)>,
    found: &mut Vec<UniversalBinaryEntry>,
) {
    let Ok(meta) = fs::symlink_metadata(child) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if !should_skip_bundle_dir(child) {
            stack.push((child.to_path_buf(), depth + 1));
        }
        return;
    }
    if !meta.is_file() || !is_macho_candidate_file(child, &meta) {
        return;
    }
    let Some(info) = inspect_fat_binary(child, host_arch) else {
        return;
    };
    if !info.is_thinnable_for_host() {
        return;
    }
    let Ok(rel) = child.strip_prefix(app_path) else {
        return;
    };
    let rel_str = rel.to_string_lossy().to_string();
    if is_safe_bundle_relative_path(&rel_str) {
        found.push(UniversalBinaryEntry {
            rel_path: rel_str,
            foreign_bytes: info.foreign_slice_bytes,
            foreign_arches: info.foreign_arches,
        });
    }
}

/// 判断应用包内子目录是否属于无需检查 Mach-O 的签名或语言包目录。
fn should_skip_bundle_dir(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name == "_CodeSignature"
        || name == "_MASReceipt"
        || name.ends_with(".lproj")
        || name.ends_with(".LPROJ")
}

/// 基于位置、权限位与后缀快速过滤可能为 Mach-O 二进制的候选文件。
fn is_macho_candidate_file(path: &Path, meta: &fs::Metadata) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if SKIPPED_NON_BINARY_EXTS.contains(&lower.as_str()) {
            return false;
        }
        if lower == "dylib" || lower == "so" {
            return true;
        }
    }
    if (meta.permissions().mode() & 0o111) != 0 {
        return true;
    }
    path.parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|dir| dir == "MacOS")
}

/// 根据扫描到的冗余语言包列表构造受保护或可裁剪的清理候选项。
fn build_lproj_item(
    ctx: &AppSlimmingContext<'_>,
    entries: &[RedundantLprojEntry],
    total_bytes: u64,
) -> Option<CleanupItem> {
    let item_id = format!("slimming:lproj:{}", ctx.app_path_str);
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let preview = format_preview_list(&names, 5);
    let (risk, action, resource_id, protection_reason, reason, rebuild_hint, posture_note) =
        match ctx.posture {
            CodeSignPosture::Protected { reason: prot } => (
                CleanupRiskLevel::Protected,
                CleanupActionKind::AdvisoryOnly,
                format!("advisory:slimming:lproj:{}", ctx.app_path_str),
                Some(prot.clone()),
                format!(
                    "检测到 {} 个非首选语言包（仅只读估算体积，受代码签名或系统策略保护禁止裁剪）",
                    entries.len()
                ),
                None,
                format!("签名分级：受保护（{prot}）"),
            ),
            CodeSignPosture::Resignable { summary, .. } => (
                CleanupRiskLevel::ReviewRequired,
                CleanupActionKind::RemoveAppLanguages,
                format!("lproj:{}", names.join(",")),
                None,
                format!(
                    "检测到 {} 个冗余语言包（已保留系统首选语言、Base、en 与 zh-Hans）；执行前需二次确认并将在裁剪后自动 ad-hoc 重签验证",
                    entries.len()
                ),
                Some(
                    "不可撤销：将直接移除冗余 .lproj 目录并对应用包执行 ad-hoc 重签名与完整性校验；若需恢复其他语言需重装应用"
                        .to_string(),
                ),
                format!("签名分级：{summary}"),
            ),
        };

    if ctx.config.is_ignored(&item_id) || ctx.config.is_ignored(&resource_id) {
        return None;
    }

    Some(CleanupItem {
        id: item_id,
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "应用冗余语言包".to_string(),
        title: format!("{} · 冗余语言包（{} 项）", ctx.app_name, entries.len()),
        target_path: ctx.app_path_str.to_string(),
        resource_id,
        size_bytes: total_bytes,
        last_modified_epoch_secs: ctx.mtime,
        inactive_days: None,
        risk,
        action,
        recommended_selected: false,
        reason,
        rebuild_hint,
        group_id: Some(format!("slimming:app:{}", ctx.app_path_str)),
        group_title: Some(format!("应用瘦身 · {}", ctx.app_name)),
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec![
            posture_note,
            format!("待裁剪语言包：{preview}"),
            "永久保留：Base.lproj、en.lproj、zh-Hans.lproj 及系统/自定义保留语言".to_string(),
        ],
    })
}

/// 根据扫描到的通用二进制列表构造受保护或可裁剪的清理候选项。
fn build_universal_binary_item(
    ctx: &AppSlimmingContext<'_>,
    entries: &[UniversalBinaryEntry],
    total_foreign_bytes: u64,
    host_arch: &str,
) -> Option<CleanupItem> {
    let item_id = format!("slimming:binary:{}", ctx.app_path_str);
    let rel_paths: Vec<&str> = entries.iter().map(|e| e.rel_path.as_str()).collect();
    let foreign_set: BTreeSet<&str> = entries
        .iter()
        .flat_map(|e| e.foreign_arches.iter().map(String::as_str))
        .collect();
    let foreign_desc = foreign_set.into_iter().collect::<Vec<_>>().join(" / ");
    let preview = format_preview_list(&rel_paths, 3);

    let (risk, action, resource_id, protection_reason, reason, rebuild_hint, posture_note) =
        match ctx.posture {
            CodeSignPosture::Protected { reason: prot } => (
                CleanupRiskLevel::Protected,
                CleanupActionKind::AdvisoryOnly,
                format!("advisory:slimming:binary:{}", ctx.app_path_str),
                Some(prot.clone()),
                format!(
                    "检测到 {} 个 Universal Mach-O 二进制含非本机架构（{foreign_desc}），受签名保护仅作体积估算",
                    entries.len()
                ),
                None,
                format!("签名分级：受保护（{prot}）"),
            ),
            CodeSignPosture::Resignable { summary, .. } => (
                CleanupRiskLevel::ReviewRequired,
                CleanupActionKind::ThinUniversalBinary,
                format!("thin:{host_arch}:{}", rel_paths.join("|")),
                None,
                format!(
                    "检测到 {} 个 Universal Mach-O 二进制含非本机架构（{foreign_desc}），可裁剪为仅保留 {host_arch} 架构",
                    entries.len()
                ),
                Some(
                    "不可撤销：将通过 lipo 裁剪非宿主机架构切片并执行 ad-hoc 重签名与完整性校验，失败时自动从临时备份回滚"
                        .to_string(),
                ),
                format!("签名分级：{summary}"),
            ),
        };

    if ctx.config.is_ignored(&item_id) || ctx.config.is_ignored(&resource_id) {
        return None;
    }

    Some(CleanupItem {
        id: item_id,
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "通用二进制架构瘦身".to_string(),
        title: format!("{} · 通用二进制瘦身（移除 {foreign_desc}）", ctx.app_name),
        target_path: ctx.app_path_str.to_string(),
        resource_id,
        size_bytes: total_foreign_bytes,
        last_modified_epoch_secs: ctx.mtime,
        inactive_days: None,
        risk,
        action,
        recommended_selected: false,
        reason,
        rebuild_hint,
        group_id: Some(format!("slimming:app:{}", ctx.app_path_str)),
        group_title: Some(format!("应用瘦身 · {}", ctx.app_name)),
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec![
            posture_note,
            format!("保留宿主机架构：{host_arch} · 待移除架构：{foreign_desc}"),
            format!("涉及二进制（{} 个）：{preview}", entries.len()),
        ],
    })
}

/// 当 Info.plist 缺失展示名时提取应用包文件名主干作为名称。
fn fallback_app_name(app_path: &Path) -> String {
    app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Application")
        .to_string()
}

/// 将字符串列表截断格式化为带剩余数量后缀的紧凑预览文本。
fn format_preview_list(items: &[&str], limit: usize) -> String {
    if items.len() <= limit {
        return items.join("、");
    }
    let head = items[..limit].join("、");
    format!("{head} 等共 {} 项", items.len())
}

#[cfg(test)]
#[path = "binary_slimming_cov_tests.rs"]
mod cov_tests;
