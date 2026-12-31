//! 泛化用户缓存、系统级缓存以及用户与系统日志的权限感知扫描辅助实现。

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs};
use rayon::prelude::*;

use crate::active_guard::ActiveUsageSnapshot;
use crate::system_app_caches::SystemCacheThresholds;

const MAX_LOG_WALK_DEPTH: usize = 4; // 计算日志目录最新活跃时间的最大遍历深度
const MAX_LOG_WALK_ENTRIES: usize = 2000; // 计算日志目录最新活跃时间的最大文件检查上限

const CURATED_CACHE_TOP_ENTRIES: &[&str] = &[
    // 已由专项规则覆盖的 ~/Library/Caches 顶层目录名小写集合
    "google",
    "microsoft edge",
    "company.thebrowser.browser",
    "firefox",
    "com.spotify.client",
    "homebrew",
    "pip",
    "pypoetry",
    "yarn",
    "pnpm",
    "org.swift.swiftpm",
    "cocoapods",
    "ms-playwright",
    "mlx",
    "github-copilot",
    "com.openai.codex",
];

const PROTECTED_CACHE_PREFIXES: &[&str] = &[
    // 禁止通用缓存扫描触碰的系统与自身命名空间前缀
    "com.apple.",
    "group.com.apple.",
    "apple.",
    "dev.ohmymac",
    "ohmymac",
];

const PROTECTED_CACHE_EXACT: &[&str] = &[
    // 禁止通用缓存扫描触碰的系统内置缓存目录精确名称
    "accounts",
    "apple",
    "audiounitcache",
    "biome",
    "calendars",
    "callhistory",
    "cloudkit",
    "colorsync",
    "contacts",
    "coredata",
    "coreservices",
    "crashreporter",
    "desktop pictures",
    "diagnosticreports",
    "familycircle",
    "findmy",
    "geoservices",
    "health",
    "homekit",
    "icloud",
    "identityservices",
    "mail",
    "maps",
    "mediaanalysis",
    "messages",
    "metadata",
    "mobilesync",
    "notes",
    "ohmymac",
    "passkit",
    "photolibrary",
    "photos",
    "quicklook",
    "reminders",
    "safari",
    "sharing",
    "siritts",
    "spotlight",
    "translation",
    "trial",
    "voicetrigger",
    "webkit",
];

const APPLE_CORE_LOG_EXACT: &[&str] = &[
    // 跳过扫描的系统核心诊断与内核日志目录名称
    "bluetooth",
    "coreaudio",
    "crashreporter",
    "diagnosticreports",
    "directoryservice",
    "diskutility",
    "managedclient",
    "osinstall",
    "powermanagement",
    "setup",
    "softwareupdate",
    "sync",
    "thermal",
];

/// 封装缓存与日志扫描阶段共享的配置、活跃快照、阈值及权限上下文。
pub(crate) struct CacheScanContext<'a> {
    pub config: &'a CleanupConfig,
    pub active_guard: &'a ActiveUsageSnapshot,
    pub thresholds: SystemCacheThresholds,
    pub current_uid: Option<u32>,
    pub now: i64,
}

/// 泛化扫描用户缓存目录下除白名单、专项规则与运行中应用外的其余子目录。
pub(crate) fn scan_general_user_caches(
    home: &Path,
    ctx: &CacheScanContext<'_>,
) -> Vec<CleanupItem> {
    let entries = collect_non_symlink_subdirs(&home.join("Library/Caches"));
    entries
        .into_par_iter()
        .filter_map(|(name, path)| build_general_user_cache_item(&name, &path, ctx))
        .collect()
}

/// 扫描系统级缓存目录并根据写权限和管理员属主状态标记风险与提示。
pub(crate) fn scan_system_caches(
    system_library: &Path,
    ctx: &CacheScanContext<'_>,
) -> Vec<CleanupItem> {
    let entries = collect_non_symlink_subdirs(&system_library.join("Caches"));
    entries
        .into_par_iter()
        .filter_map(|(name, path)| build_system_cache_item(&name, &path, ctx))
        .collect()
}

/// 扫描用户日志目录中超出体积阈值或长期不活跃的历史应用日志条目。
pub(crate) fn scan_user_logs(home: &Path, ctx: &CacheScanContext<'_>) -> Vec<CleanupItem> {
    let entries = collect_non_symlink_entries(&home.join("Library/Logs"));
    entries
        .into_par_iter()
        .filter_map(|(name, path)| build_user_log_item(&name, &path, ctx))
        .collect()
}

/// 以管理员权限感知方式扫描系统级日志目录中非核心诊断日志条目。
pub(crate) fn scan_system_logs(
    system_library: &Path,
    ctx: &CacheScanContext<'_>,
) -> Vec<CleanupItem> {
    let entries = collect_non_symlink_entries(&system_library.join("Logs"));
    entries
        .into_par_iter()
        .filter_map(|(name, path)| build_system_log_item(&name, &path, ctx))
        .collect()
}

/// 为单个通用用户应用缓存子目录评估安全策略与活跃占用并构建清理项。
fn build_general_user_cache_item(
    name: &str,
    path: &Path,
    ctx: &CacheScanContext<'_>,
) -> Option<CleanupItem> {
    if is_protected_cache_name(name) || is_curated_cache_top(name) {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(path).is_err() {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(path);
    if size_bytes < ctx.thresholds.general_cache_min_bytes {
        return None;
    }
    let mtime = mtime_epoch_secs(path);
    let active_hit = ctx.active_guard.match_running_app_for_entry(name, path);
    let (risk, action, selected, protection_reason, reason) = if let Some(hit) = active_hit {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            false,
            Some(format!("关联应用正在运行（{hit}），已自动跳过清理")),
            format!("位于 ~/Library/Caches 的应用缓存，检测到 {hit}，关闭应用后再清理更安全"),
        )
    } else {
        (
            CleanupRiskLevel::Safe,
            CleanupActionKind::MoveToTrash,
            true,
            None,
            "位于 ~/Library/Caches 的第三方应用可重建缓存，关闭对应应用后可安全移入废纸篓"
                .to_string(),
        )
    };

    Some(CleanupItem {
        id: format!("syscache:user:{name}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "用户应用缓存".to_string(),
        title: format!("缓存 · {name}"),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, ctx.now)),
        risk,
        action,
        recommended_selected: selected,
        reason,
        rebuild_hint: Some(
            "标准 macOS 应用缓存目录，移入废纸篓可撤销，应用重启自动重建".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec!["位置：~/Library/Caches".to_string()],
    })
}

/// 为单个系统级缓存子目录构造含权限识别与大小统计的清理项。
fn build_system_cache_item(
    name: &str,
    path: &Path,
    ctx: &CacheScanContext<'_>,
) -> Option<CleanupItem> {
    if is_protected_cache_name(name) {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(path).is_err() {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(path);
    if size_bytes < ctx.thresholds.general_cache_min_bytes {
        return None;
    }
    let mtime = mtime_epoch_secs(path);
    let needs_admin = requires_admin_or_readonly(path, ctx.current_uid);
    let active_hit = ctx.active_guard.match_running_app_for_entry(name, path);
    let (risk, action, protection_reason, perm_note) = if let Some(hit) = active_hit {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            Some(format!("关联应用正在运行（{hit}），暂不清理系统级缓存")),
            "状态：关联应用运行中",
        )
    } else if needs_admin {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            Some(
                "位于系统级 /Library/Caches 且需要管理员权限，普通权限无法直接移入废纸篓"
                    .to_string(),
            ),
            "权限：需管理员权限（只读统计）",
        )
    } else {
        (
            CleanupRiskLevel::ReviewRequired,
            CleanupActionKind::MoveToTrash,
            None,
            "权限：当前用户可写",
        )
    };

    Some(CleanupItem {
        id: format!("syscache:system:{name}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "系统级缓存".to_string(),
        title: format!("系统缓存 · {name}"),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, ctx.now)),
        risk,
        action,
        recommended_selected: false,
        reason: "位于 /Library/Caches 的第三方系统级缓存目录，仅在确认无后台服务依赖后按需清理"
            .to_string(),
        rebuild_hint: Some(
            "系统级缓存通常由管理员维护，如需清理请在确认权限后谨慎操作".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec!["位置：/Library/Caches".to_string(), perm_note.to_string()],
    })
}

/// 按体积、嵌套最新活跃时间与运行中应用保护条件构造单条用户应用日志清理项。
fn build_user_log_item(name: &str, path: &Path, ctx: &CacheScanContext<'_>) -> Option<CleanupItem> {
    if is_apple_core_log_name(name) {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(path).is_err() {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(path);
    let mtime = latest_entry_mtime_epoch(path);
    let inactive = mtime.map(|ts| days_since(ts, ctx.now));
    let (is_large, is_aged) = evaluate_log_thresholds(size_bytes, inactive, ctx.thresholds);
    if !is_large && !is_aged {
        return None;
    }
    let active_hit = ctx.active_guard.match_running_app_for_entry(name, path);
    let (risk, action, selected, protection_reason, reason) = if let Some(hit) = active_hit {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            false,
            Some(format!("关联应用正在运行（{hit}），暂不清理其日志")),
            format!("位于 ~/Library/Logs 的应用日志，检测到 {hit}，关闭应用后再清理更安全"),
        )
    } else if is_aged {
        (
            CleanupRiskLevel::Safe,
            CleanupActionKind::MoveToTrash,
            true,
            None,
            format!(
                "已 {} 天未更新的历史应用日志（超过 {} 天阈值），可安全移入废纸篓",
                inactive.unwrap_or(0),
                ctx.thresholds.aged_log_min_days
            ),
        )
    } else {
        (
            CleanupRiskLevel::ReviewRequired,
            CleanupActionKind::MoveToTrash,
            false,
            None,
            "体积较大的近期应用日志，确认无需排障后可安全清理".to_string(),
        )
    };

    Some(CleanupItem {
        id: format!("syscache:log:{name}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "用户应用日志".to_string(),
        title: format!("日志 · {name}"),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: inactive,
        risk,
        action,
        recommended_selected: selected,
        reason,
        rebuild_hint: Some("移入废纸篓可还原；应用继续运行时会自动创建新日志文件".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec!["位置：~/Library/Logs".to_string()],
    })
}

/// 构造单条系统级日志只读或可清理条目。
fn build_system_log_item(
    name: &str,
    path: &Path,
    ctx: &CacheScanContext<'_>,
) -> Option<CleanupItem> {
    if is_apple_core_log_name(name) {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(path).is_err() {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(path);
    let mtime = latest_entry_mtime_epoch(path);
    let inactive = mtime.map(|ts| days_since(ts, ctx.now));
    let (is_large, is_aged) = evaluate_log_thresholds(size_bytes, inactive, ctx.thresholds);
    if !is_large && !is_aged {
        return None;
    }
    let needs_admin = requires_admin_or_readonly(path, ctx.current_uid);
    let (risk, action, protection_reason, perm_note) = if needs_admin {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            Some("位于系统目录 /Library/Logs，移除系统日志需要管理员权限".to_string()),
            "权限：需管理员权限（只读统计）",
        )
    } else {
        (
            CleanupRiskLevel::ReviewRequired,
            CleanupActionKind::MoveToTrash,
            None,
            "权限：当前用户可写",
        )
    };

    Some(CleanupItem {
        id: format!("syscache:syslog:{name}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "系统日志".to_string(),
        title: format!("系统日志 · {name}"),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: inactive,
        risk,
        action,
        recommended_selected: false,
        reason: "位于 /Library/Logs 的非系统核心历史日志，确认无需排障后可按需处理".to_string(),
        rebuild_hint: Some("系统级日志仅建议在确认无排障需求后清理".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec!["位置：/Library/Logs".to_string(), perm_note.to_string()],
    })
}

/// 迭代计算文件或目录及其嵌套子项中最新的修改时间 Unix 秒级时间戳。
fn latest_entry_mtime_epoch(path: &Path) -> Option<i64> {
    let mut latest = mtime_epoch_secs(path);
    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return latest;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return latest;
    }

    let mut stack = vec![(path.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth >= MAX_LOG_WALK_DEPTH || visited >= MAX_LOG_WALK_ENTRIES {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_LOG_WALK_ENTRIES {
                break;
            }
            let child = entry.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if let Some(ts) = mtime_epoch_secs(&child) {
                latest = Some(latest.map_or(ts, |prev| prev.max(ts)));
            }
            if meta.is_dir() && depth + 1 < MAX_LOG_WALK_DEPTH {
                stack.push((child, depth + 1));
            }
        }
    }
    latest
}

/// 评估日志条目是否命中大体积阈值或过期天数阈值。
fn evaluate_log_thresholds(
    size_bytes: u64,
    inactive_days: Option<u32>,
    thresholds: SystemCacheThresholds,
) -> (bool, bool) {
    let is_large = size_bytes >= thresholds.large_log_min_bytes;
    let is_aged = inactive_days.unwrap_or(0) >= thresholds.aged_log_min_days
        && size_bytes >= thresholds.aged_log_min_bytes;
    (is_large, is_aged)
}

/// 收集指定目录下全部非隐藏且非符号链接的直接子目录。
fn collect_non_symlink_subdirs(root: &Path) -> Vec<(String, PathBuf)> {
    collect_non_symlink_entries(root)
        .into_iter()
        .filter(|(_, p)| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
        .collect()
}

/// 收集指定目录下全部非隐藏且非符号链接的直接子项。
fn collect_non_symlink_entries(root: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        result.push((name.to_string(), path));
    }
    result
}

/// 判断缓存目录名称是否命中苹果系统或自身应用保护规则。
fn is_protected_cache_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    PROTECTED_CACHE_EXACT.contains(&lower.as_str())
        || PROTECTED_CACHE_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

/// 判断缓存顶层目录是否已由专项清理规则覆盖。
fn is_curated_cache_top(name: &str) -> bool {
    let lower = name.to_lowercase();
    CURATED_CACHE_TOP_ENTRIES.contains(&lower.as_str())
}

/// 判断日志条目名称是否属于系统核心诊断或自身应用日志范围。
fn is_apple_core_log_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    APPLE_CORE_LOG_EXACT.contains(&lower.as_str())
        || lower.starts_with("com.apple.")
        || lower.starts_with("apple")
        || lower == "ohmymac"
        || lower.starts_with("ohmymac.")
        || lower.starts_with("dev.ohmymac")
}

/// 判断目标路径是否属于管理员属主、只读属性或无父目录写权限位置。
pub(crate) fn requires_admin_or_readonly(path: &Path, current_uid: Option<u32>) -> bool {
    if MacOsSafetyGuard::requires_admin(path) {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if meta.permissions().readonly() || (meta.mode() & 0o200) == 0 {
        return true;
    }
    let Some(uid) = current_uid else {
        return true;
    };
    if meta.uid() != uid {
        return true;
    }
    if let Some(parent) = path.parent()
        && let Ok(pmeta) = fs::metadata(parent)
    {
        let mode = pmeta.mode();
        let owner_writable = (mode & 0o200) != 0;
        let world_writable = (mode & 0o002) != 0;
        if (pmeta.uid() == uid && !owner_writable) || (pmeta.uid() != uid && !world_writable) {
            return true;
        }
    }
    false
}
