//! 系统与应用安全缓存、大体积日志及空间提醒项扫描。

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;

use crate::active_guard::ActiveUsageSnapshot;
use crate::system_cache_scan::{
    CacheScanContext, scan_general_user_caches, scan_system_caches, scan_system_logs,
    scan_user_logs,
};

const MIN_APP_CACHE_BYTES: u64 = 15 * 1_048_576; // 安全应用缓存纳入扫描的最小体积阈值
const MIN_GENERAL_CACHE_BYTES: u64 = 10 * 1_048_576; // 通用用户与系统缓存纳入扫描的最小体积阈值
const MIN_LARGE_LOG_BYTES: u64 = 10 * 1_048_576; // 近期大体积日志纳入扫描的最小体积阈值
const MIN_AGED_LOG_BYTES: u64 = 1_048_576; // 过期历史日志纳入扫描的最小体积阈值
const MIN_AGED_LOG_DAYS: u32 = 30; // 历史日志判定为过期可清理的不活跃天数阈值
const MIN_TRASH_ADVISORY_BYTES: u64 = 100 * 1_048_576; // 废纸篓空间提醒触发的最小体积阈值

/// 封装系统与应用缓存及日志扫描的可配置阈值参数。
#[derive(Debug, Clone, Copy)]
pub struct SystemCacheThresholds {
    pub app_cache_min_bytes: u64,
    pub general_cache_min_bytes: u64,
    pub large_log_min_bytes: u64,
    pub aged_log_min_bytes: u64,
    pub aged_log_min_days: u32,
}

impl Default for SystemCacheThresholds {
    /// 返回生产环境默认的缓存与日志扫描体积及过期天数阈值。
    fn default() -> Self {
        Self {
            app_cache_min_bytes: MIN_APP_CACHE_BYTES,
            general_cache_min_bytes: MIN_GENERAL_CACHE_BYTES,
            large_log_min_bytes: MIN_LARGE_LOG_BYTES,
            aged_log_min_bytes: MIN_AGED_LOG_BYTES,
            aged_log_min_days: MIN_AGED_LOG_DAYS,
        }
    }
}

impl SystemCacheThresholds {
    /// 使用统一的最小字节阈值构造便于测试的缓存与日志扫描参数。
    pub fn uniform(min_bytes: u64) -> Self {
        Self {
            app_cache_min_bytes: min_bytes,
            general_cache_min_bytes: min_bytes,
            large_log_min_bytes: min_bytes.max(1),
            aged_log_min_bytes: min_bytes.max(1),
            aged_log_min_days: MIN_AGED_LOG_DAYS,
        }
    }
}

/// 描述单个可安全重建的应用缓存目录规则。
struct SafeAppCacheRule {
    id: &'static str,
    app: &'static str,
    title: &'static str,
    rel_path: &'static str,
    reason: &'static str,
}

const SAFE_APP_CACHE_RULES: &[SafeAppCacheRule] = &[
    // 浏览器、编辑器与媒体应用可重建缓存规则表
    SafeAppCacheRule {
        id: "chrome_cache",
        app: "Google Chrome",
        title: "Chrome 网页与媒体缓存",
        rel_path: "Library/Caches/Google/Chrome",
        reason: "Chrome 临时网页缓存（不影响书签、密码与登录态），重新访问网页自动重建",
    },
    SafeAppCacheRule {
        id: "edge_cache",
        app: "Microsoft Edge",
        title: "Edge 浏览器缓存",
        rel_path: "Library/Caches/Microsoft Edge",
        reason: "Edge 临时缓存目录，不影响账号登录状态与收藏夹",
    },
    SafeAppCacheRule {
        id: "arc_cache",
        app: "Arc",
        title: "Arc 浏览器缓存",
        rel_path: "Library/Caches/company.thebrowser.Browser",
        reason: "Arc 临时网页与资源缓存，不影响空间标签与登录状态",
    },
    SafeAppCacheRule {
        id: "firefox_cache",
        app: "Firefox",
        title: "Firefox 浏览器缓存",
        rel_path: "Library/Caches/Firefox",
        reason: "Firefox 网页临时缓存，不影响个人配置文件",
    },
    SafeAppCacheRule {
        id: "vscode_cached_data",
        app: "VS Code",
        title: "VS Code 字节码与更新缓存",
        rel_path: "Library/Application Support/Code/CachedData",
        reason: "VS Code 旧版本 V8 字节码缓存，不影响插件与工作区配置",
    },
    SafeAppCacheRule {
        id: "vscode_cache",
        app: "VS Code",
        title: "VS Code 渲染缓存",
        rel_path: "Library/Application Support/Code/Cache",
        reason: "VS Code 界面临时缓存目录，重启自动重建",
    },
    SafeAppCacheRule {
        id: "cursor_cached_data",
        app: "Cursor",
        title: "Cursor 字节码缓存",
        rel_path: "Library/Application Support/Cursor/CachedData",
        reason: "Cursor 旧版本 V8 字节码缓存，不影响扩展与配置",
    },
    SafeAppCacheRule {
        id: "slack_cache",
        app: "Slack",
        title: "Slack 媒体与网页缓存",
        rel_path: "Library/Application Support/Slack/Cache",
        reason: "Slack 图片/资源临时缓存，不影响聊天记录与登录状态",
    },
    SafeAppCacheRule {
        id: "discord_cache",
        app: "Discord",
        title: "Discord 媒体缓存",
        rel_path: "Library/Application Support/discord/Cache",
        reason: "Discord 临时图片与资源缓存，不影响聊天历史",
    },
    SafeAppCacheRule {
        id: "spotify_cache",
        app: "Spotify",
        title: "Spotify 音频流缓存",
        rel_path: "Library/Caches/com.spotify.client",
        reason: "Spotify 播放缓存，清理后重听歌曲自动缓存",
    },
    SafeAppCacheRule {
        id: "diagnostic_reports",
        app: "macOS 崩溃日志",
        title: "用户应用崩溃与诊断报告",
        rel_path: "Library/Logs/DiagnosticReports",
        reason: "历史应用崩溃 `.ips`/`.crash` 诊断日志，排障完成后可安全清理",
    },
];

/// 扫描当前用户主目录及系统资源库下的缓存、日志与空间提醒项。
pub fn scan_system_and_app_caches(
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_system_and_app_caches_with_context(
        &home,
        Some(Path::new("/Library")),
        config,
        active_guard,
        SystemCacheThresholds::default(),
    )
}

/// 在指定主目录与体积阈值下扫描系统与应用缓存及提醒项。
pub fn scan_system_and_app_caches_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    scan_system_and_app_caches_with_context(
        home,
        None,
        config,
        &ActiveUsageSnapshot::default(),
        SystemCacheThresholds::uniform(min_bytes),
    )
}

/// 在显式指定主目录、可选系统资源库与活跃快照下扫描全部缓存和日志条目。
pub fn scan_system_and_app_caches_with_context(
    home: &Path,
    system_library: Option<&Path>,
    config: &CleanupConfig,
    active_guard: &ActiveUsageSnapshot,
    thresholds: SystemCacheThresholds,
) -> Vec<CleanupItem> {
    let ctx = CacheScanContext {
        config,
        active_guard,
        thresholds,
        current_uid: fs::metadata(home).ok().map(|m| m.uid()),
        now: now_epoch_secs(),
    };
    let mut items = scan_safe_app_caches(home, &ctx);
    items.extend(scan_general_user_caches(home, &ctx));
    if let Some(sys_lib) = system_library {
        items.extend(scan_system_caches(sys_lib, &ctx));
    }
    items.extend(scan_large_user_logs(home, &ctx));
    if let Some(sys_lib) = system_library {
        items.extend(scan_system_logs(sys_lib, &ctx));
    }
    if let Some(trash_item) = build_trash_advisory(home) {
        items.push(trash_item);
    }
    if let Some(tm_item) = build_timemachine_advisory() {
        items.push(tm_item);
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

/// 扫描预定义规则表中的安全应用缓存目录。
fn scan_safe_app_caches(home: &Path, ctx: &CacheScanContext<'_>) -> Vec<CleanupItem> {
    SAFE_APP_CACHE_RULES
        .par_iter()
        .filter_map(|rule| build_safe_app_cache_item(home, rule, ctx))
        .collect()
}

/// 根据单条安全缓存规则构造对应清理项。
fn build_safe_app_cache_item(
    home: &Path,
    rule: &SafeAppCacheRule,
    ctx: &CacheScanContext<'_>,
) -> Option<CleanupItem> {
    let path = home.join(rule.rel_path);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if ctx.config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(&path).is_err() {
        return None;
    }
    let size_bytes = calculate_path_size_bytes(&path);
    if size_bytes < ctx.thresholds.app_cache_min_bytes {
        return None;
    }
    let mtime = mtime_epoch_secs(&path);
    let leaf = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rule.app);
    let active_hit = ctx
        .active_guard
        .match_running_app_for_entry(leaf, &path)
        .or_else(|| {
            ctx.active_guard
                .match_running_app_for_entry(rule.app, &path)
        });
    let (risk, action, selected, protection_reason) = if let Some(hit) = active_hit {
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            false,
            Some(format!("关联应用正在运行（{hit}），暂不清理其缓存")),
        )
    } else {
        (
            CleanupRiskLevel::Safe,
            CleanupActionKind::MoveToTrash,
            true,
            None,
        )
    };

    Some(CleanupItem {
        id: format!("syscache:{}", rule.id),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: rule.app.to_string(),
        title: rule.title.to_string(),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, ctx.now)),
        risk,
        action,
        recommended_selected: selected,
        reason: rule.reason.to_string(),
        rebuild_hint: Some("可安全重建的缓存或历史诊断日志；移入废纸篓可撤销".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec![format!("应用/来源：{}", rule.app)],
    })
}

/// 扫描用户日志目录中超出体积或过期阈值的历史应用日志条目。
fn scan_large_user_logs(home: &Path, ctx: &CacheScanContext<'_>) -> Vec<CleanupItem> {
    scan_user_logs(home, ctx)
}

/// 检测用户废纸篓占用空间并在超阈值时构造只读提醒项。
fn build_trash_advisory(home: &Path) -> Option<CleanupItem> {
    let trash_dir = home.join(".Trash");
    if !trash_dir.is_dir() {
        return None;
    }
    let trash_bytes = calculate_path_size_bytes(&trash_dir);
    if trash_bytes < MIN_TRASH_ADVISORY_BYTES {
        return None;
    }

    Some(CleanupItem {
        id: "advisory:trash".to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "废纸篓占用提醒".to_string(),
        title: "macOS 废纸篓当前已占用空间".to_string(),
        target_path: trash_dir.to_string_lossy().to_string(),
        resource_id: "advisory:trash".to_string(),
        size_bytes: trash_bytes,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Protected,
        action: CleanupActionKind::AdvisoryOnly,
        recommended_selected: false,
        reason: "废纸篓中仍保留待清空的历史文件，可在 Finder 中确认无误后手动清倒废纸篓以真正释放磁盘空间".to_string(),
        rebuild_hint: Some(
            "OhMyMac 默认只做可撤销移入废纸篓，不在后台自动清空废纸篓".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: Some("只读空间提醒，请在 Finder 中手动清倒废纸篓".to_string()),
        metadata_notes: vec!["类型：只读空间提醒".to_string()],
    })
}

/// 检测本地时间机器快照数量并构造只读空间提醒项。
fn build_timemachine_advisory() -> Option<CleanupItem> {
    let snapshots = list_local_timemachine_snapshots()?;
    if snapshots.is_empty() {
        return None;
    }
    let count = snapshots.len();
    let preview = snapshots
        .iter()
        .take(3)
        .cloned()
        .collect::<Vec<_>>()
        .join("、");

    Some(CleanupItem {
        id: "advisory:tm_snapshots".to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "Time Machine 本地快照".to_string(),
        title: format!("检测到 {count} 个本地 Time Machine APFS 快照"),
        target_path: "/".to_string(),
        resource_id: "advisory:tm_snapshots".to_string(),
        size_bytes: 0,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Protected,
        action: CleanupActionKind::AdvisoryOnly,
        recommended_selected: false,
        reason: "本地快照会占用 macOS「可清除空间」，磁盘紧张时系统通常自动回收；如需立即释放可用 `tmutil deletelocalsnapshots` 按需清理".to_string(),
        rebuild_hint: Some("只读检测，不会擅自删除你的 Time Machine 备份快照".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: Some("系统快照只读提醒，需由用户在终端或时间机器中按需管理".to_string()),
        metadata_notes: vec![format!("快照数量：{count}"), format!("示例：{preview}")],
    })
}

/// 查询根目录上的本地时间机器快照名称列表。
fn list_local_timemachine_snapshots() -> Option<Vec<String>> {
    let output = Command::new("/usr/bin/tmutil")
        .args(["listlocalsnapshots", "/"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let snapshots: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("com.apple.TimeMachine."))
        .map(|s| s.to_string())
        .collect();
    Some(snapshots)
}

#[cfg(test)]
#[path = "system_app_caches_tests.rs"]
mod tests;
