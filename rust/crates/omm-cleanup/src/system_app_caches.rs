use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;

const MIN_APP_CACHE_BYTES: u64 = 15 * 1_048_576; // 15 MB
const MIN_TRASH_ADVISORY_BYTES: u64 = 100 * 1_048_576; // 100 MB

struct SafeAppCacheRule {
    id: &'static str,
    app: &'static str,
    title: &'static str,
    rel_path: &'static str,
    reason: &'static str,
}

/// Strictly targets ONLY rebuildable browser/Electron/media cache folders —
/// NEVER touches Cookies, Login Data, Local Storage, IndexedDB, or chat databases.
const SAFE_APP_CACHE_RULES: &[SafeAppCacheRule] = &[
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

pub fn scan_system_and_app_caches(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_system_and_app_caches_in(&home, config, MIN_APP_CACHE_BYTES)
}

pub fn scan_system_and_app_caches_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();

    let mut items: Vec<CleanupItem> = SAFE_APP_CACHE_RULES
        .par_iter()
        .filter_map(|rule| {
            let path = home.join(rule.rel_path);
            if !path.is_dir() {
                return None;
            }
            let path_str = path.to_string_lossy().to_string();
            if config.is_ignored(&path_str) {
                return None;
            }
            let size_bytes = calculate_path_size_bytes(&path);
            if size_bytes < min_bytes {
                return None;
            }
            let mtime = mtime_epoch_secs(&path);
            Some(CleanupItem {
                id: format!("syscache:{}", rule.id),
                category: CleanupCategory::SystemAndAppCaches,
                subcategory: rule.app.to_string(),
                title: rule.title.to_string(),
                target_path: path_str.clone(),
                resource_id: path_str,
                size_bytes,
                last_modified_epoch_secs: mtime,
                inactive_days: mtime.map(|ts| days_since(ts, now)),
                risk: CleanupRiskLevel::Safe,
                action: CleanupActionKind::MoveToTrash,
                recommended_selected: true,
                reason: rule.reason.to_string(),
                rebuild_hint: Some("可安全重建的缓存或历史诊断日志；移入废纸篓可撤销".to_string()),
                group_id: None,
                group_title: None,
                is_group_primary: false,
                project_root: None,
                protection_reason: None,
                metadata_notes: vec![format!("应用/来源：{}", rule.app)],
            })
        })
        .collect();

    // Large user log subdirectories in ~/Library/Logs (> 30 MB)
    let logs_root = home.join("Library/Logs");
    if logs_root.is_dir()
        && let Ok(entries) = fs::read_dir(&logs_root)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == "DiagnosticReports" || name.starts_with('.') {
                continue;
            }
            let path_str = path.to_string_lossy().to_string();
            if config.is_ignored(&path_str) {
                continue;
            }
            let size_bytes = calculate_path_size_bytes(&path);
            if size_bytes >= 30 * 1_048_576 {
                let mtime = mtime_epoch_secs(&path);
                items.push(CleanupItem {
                    id: format!("syscache:log:{name}"),
                    category: CleanupCategory::SystemAndAppCaches,
                    subcategory: "应用日志".to_string(),
                    title: format!("日志 · {name}"),
                    target_path: path_str.clone(),
                    resource_id: path_str,
                    size_bytes,
                    last_modified_epoch_secs: mtime,
                    inactive_days: mtime.map(|ts| days_since(ts, now)),
                    risk: CleanupRiskLevel::ReviewRequired,
                    action: CleanupActionKind::MoveToTrash,
                    recommended_selected: false,
                    reason: "体积超过 30 MB 的历史应用日志，确认无需排障后可清理".to_string(),
                    rebuild_hint: Some(
                        "移入废纸篓可还原；应用继续运行时会自动创建新日志文件".to_string(),
                    ),
                    group_id: None,
                    group_title: None,
                    is_group_primary: false,
                    project_root: None,
                    protection_reason: None,
                    metadata_notes: vec!["位置：~/Library/Logs".to_string()],
                });
            }
        }
    }

    // Advisory 1: Current ~/.Trash size reminder (read-only)
    let trash_dir = home.join(".Trash");
    if trash_dir.is_dir() {
        let trash_bytes = calculate_path_size_bytes(&trash_dir);
        if trash_bytes >= MIN_TRASH_ADVISORY_BYTES {
            items.push(CleanupItem {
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
                rebuild_hint: Some("OhMyMac 默认只做可撤销移入废纸篓，不在后台自动清空废纸篓".to_string()),
                group_id: None,
                group_title: None,
                is_group_primary: false,
                project_root: None,
                protection_reason: Some("只读空间提醒，请在 Finder 中手动清倒废纸篓".to_string()),
                metadata_notes: vec!["类型：只读空间提醒".to_string()],
            });
        }
    }

    // Advisory 2: Local Time Machine APFS snapshots (read-only)
    if let Some(snapshots) = list_local_timemachine_snapshots()
        && !snapshots.is_empty()
    {
        let count = snapshots.len();
        let preview = snapshots
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("、");
        items.push(CleanupItem {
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
            metadata_notes: vec![
                format!("快照数量：{count}"),
                format!("示例：{preview}"),
            ],
        });
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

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
