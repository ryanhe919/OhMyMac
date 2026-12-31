//! 实现 macOS 系统共享最近记录（`.sfl4`/`.sfl3`/`.sfl2`）与访达最近文件夹历史的扫描、清理与批量守护进程刷新。

use std::fs;
use std::path::Path;

use omm_domain::{
    DomainError, MacOsSafetyGuard, PrivacyCategory, PrivacyCleanOutcome, PrivacyFinding,
    SafetyGuard,
};

use crate::path_safety::{
    atomic_replace_with_backup, ensure_safe_regular_file, remove_safe_target, stable_short_hash,
};

#[cfg(target_os = "macos")]
const KILLALL_TIMEOUT_SECS: u64 = 3; // 刷新系统守护进程的最大超时秒数
const FINDER_PLIST_FINDING_ID: &str = "privacy:recent:finder_plist"; // 访达最近记录条目的固定唯一标识
const ALLOWED_ROOT_RECENT_SFL_PREFIXES: &[&str] = &[
    // 共享文件列表根目录仅允许纳入清理的纯最近记录前缀（严格排除 FavoriteItems/FavoriteVolumes/FavoriteServers/SessionLoginItems）
    "com.apple.lssharedfilelist.recentapplications.",
    "com.apple.lssharedfilelist.recentdocuments.",
    "com.apple.lssharedfilelist.recentservers.",
    "com.apple.lssharedfilelist.recenthosts.",
];
const APP_RECENT_SUBDIRS: &[&str] = &[
    // 各应用最近文档子目录名称（含 macOS 真实标准名与兼容短名）
    "com.apple.LSSharedFileList.ApplicationRecentDocuments",
    "ApplicationRecentDocuments",
];

/// 封装单条系统最近记录清理结果以及是否需要在批次结束后刷新系统守护进程的标记。
#[derive(Debug, Clone)]
pub struct RecentCleanEffect {
    /// 单条隐私清理执行回执。
    pub outcome: PrivacyCleanOutcome,
    /// 本条目是否实际删除了 `.sfl3`/`.sfl2` 共享文件列表。
    pub sfl_cleaned: bool,
    /// 本条目是否实际修改了访达偏好设置属性列表。
    pub finder_plist_cleaned: bool,
}

/// 扫描共享文件列表（`.sfl4`/`.sfl3`/`.sfl2`，严格白名单排除收藏夹）与访达 `com.apple.finder.plist` 中的最近访问痕迹。
pub fn scan_recent_items(home_dir: &Path, warnings: &mut Vec<String>) -> Vec<PrivacyFinding> {
    let mut findings = Vec::new();
    let sfl_root = home_dir.join("Library/Application Support/com.apple.sharedfilelist");
    if let Ok(meta) = fs::symlink_metadata(&sfl_root) {
        if meta.file_type().is_symlink() {
            warnings.push(
                "Skipped com.apple.sharedfilelist because directory is a symlink".to_string(),
            );
        } else if meta.is_dir() {
            collect_sfl_dir(
                home_dir,
                &sfl_root,
                &sfl_root,
                true,
                &mut findings,
                warnings,
            );
            for subdir in APP_RECENT_SUBDIRS {
                let app_recent = sfl_root.join(subdir);
                if let Ok(sub_meta) = fs::symlink_metadata(&app_recent)
                    && !sub_meta.file_type().is_symlink()
                    && sub_meta.is_dir()
                {
                    collect_sfl_dir(
                        home_dir,
                        &app_recent,
                        &sfl_root,
                        false,
                        &mut findings,
                        warnings,
                    );
                }
            }
        }
    }
    scan_finder_recent_plist(home_dir, &mut findings);
    findings.sort_by(|a, b| a.id.cmp(&b.id));
    findings
}

/// 清理单条系统最近记录或访达最近文件夹条目，并返回供批尾统一刷新的守护进程标记。
pub fn clean_recent_item(
    home_dir: &Path,
    finding: &PrivacyFinding,
    dry_run: bool,
) -> RecentCleanEffect {
    let Some(raw_path) = finding.target_path.as_deref() else {
        return failed_effect(&finding.id, "recent item finding is missing target path");
    };
    let target = Path::new(raw_path);
    if finding.id == FINDER_PLIST_FINDING_ID {
        return clean_finder_recent_plist(
            home_dir,
            &finding.id,
            target,
            finding.item_count,
            dry_run,
        );
    }
    let sfl_root = home_dir.join("Library/Application Support/com.apple.sharedfilelist");
    if let Err(err) = ensure_safe_regular_file(home_dir, &sfl_root, target) {
        if matches!(err, DomainError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::NotFound)
        {
            return RecentCleanEffect {
                outcome: PrivacyCleanOutcome {
                    finding_id: finding.id.clone(),
                    succeeded: true,
                    items_removed: 0,
                    bytes_reclaimed: 0,
                    preserved_whitelisted_cookies: 0,
                    skipped_reason: None,
                    error: None,
                },
                sfl_cleaned: false,
                finder_plist_cleaned: false,
            };
        }
        return failed_effect(&finding.id, &err.to_string());
    }
    if dry_run {
        return RecentCleanEffect {
            outcome: PrivacyCleanOutcome {
                finding_id: finding.id.clone(),
                succeeded: true,
                items_removed: finding.item_count.max(1),
                bytes_reclaimed: finding.size_bytes,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            },
            sfl_cleaned: false,
            finder_plist_cleaned: false,
        };
    }
    match remove_safe_target(home_dir, &sfl_root, target) {
        Ok((items, bytes)) => RecentCleanEffect {
            outcome: PrivacyCleanOutcome {
                finding_id: finding.id.clone(),
                succeeded: true,
                items_removed: items,
                bytes_reclaimed: bytes,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            },
            sfl_cleaned: items > 0,
            finder_plist_cleaned: false,
        },
        Err(err) => failed_effect(&finding.id, &err.to_string()),
    }
}

/// 在批次结束后统一向 `sharedfilelistd` 发送一次 HUP 信号以平滑刷新共享最近列表缓存。
pub fn refresh_sharedfilelist_daemon() {
    #[cfg(target_os = "macos")]
    {
        use std::time::Duration;

        let _ = omm_scanner::run_command_output_sync(
            Path::new("/usr/bin/killall"),
            &["-HUP", "sharedfilelistd"],
            Duration::from_secs(KILLALL_TIMEOUT_SECS),
        );
    }
}

/// 在修改真实登录用户的访达偏好属性列表后刷新 `cfprefsd`，防止内存缓存回写覆盖已清理键。
pub fn flush_finder_preferences_daemon() {
    #[cfg(target_os = "macos")]
    {
        use std::time::Duration;

        let _ = omm_scanner::run_command_output_sync(
            Path::new("/usr/bin/killall"),
            &["-HUP", "cfprefsd"],
            Duration::from_secs(KILLALL_TIMEOUT_SECS),
        );
    }
}

/// 收集指定目录下的合法 `.sfl4`/`.sfl3`/`.sfl2` 最近记录文件，根目录强制按白名单排除 Finder 边栏收藏。
fn collect_sfl_dir(
    home_dir: &Path,
    dir: &Path,
    sfl_root: &Path,
    root_allowlist_only: bool,
    findings: &mut Vec<PrivacyFinding>,
    warnings: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !is_sfl_extension(&path) {
            continue;
        }
        if root_allowlist_only && !is_allowed_root_recent_sfl(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!(
                "Rejected symlink in sharedfilelist: {}",
                path.display()
            ));
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if MacOsSafetyGuard.validate_removable(&path).is_err()
            || ensure_safe_regular_file(home_dir, sfl_root, &path).is_err()
        {
            continue;
        }
        let size = omm_scanner::calculate_path_size_bytes(&path);
        let rel_name = path
            .strip_prefix(sfl_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let short_hash = stable_short_hash(&rel_name);
        findings.push(PrivacyFinding {
            id: format!("privacy:recent:sfl:{}_{short_hash}", slugify(&rel_name)),
            category: PrivacyCategory::SystemRecentItems,
            browser: None,
            profile_name: None,
            title: friendly_sfl_title(&path),
            subtitle: path.to_string_lossy().to_string(),
            target_path: Some(path.to_string_lossy().to_string()),
            ssid: None,
            wifi_interface: None,
            size_bytes: size,
            item_count: 1,
            browser_running: false,
            requires_fda: false,
            whitelisted_cookie_count: 0,
            is_selectable: true,
        });
    }
}

/// 扫描访达偏好文件中的 `FXRecentFolders` 与 `GoToFieldHistory` 最近路径记录。
fn scan_finder_recent_plist(home_dir: &Path, findings: &mut Vec<PrivacyFinding>) {
    let prefs_dir = home_dir.join("Library/Preferences");
    let plist_path = prefs_dir.join("com.apple.finder.plist");
    if ensure_safe_regular_file(home_dir, &prefs_dir, &plist_path).is_err() {
        return;
    }
    let Ok(value) = plist::Value::from_file(&plist_path) else {
        return;
    };
    let Some(dict) = value.as_dictionary() else {
        return;
    };
    let recent_folders = dict
        .get("FXRecentFolders")
        .and_then(plist::Value::as_array)
        .map(|arr| arr.len() as u64)
        .unwrap_or(0);
    let goto_history = dict
        .get("GoToFieldHistory")
        .and_then(plist::Value::as_array)
        .map(|arr| arr.len() as u64)
        .unwrap_or(0);
    let total = recent_folders.saturating_add(goto_history);
    if total == 0 {
        return;
    }
    let size = omm_scanner::calculate_path_size_bytes(&plist_path);
    findings.push(PrivacyFinding {
        id: FINDER_PLIST_FINDING_ID.to_string(),
        category: PrivacyCategory::SystemRecentItems,
        browser: None,
        profile_name: None,
        title: "Finder Recent Folders & Go-To History".to_string(),
        subtitle: plist_path.to_string_lossy().to_string(),
        target_path: Some(plist_path.to_string_lossy().to_string()),
        ssid: None,
        wifi_interface: None,
        size_bytes: size,
        item_count: total,
        browser_running: false,
        requires_fda: false,
        whitelisted_cookie_count: 0,
        is_selectable: true,
    });
}

/// 仅清除访达偏好文件中的最近文件夹与前往路径键并保留其余访达配置。
fn clean_finder_recent_plist(
    home_dir: &Path,
    finding_id: &str,
    target: &Path,
    estimated_count: u64,
    dry_run: bool,
) -> RecentCleanEffect {
    let prefs_dir = home_dir.join("Library/Preferences");
    let canonical = match ensure_safe_regular_file(home_dir, &prefs_dir, target) {
        Ok(path) => path,
        Err(err) => return failed_effect(finding_id, &err.to_string()),
    };
    if dry_run {
        return RecentCleanEffect {
            outcome: PrivacyCleanOutcome {
                finding_id: finding_id.to_string(),
                succeeded: true,
                items_removed: estimated_count,
                bytes_reclaimed: 0,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            },
            sfl_cleaned: false,
            finder_plist_cleaned: false,
        };
    }
    match rewrite_finder_plist_without_recents(home_dir, &prefs_dir, &canonical) {
        Ok((removed, reclaimed)) => RecentCleanEffect {
            outcome: PrivacyCleanOutcome {
                finding_id: finding_id.to_string(),
                succeeded: true,
                items_removed: removed,
                bytes_reclaimed: reclaimed,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            },
            sfl_cleaned: false,
            finder_plist_cleaned: true,
        },
        Err(err) => failed_effect(finding_id, &err.to_string()),
    }
}

/// 通过共享 0700 备份与 0600 原子替换移除访达属性列表中的最近访问键。
fn rewrite_finder_plist_without_recents(
    home_dir: &Path,
    prefs_dir: &Path,
    canonical: &Path,
) -> Result<(u64, u64), DomainError> {
    let mut value =
        plist::Value::from_file(canonical).map_err(|err| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to parse Finder plist: {err}"),
        })?;
    let mut removed = 0u64;
    if let Some(dict) = value.as_dictionary_mut() {
        for key in ["FXRecentFolders", "GoToFieldHistory"] {
            if let Some(count) = dict
                .get(key)
                .and_then(plist::Value::as_array)
                .map(|arr| arr.len() as u64)
            {
                removed = removed.saturating_add(count);
            }
            dict.insert(key.to_string(), plist::Value::Array(Vec::new()));
        }
    }
    let mut encoded = Vec::new();
    value
        .to_writer_binary(&mut encoded)
        .map_err(|err| DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to encode Finder plist: {err}"),
        })?;
    let reclaimed = atomic_replace_with_backup(home_dir, prefs_dir, canonical, &encoded)?;
    Ok((removed, reclaimed))
}

/// 判断共享文件列表根目录中的文件是否命中允许清理的纯最近记录前缀白名单。
fn is_allowed_root_recent_sfl(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    ALLOWED_ROOT_RECENT_SFL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// 判断路径是否具备 `.sfl4`、`.sfl3` 或 `.sfl2` 共享文件列表后缀。
fn is_sfl_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("sfl4")
                || ext.eq_ignore_ascii_case("sfl3")
                || ext.eq_ignore_ascii_case("sfl2")
        })
}

/// 为常见共享文件列表文件名生成可读展示标题。
fn friendly_sfl_title(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Recent Items");
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("sfl3")
        .to_ascii_lowercase();
    if name.contains("RecentApplications") {
        return format!("Recent Applications (.{ext})");
    }
    if name.contains("RecentDocuments") {
        return format!("Recent Documents (.{ext})");
    }
    if name.contains("RecentServers") || name.contains("RecentHosts") {
        return format!("Recent Servers & Hosts (.{ext})");
    }
    format!("Recent List · {name}")
}

/// 将相对路径字符串规整为稳定小写标识符片段。
fn slugify(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// 构造系统最近记录清理失败回执。
fn failed_effect(finding_id: &str, message: &str) -> RecentCleanEffect {
    RecentCleanEffect {
        outcome: PrivacyCleanOutcome {
            finding_id: finding_id.to_string(),
            succeeded: false,
            items_removed: 0,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: 0,
            skipped_reason: None,
            error: Some(message.to_string()),
        },
        sfl_cleaned: false,
        finder_plist_cleaned: false,
    }
}
