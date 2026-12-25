//! 实现 macOS 系统共享最近记录（`.sfl3`/`.sfl2`）与访达最近文件夹历史的扫描、清理与守护进程刷新。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use omm_domain::{
    DomainError, MacOsSafetyGuard, PrivacyCategory, PrivacyCleanOutcome, PrivacyFinding,
    SafetyGuard,
};

use crate::path_safety::{AtomicFileBackup, ensure_safe_regular_file, remove_safe_target};

static FINDER_TMP_SEQ: AtomicU64 = AtomicU64::new(1); // 访达属性列表原子写入序号计数器
#[cfg(target_os = "macos")]
const KILLALL_TIMEOUT_SECS: u64 = 3; // 刷新 sharedfilelistd 守护进程的最大超时秒数
const FINDER_PLIST_FINDING_ID: &str = "privacy:recent:finder_plist"; // 访达最近记录条目的固定唯一标识

/// 扫描共享文件列表 `.sfl3`/`.sfl2` 与访达 `com.apple.finder.plist` 中的最近访问痕迹。
pub fn scan_recent_items(home_dir: &Path, warnings: &mut Vec<String>) -> Vec<PrivacyFinding> {
    let mut findings = Vec::new();
    let sfl_root = home_dir.join("Library/Application Support/com.apple.sharedfilelist");
    if let Ok(meta) = fs::symlink_metadata(&sfl_root) {
        if meta.file_type().is_symlink() {
            warnings.push(
                "Skipped com.apple.sharedfilelist because directory is a symlink".to_string(),
            );
        } else if meta.is_dir() {
            collect_sfl_dir(&sfl_root, &sfl_root, &mut findings, warnings);
            let app_recent = sfl_root.join("ApplicationRecentDocuments");
            if let Ok(sub_meta) = fs::symlink_metadata(&app_recent)
                && !sub_meta.file_type().is_symlink()
                && sub_meta.is_dir()
            {
                collect_sfl_dir(&app_recent, &sfl_root, &mut findings, warnings);
            }
        }
    }
    scan_finder_recent_plist(home_dir, &mut findings);
    findings.sort_by(|a, b| a.id.cmp(&b.id));
    findings
}

/// 清理单条系统最近记录或访达最近文件夹条目，并在允许时刷新 `sharedfilelistd`。
pub fn clean_recent_item(
    home_dir: &Path,
    finding: &PrivacyFinding,
    dry_run: bool,
    refresh_daemons: bool,
) -> PrivacyCleanOutcome {
    let Some(raw_path) = finding.target_path.as_deref() else {
        return recent_failed(&finding.id, "recent item finding is missing target path");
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
    if let Err(err) = ensure_safe_regular_file(target, &sfl_root) {
        return recent_failed(&finding.id, &err.to_string());
    }
    if dry_run {
        return PrivacyCleanOutcome {
            finding_id: finding.id.clone(),
            succeeded: true,
            items_removed: finding.item_count.max(1),
            bytes_reclaimed: finding.size_bytes,
            preserved_whitelisted_cookies: 0,
            skipped_reason: None,
            error: None,
        };
    }
    match remove_safe_target(target, &sfl_root) {
        Ok((items, bytes)) => {
            if refresh_daemons && items > 0 {
                refresh_sharedfilelist_daemon();
            }
            PrivacyCleanOutcome {
                finding_id: finding.id.clone(),
                succeeded: true,
                items_removed: items,
                bytes_reclaimed: bytes,
                preserved_whitelisted_cookies: 0,
                skipped_reason: None,
                error: None,
            }
        }
        Err(err) => recent_failed(&finding.id, &err.to_string()),
    }
}

/// 收集指定目录下的合法 `.sfl3`/`.sfl2` 文件并过滤掉任何符号链接或越界目标。
fn collect_sfl_dir(
    dir: &Path,
    sfl_root: &Path,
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
            || ensure_safe_regular_file(&path, sfl_root).is_err()
        {
            continue;
        }
        let size = omm_scanner::calculate_path_size_bytes(&path);
        let rel_name = path
            .strip_prefix(sfl_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        findings.push(PrivacyFinding {
            id: format!("privacy:recent:sfl:{}", slugify(&rel_name)),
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
    if ensure_safe_regular_file(&plist_path, &prefs_dir).is_err() {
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
) -> PrivacyCleanOutcome {
    let prefs_dir = home_dir.join("Library/Preferences");
    let canonical = match ensure_safe_regular_file(target, &prefs_dir) {
        Ok(path) => path,
        Err(err) => return recent_failed(finding_id, &err.to_string()),
    };
    if dry_run {
        return PrivacyCleanOutcome {
            finding_id: finding_id.to_string(),
            succeeded: true,
            items_removed: estimated_count,
            bytes_reclaimed: 0,
            preserved_whitelisted_cookies: 0,
            skipped_reason: None,
            error: None,
        };
    }
    match rewrite_finder_plist_without_recents(&canonical, &prefs_dir) {
        Ok((removed, reclaimed)) => PrivacyCleanOutcome {
            finding_id: finding_id.to_string(),
            succeeded: true,
            items_removed: removed,
            bytes_reclaimed: reclaimed,
            preserved_whitelisted_cookies: 0,
            skipped_reason: None,
            error: None,
        },
        Err(err) => recent_failed(finding_id, &err.to_string()),
    }
}

/// 带同目录 0700 备份与原子重命名地移除访达属性列表中的最近访问键。
fn rewrite_finder_plist_without_recents(
    canonical: &Path,
    prefs_dir: &Path,
) -> Result<(u64, u64), DomainError> {
    let size_before = omm_scanner::calculate_path_size_bytes(canonical);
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
    let backup = AtomicFileBackup::create(canonical, false)?;
    let seq = FINDER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp: PathBuf = canonical
        .parent()
        .unwrap_or(prefs_dir)
        .join(format!(".omm-finder-plist-{}-{seq}", std::process::id()));
    if let Err(err) = value.to_file_binary(&temp) {
        let _ = fs::remove_file(&temp);
        let _ = backup.restore();
        backup.cleanup();
        return Err(DomainError::ProviderFailure {
            provider: "protection".to_string(),
            message: format!("failed to write Finder plist: {err}"),
        });
    }
    if let Err(source) = fs::rename(&temp, canonical) {
        let _ = fs::remove_file(&temp);
        let _ = backup.restore();
        backup.cleanup();
        return Err(DomainError::Io {
            path: canonical.to_path_buf(),
            source,
        });
    }
    let size_after = omm_scanner::calculate_path_size_bytes(canonical);
    backup.cleanup();
    Ok((removed, size_before.saturating_sub(size_after)))
}

/// 在 macOS 上通过限定参数数组向 `sharedfilelistd` 发送 HUP 信号以平滑刷新最近列表缓存。
fn refresh_sharedfilelist_daemon() {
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

/// 判断路径是否具备 `.sfl3` 或 `.sfl2` 共享文件列表后缀。
fn is_sfl_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("sfl3") || ext.eq_ignore_ascii_case("sfl2"))
}

/// 为常见共享文件列表文件名生成可读展示标题。
fn friendly_sfl_title(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Recent Items");
    if name.contains("RecentApplications") {
        return "Recent Applications (.sfl3)".to_string();
    }
    if name.contains("RecentDocuments") {
        return "Recent Documents (.sfl3)".to_string();
    }
    if name.contains("RecentServers") || name.contains("RecentHosts") {
        return "Recent Servers & Hosts (.sfl3)".to_string();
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
fn recent_failed(finding_id: &str, message: &str) -> PrivacyCleanOutcome {
    PrivacyCleanOutcome {
        finding_id: finding_id.to_string(),
        succeeded: false,
        items_removed: 0,
        bytes_reclaimed: 0,
        preserved_whitelisted_cookies: 0,
        skipped_reason: None,
        error: Some(message.to_string()),
    }
}
