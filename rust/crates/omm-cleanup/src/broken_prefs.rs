//! 扫描用户偏好设置目录中无法解析的非系统损坏 Plist 文件。

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{days_since, file_disk_bytes, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;

use crate::system_cache_scan::requires_admin_or_readonly;

const RECENT_WRITE_GRACE_SECS: i64 = 300; // 避开活跃写入者的最近修改保护窗口秒数
const MAX_PREF_PLIST_READ_BYTES: u64 = 4 * 1024 * 1024; // 损坏偏好设置读取的最大字节上限（4 MiB）

const PROTECTED_PREF_PREFIXES: &[&str] = &[
    // 严格跳过的苹果系统与自身应用偏好设置前缀列表
    "com.apple.",
    "apple.",
    ".globalpreferences",
    "org.cups.",
    "dev.ohmymac",
];

const PROTECTED_PREF_EXACT: &[&str] = &[
    // 严格跳过的系统关键偏好设置精确文件名列表
    "loginwindow.plist",
    "pbs.plist",
    "mobilemeaccounts.plist",
    "contextstoreagent.plist",
    "kcfpreferencesanyapplication.plist",
    "com.apple.hitoolbox.plist",
];

/// 扫描当前用户主目录下已损坏的非系统偏好设置文件。
pub fn scan_broken_preferences(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_broken_preferences_in(&home, config, now_epoch_secs())
}

/// 在指定主目录与基准时间戳下扫描用户偏好设置中的损坏 Plist 文件。
pub fn scan_broken_preferences_in(
    home: &Path,
    config: &CleanupConfig,
    now: i64,
) -> Vec<CleanupItem> {
    let prefs_dir = home.join("Library/Preferences");
    let current_uid = fs::metadata(home).ok().map(|m| m.uid());
    let Ok(entries) = fs::read_dir(&prefs_dir) else {
        return Vec::new();
    };
    let candidates: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| extract_candidate_plist(entry.path()))
        .collect();

    let mut items: Vec<CleanupItem> = candidates
        .into_par_iter()
        .filter_map(|(name, path)| evaluate_pref_plist(&name, &path, config, current_uid, now))
        .collect();

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

/// 过滤非隐藏、非符号链接且非系统保护名单的顶层偏好设置候选文件。
fn extract_candidate_plist(path: PathBuf) -> Option<(String, PathBuf)> {
    let name = path.file_name()?.to_str()?.to_string();
    if name.starts_with('.') || !name.to_ascii_lowercase().ends_with(".plist") {
        return None;
    }
    if is_protected_pref_name(&name) {
        return None;
    }
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some((name, path))
}

/// 校验单个偏好设置文件的权限、修改静默窗口与 Plist 语法合法性并构建清理项。
fn evaluate_pref_plist(
    name: &str,
    path: &Path,
    config: &CleanupConfig,
    current_uid: Option<u32>,
    now: i64,
) -> Option<CleanupItem> {
    let path_str = path.to_string_lossy().to_string();
    if config.is_ignored(&path_str)
        || requires_admin_or_readonly(path, current_uid)
        || MacOsSafetyGuard.validate_removable(path).is_err()
    {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.len() > MAX_PREF_PLIST_READ_BYTES {
        return None;
    }
    let mtime = mtime_epoch_secs(path)?;
    if now.saturating_sub(mtime) < RECENT_WRITE_GRACE_SECS {
        return None;
    }

    let bytes = fs::read(path).ok()?;
    let (reason, parse_note) = if bytes.is_empty() {
        (
            "该偏好设置文件为空（0 字节）且已超过 5 分钟未写入，无法解析为有效 Plist".to_string(),
            "文件内容为空（0 字节）".to_string(),
        )
    } else {
        if is_valid_openstep_ascii_plist(&bytes) {
            return None;
        }
        let Err(parse_err) = plist::Value::from_reader(Cursor::new(&bytes)) else {
            return None;
        };
        (
            "该偏好设置文件格式损坏，无法解析为有效的 XML 或二进制 Plist".to_string(),
            format!("解析异常：{parse_err}"),
        )
    };
    let size_bytes = file_disk_bytes(&meta);

    Some(CleanupItem {
        id: format!("broken_pref:{path_str}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "损坏的偏好设置".to_string(),
        title: name.to_string(),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: Some(mtime),
        inactive_days: Some(days_since(mtime, now)),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason,
        rebuild_hint: Some(
            "移入废纸篓可随时还原；应用重新启动时通常会自动重建默认设置".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec!["位置：~/Library/Preferences".to_string(), parse_note],
    })
}

/// 判断文件是否属于合法的 OpenStep / NeXTSTEP ASCII Plist 语法，避免误删旧版合法偏好文件。
fn is_valid_openstep_ascii_plist(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if matches!(compact.as_str(), "{}" | "()" | "{;}") {
        return true;
    }
    let is_dict = trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && trimmed.contains('=')
        && trimmed.contains(';');
    let is_array = trimmed.starts_with('(') && trimmed.ends_with(')');
    is_dict || is_array
}

/// 判断偏好设置文件名是否属于必须跳过的苹果或自身应用配置文件。
fn is_protected_pref_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PROTECTED_PREF_EXACT.contains(&lower.as_str())
        || PROTECTED_PREF_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, SystemTime};

    type TestResult = Result<(), Box<dyn Error>>;

    /// 将指定测试文件的修改时间回拨给定秒数。
    fn backdate_secs(path: &Path, secs: u64) -> TestResult {
        let target = SystemTime::now() - Duration::from_secs(secs);
        fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_modified(target)?;
        Ok(())
    }

    /// 验证损坏偏好扫描精准检出损坏文件并跳过合法文件、系统文件、近期文件与符号链接。
    #[test]
    fn broken_prefs_detects_corrupted_and_skips_valid_apple_recent_and_symlinks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let prefs = home.join("Library/Preferences");
        fs::create_dir_all(&prefs)?;

        let broken_xml = prefs.join("com.example.corrupted.plist");
        fs::write(&broken_xml, b"<?xml version=\"1.0\"?><plist><broken")?;
        backdate_secs(&broken_xml, 900)?;

        let empty_old = prefs.join("com.example.empty.plist");
        fs::write(&empty_old, b"")?;
        backdate_secs(&empty_old, 900)?;

        let broken_recent = prefs.join("com.example.recent.plist");
        fs::write(&broken_recent, b"not-a-plist")?;

        let valid_xml = prefs.join("com.example.valid.plist");
        let mut dict = plist::Dictionary::new();
        dict.insert("Key".to_string(), plist::Value::String("Val".to_string()));
        plist::Value::Dictionary(dict).to_file_xml(&valid_xml)?;
        backdate_secs(&valid_xml, 900)?;

        let apple_broken = prefs.join("com.apple.finder.plist");
        fs::write(&apple_broken, b"corrupted-apple")?;
        backdate_secs(&apple_broken, 900)?;

        let loginwindow = prefs.join("loginwindow.plist");
        fs::write(&loginwindow, b"corrupted-loginwindow")?;
        backdate_secs(&loginwindow, 900)?;

        let pbs = prefs.join("pbs.plist");
        fs::write(&pbs, b"corrupted-pbs")?;
        backdate_secs(&pbs, 900)?;

        let hidden_global = prefs.join(".GlobalPreferences.plist");
        fs::write(&hidden_global, b"corrupted-global")?;
        backdate_secs(&hidden_global, 900)?;

        let self_pref = prefs.join("dev.ohmymac.app.plist");
        fs::write(&self_pref, b"corrupted-self")?;
        backdate_secs(&self_pref, 900)?;

        symlink(&broken_xml, prefs.join("com.example.link.plist"))?;

        let cfg = CleanupConfig::default_macos();
        let items = scan_broken_preferences_in(&home, &cfg, now_epoch_secs());

        let titles: Vec<&str> = items.iter().map(|i| i.title.as_str()).collect();
        assert_eq!(titles.len(), 2);
        assert!(titles.contains(&"com.example.corrupted.plist"));
        assert!(titles.contains(&"com.example.empty.plist"));
        for item in &items {
            assert_eq!(item.category, CleanupCategory::SystemAndAppCaches);
            assert_eq!(item.subcategory, "损坏的偏好设置");
            assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
            assert_eq!(item.action, CleanupActionKind::MoveToTrash);
            assert!(!item.recommended_selected);
        }
        Ok(())
    }

    /// 验证无读取权限的合法 Plist 与极简 OpenStep ASCII Plist 绝不会被误判为损坏文件。
    #[test]
    fn broken_prefs_never_flags_unreadable_or_minimal_openstep_plists() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let prefs = home.join("Library/Preferences");
        fs::create_dir_all(&prefs)?;

        let unreadable_valid = prefs.join("com.example.locked.plist");
        let mut dict = plist::Dictionary::new();
        dict.insert("Token".to_string(), plist::Value::String("ok".to_string()));
        plist::Value::Dictionary(dict).to_file_xml(&unreadable_valid)?;
        backdate_secs(&unreadable_valid, 900)?;
        fs::set_permissions(&unreadable_valid, fs::Permissions::from_mode(0o000))?;

        let openstep_dict = prefs.join("com.example.openstep_dict.plist");
        fs::write(&openstep_dict, b"{}\n")?;
        backdate_secs(&openstep_dict, 900)?;

        let openstep_arr = prefs.join("com.example.openstep_arr.plist");
        fs::write(&openstep_arr, b"()\n")?;
        backdate_secs(&openstep_arr, 900)?;

        let cfg = CleanupConfig::default_macos();
        let items = scan_broken_preferences_in(&home, &cfg, now_epoch_secs());

        fs::set_permissions(&unreadable_valid, fs::Permissions::from_mode(0o644))?;
        assert!(items.is_empty(), "expected no false positives: {items:?}");
        Ok(())
    }
}
