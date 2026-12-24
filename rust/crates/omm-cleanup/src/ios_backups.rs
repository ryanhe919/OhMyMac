//! 扫描本地旧版 iOS/iPadOS 设备备份目录与系统固件安装包（.ipsw）。

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{
    calculate_path_size_bytes, days_since, file_disk_bytes, mtime_epoch_secs, now_epoch_secs,
};
use rayon::prelude::*;

const IOS_BACKUP_FDA_RESOURCE_ID: &str = "ios_backup:fda_required"; // iOS 备份缺乏完全磁盘访问权限提示的资源标识

const FIRMWARE_UPDATE_DIRS: &[(&str, &str)] = &[
    // 本地 iOS 与 iPadOS 固件安装包存储相对路径表
    ("iPhone 固件更新", "Library/iTunes/iPhone Software Updates"),
    ("iPad 固件更新", "Library/iTunes/iPad Software Updates"),
    ("iPod 固件更新", "Library/iTunes/iPod Software Updates"),
    (
        "MobileSync 固件缓存",
        "Library/Application Support/MobileSync/Software Updates",
    ),
];

/// 封装 iOS 设备备份与固件扫描产出的清理项及权限告警集合。
#[derive(Debug, Default)]
pub struct IosBackupScanOutput {
    pub items: Vec<CleanupItem>,
    pub warnings: Vec<String>,
}

/// 封装从单个设备备份 Info.plist 解析出的可读设备元信息。
#[derive(Debug, Default)]
struct BackupPlistMetadata {
    device_name: Option<String>,
    product_version: Option<String>,
    product_type: Option<String>,
    last_backup_epoch: Option<i64>,
}

/// 扫描当前用户主目录下的旧 iOS/iPadOS 设备备份与固件安装包。
pub fn scan_ios_backups_and_firmware(config: &CleanupConfig) -> IosBackupScanOutput {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return IosBackupScanOutput::default();
    };
    scan_ios_backups_and_firmware_in(&home, config)
}

/// 在指定主目录下扫描 iOS 设备备份与 .ipsw 固件安装包。
pub fn scan_ios_backups_and_firmware_in(
    home: &Path,
    config: &CleanupConfig,
) -> IosBackupScanOutput {
    let now = now_epoch_secs();
    let mut output = scan_mobile_sync_backups(home, config, now);
    output
        .items
        .extend(scan_firmware_updates(home, config, now));
    output.items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    output
}

/// 表示单个 iOS 设备备份目录的探测结果。
enum BackupProbeOutcome {
    Item(Box<CleanupItem>),
    PermissionDenied,
    Skipped,
}

/// 扫描 MobileSync/Backup 下的设备备份并在缺乏完全磁盘访问权限时优雅降级。
fn scan_mobile_sync_backups(home: &Path, config: &CleanupConfig, now: i64) -> IosBackupScanOutput {
    let backup_root = home.join("Library/Application Support/MobileSync/Backup");
    let entries = match fs::read_dir(&backup_root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return build_fda_restricted_backup_output(&backup_root, config);
        }
        Err(_) => return IosBackupScanOutput::default(),
    };

    let dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?.to_string();
            if name.starts_with('.') {
                return None;
            }
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            Some((name, path))
        })
        .collect();

    let outcomes: Vec<BackupProbeOutcome> = dirs
        .into_par_iter()
        .map(|(name, dir)| build_backup_item(&name, &dir, config, now))
        .collect();

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut reported_fda = false;
    for outcome in outcomes {
        match outcome {
            BackupProbeOutcome::Item(item) => items.push(*item),
            BackupProbeOutcome::PermissionDenied if !reported_fda => {
                reported_fda = true;
                let restricted = build_fda_restricted_backup_output(&backup_root, config);
                items.extend(restricted.items);
                warnings.extend(restricted.warnings);
            }
            BackupProbeOutcome::PermissionDenied | BackupProbeOutcome::Skipped => {}
        }
    }

    IosBackupScanOutput { items, warnings }
}

/// 构造无完全磁盘访问权限读取 iOS 备份目录时的只读提示项与全局警告。
fn build_fda_restricted_backup_output(
    backup_root: &Path,
    config: &CleanupConfig,
) -> IosBackupScanOutput {
    let root_str = backup_root.to_string_lossy().to_string();
    if config.is_ignored(IOS_BACKUP_FDA_RESOURCE_ID) || config.is_ignored(&root_str) {
        return IosBackupScanOutput::default();
    }
    let warning = "无权读取 iOS 设备备份目录（~/Library/Application Support/MobileSync/Backup），授予「完全磁盘访问权限」后可扫描旧设备备份".to_string();
    let advisory = CleanupItem {
        id: IOS_BACKUP_FDA_RESOURCE_ID.to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "iOS 设备备份".to_string(),
        title: "iOS 设备备份目录受完全磁盘访问权限保护".to_string(),
        target_path: root_str,
        resource_id: IOS_BACKUP_FDA_RESOURCE_ID.to_string(),
        size_bytes: 0,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Protected,
        action: CleanupActionKind::AdvisoryOnly,
        recommended_selected: false,
        reason: "macOS 隐私保护阻止读取 MobileSync/Backup，开启完全磁盘访问权限后即可扫描并估算旧备份空间".to_string(),
        rebuild_hint: Some("请在「系统设置 › 隐私与安全性 › 完全磁盘访问权限」中启用 OhMyMac 后重新扫描".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: Some("缺少「完全磁盘访问权限」，已自动跳过 iOS 备份目录".to_string()),
        metadata_notes: vec!["所需权限：完全磁盘访问权限 (FDA)".to_string()],
    };
    IosBackupScanOutput {
        items: vec![advisory],
        warnings: vec![warning],
    }
}

/// 解析单个设备备份目录并在无权读取时回退为权限受限状态。
fn build_backup_item(
    dir_name: &str,
    dir: &Path,
    config: &CleanupConfig,
    now: i64,
) -> BackupProbeOutcome {
    let path_str = dir.to_string_lossy().to_string();
    if config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(dir).is_err() {
        return BackupProbeOutcome::Skipped;
    }
    if let Err(err) = fs::read_dir(dir) {
        if err.kind() == ErrorKind::PermissionDenied {
            return BackupProbeOutcome::PermissionDenied;
        }
        return BackupProbeOutcome::Skipped;
    }
    let size_bytes = calculate_path_size_bytes(dir);
    let parsed = parse_backup_info_plist(&dir.join("Info.plist"));
    let mtime = parsed.last_backup_epoch.or_else(|| mtime_epoch_secs(dir));
    let inactive = mtime.map(|ts| days_since(ts, now));
    let title = format_backup_title(dir_name, &parsed);
    let metadata_notes = build_backup_notes(dir_name, &parsed, inactive);

    BackupProbeOutcome::Item(Box::new(CleanupItem {
        id: format!("ios_backup:{dir_name}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "iOS 设备备份".to_string(),
        title,
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: inactive,
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: "本地 Finder/iTunes 生成的 iOS/iPadOS 完整设备备份，确认不再需要恢复历史快照后可移入废纸篓".to_string(),
        rebuild_hint: Some("移入废纸篓可随时还原；清理前请确认已有更新备份或 iCloud 云备份".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes,
    }))
}

/// 解析设备备份目录中的 Info.plist 提取设备名、系统版本与上次备份时间。
fn parse_backup_info_plist(plist_path: &Path) -> BackupPlistMetadata {
    let Ok(meta) = fs::symlink_metadata(plist_path) else {
        return BackupPlistMetadata::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return BackupPlistMetadata::default();
    }
    let Ok(val) = plist::Value::from_file(plist_path) else {
        return BackupPlistMetadata::default();
    };
    let Some(dict) = val.as_dictionary() else {
        return BackupPlistMetadata::default();
    };
    let device_name = dict
        .get("Device Name")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let product_version = dict
        .get("Product Version")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let product_type = dict
        .get("Product Type")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let last_backup_epoch = dict
        .get("Last Backup Date")
        .and_then(|v| v.as_date())
        .and_then(|d| {
            let sys_time: SystemTime = d.into();
            sys_time
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|dur| dur.as_secs() as i64)
        });

    BackupPlistMetadata {
        device_name,
        product_version,
        product_type,
        last_backup_epoch,
    }
}

/// 根据备份元信息组合面向用户展示的设备备份标题。
fn format_backup_title(dir_name: &str, meta: &BackupPlistMetadata) -> String {
    match (&meta.device_name, &meta.product_version) {
        (Some(name), Some(ver)) => format!("{name} (iOS {ver})"),
        (Some(name), None) => name.clone(),
        (None, Some(ver)) => format!("iOS {ver} 设备备份 · {dir_name}"),
        (None, None) => format!("iOS 备份 · {dir_name}"),
    }
}

/// 组装单个设备备份条目的元数据备注列表。
fn build_backup_notes(
    dir_name: &str,
    meta: &BackupPlistMetadata,
    inactive: Option<u32>,
) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(ref name) = meta.device_name {
        notes.push(format!("设备名称：{name}"));
    }
    if let Some(ref ver) = meta.product_version {
        notes.push(format!("系统版本：iOS {ver}"));
    }
    if let Some(ref model) = meta.product_type {
        notes.push(format!("设备型号：{model}"));
    }
    if let Some(days) = inactive {
        notes.push(format!("距上次备份：{days} 天"));
    }
    notes.push(format!("备份标识：{dir_name}"));
    notes
}

/// 扫描本地残留的 iOS/iPadOS .ipsw 系统固件安装包文件。
fn scan_firmware_updates(home: &Path, config: &CleanupConfig, now: i64) -> Vec<CleanupItem> {
    let mut items = Vec::new();
    for (source_label, rel) in FIRMWARE_UPDATE_DIRS {
        let dir = home.join(rel);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(item) = build_firmware_item(&path, source_label, config, now) {
                items.push(item);
            }
        }
    }
    items
}

/// 为单个 .ipsw 固件安装包文件构建安全可清理条目。
fn build_firmware_item(
    path: &Path,
    source_label: &str,
    config: &CleanupConfig,
    now: i64,
) -> Option<CleanupItem> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with('.') || !name.to_ascii_lowercase().ends_with(".ipsw") {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if config.is_ignored(&path_str) || MacOsSafetyGuard.validate_removable(path).is_err() {
        return None;
    }
    let size_bytes = file_disk_bytes(&meta);
    let mtime = mtime_epoch_secs(path);

    Some(CleanupItem {
        id: format!("ios_firmware:{path_str}"),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "iOS 固件安装包".to_string(),
        title: name.to_string(),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, now)),
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: true,
        reason: "历史下载的 iOS/iPadOS .ipsw 系统固件安装包，设备升级完成后可安全移除".to_string(),
        rebuild_hint: Some(
            "移入废纸篓可撤销；后续刷机或恢复设备时 Finder 会按需重新下载".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("来源：{source_label}"),
            "格式：.ipsw 固件包".to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn Error>>;

    /// 验证 iOS 备份 Info.plist 解析、风险分级与 .ipsw 固件识别逻辑正确。
    #[test]
    fn scans_ios_backup_with_info_plist_and_ipsw_firmware() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let backup_dir = home.join("Library/Application Support/MobileSync/Backup/00008130-TEST");
        fs::create_dir_all(&backup_dir)?;
        fs::write(backup_dir.join("Manifest.db"), vec![1u8; 8192])?;

        let mut dict = plist::Dictionary::new();
        dict.insert(
            "Device Name".to_string(),
            plist::Value::String("Yufan 的 iPhone".to_string()),
        );
        dict.insert(
            "Product Version".to_string(),
            plist::Value::String("18.3.1".to_string()),
        );
        dict.insert(
            "Product Type".to_string(),
            plist::Value::String("iPhone16,2".to_string()),
        );
        let backup_date = SystemTime::now() - Duration::from_secs(45 * 86_400);
        dict.insert(
            "Last Backup Date".to_string(),
            plist::Value::Date(plist::Date::from(backup_date)),
        );
        plist::Value::Dictionary(dict).to_file_xml(backup_dir.join("Info.plist"))?;

        let fw_dir = home.join("Library/iTunes/iPhone Software Updates");
        fs::create_dir_all(&fw_dir)?;
        fs::write(
            fw_dir.join("iPhone16,2_18.3.1_Restore.ipsw"),
            vec![2u8; 4096],
        )?;

        let cfg = CleanupConfig::default_macos();
        let output = scan_ios_backups_and_firmware_in(&home, &cfg);
        assert!(output.warnings.is_empty());
        assert_eq!(output.items.len(), 2);

        let backup_item = output
            .items
            .iter()
            .find(|i| i.subcategory == "iOS 设备备份")
            .ok_or("missing backup item")?;
        assert_eq!(backup_item.title, "Yufan 的 iPhone (iOS 18.3.1)");
        assert_eq!(backup_item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(!backup_item.recommended_selected);
        assert_eq!(backup_item.action, CleanupActionKind::MoveToTrash);
        assert!(backup_item.inactive_days.is_some_and(|d| d >= 44));
        assert!(
            backup_item
                .metadata_notes
                .iter()
                .any(|n| n.contains("iPhone16,2"))
        );

        let fw_item = output
            .items
            .iter()
            .find(|i| i.subcategory == "iOS 固件安装包")
            .ok_or("missing ipsw item")?;
        assert_eq!(fw_item.risk, CleanupRiskLevel::Safe);
        assert!(fw_item.recommended_selected);
        assert_eq!(fw_item.action, CleanupActionKind::MoveToTrash);
        Ok(())
    }

    /// 验证子备份目录无权限读取时回退为权限受限提示且忽略该提示资源标识可持久生效。
    #[test]
    fn child_backup_permission_denied_reports_advisory_and_respects_resource_ignore() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let child_dir = home.join("Library/Application Support/MobileSync/Backup/LOCKED-UDID");
        fs::create_dir_all(&child_dir)?;
        fs::write(child_dir.join("Manifest.db"), vec![1u8; 4096])?;
        fs::set_permissions(&child_dir, fs::Permissions::from_mode(0o000))?;

        let cfg = CleanupConfig::default_macos();
        let restricted = scan_ios_backups_and_firmware_in(&home, &cfg);
        assert!(!restricted.warnings.is_empty());
        assert_eq!(restricted.items.len(), 1);
        assert_eq!(restricted.items[0].action, CleanupActionKind::AdvisoryOnly);
        assert_eq!(restricted.items[0].risk, CleanupRiskLevel::Protected);

        let mut ignored_cfg = cfg.clone();
        ignored_cfg
            .ignored_paths
            .push(IOS_BACKUP_FDA_RESOURCE_ID.to_string());
        let suppressed = scan_ios_backups_and_firmware_in(&home, &ignored_cfg);
        assert!(suppressed.items.is_empty());
        assert!(suppressed.warnings.is_empty());

        fs::set_permissions(&child_dir, fs::Permissions::from_mode(0o755))?;
        let unlocked = scan_ios_backups_and_firmware_in(&home, &ignored_cfg);
        assert_eq!(unlocked.items.len(), 1);
        assert_eq!(unlocked.items[0].action, CleanupActionKind::MoveToTrash);
        Ok(())
    }
}
