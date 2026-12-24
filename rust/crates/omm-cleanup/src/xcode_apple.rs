use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;

const MIN_XCODE_BYTES: u64 = 10 * 1_048_576; // 10 MB

pub fn scan_xcode_apple_dev(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_xcode_apple_dev_in(&home, config, MIN_XCODE_BYTES)
}

pub fn scan_xcode_apple_dev_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let mut items = Vec::new();

    // 1. Per-project Xcode DerivedData
    let derived_root = home.join("Library/Developer/Xcode/DerivedData");
    if derived_root.is_dir()
        && let Ok(entries) = fs::read_dir(&derived_root)
    {
        let dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();

        let derived_items: Vec<CleanupItem> = dirs
            .into_par_iter()
            .filter_map(|dir| {
                let path_str = dir.to_string_lossy().to_string();
                if config.is_ignored(&path_str) {
                    return None;
                }
                let size_bytes = calculate_path_size_bytes(&dir);
                if size_bytes < min_bytes {
                    return None;
                }
                let name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("DerivedData")
                    .to_string();
                let mtime = mtime_epoch_secs(&dir);
                let inactive = mtime.map(|ts| days_since(ts, now));
                let is_stale = inactive.unwrap_or(0) >= config.xcode_derived_data_days;

                Some(CleanupItem {
                    id: format!("xcode:derived:{path_str}"),
                    category: CleanupCategory::XcodeAppleDev,
                    subcategory: "Xcode DerivedData".to_string(),
                    title: format!("DerivedData · {}", strip_xcode_hash(&name)),
                    target_path: path_str.clone(),
                    resource_id: path_str,
                    size_bytes,
                    last_modified_epoch_secs: mtime,
                    inactive_days: inactive,
                    risk: if is_stale {
                        CleanupRiskLevel::Safe
                    } else {
                        CleanupRiskLevel::ReviewRequired
                    },
                    action: CleanupActionKind::MoveToTrash,
                    recommended_selected: is_stale,
                    reason: if is_stale {
                        format!(
                            "Xcode 索引与增量编译缓存，已 {} 天未更新（阈值 {} 天），可安全清理",
                            inactive.unwrap_or(0),
                            config.xcode_derived_data_days
                        )
                    } else {
                        format!(
                            "近期（{} 天前）活跃编译的 Xcode DerivedData，清理会导致下次全量重编",
                            inactive.unwrap_or(0)
                        )
                    },
                    rebuild_hint: Some(
                        "Xcode 打开工程编译时会自动重新生成 DerivedData".to_string(),
                    ),
                    group_id: Some("xcode:derived_data".to_string()),
                    group_title: Some("Xcode DerivedData 项目构建缓存".to_string()),
                    is_group_primary: false,
                    project_root: None,
                    protection_reason: None,
                    metadata_notes: vec![
                        format!("原始目录名：{name}"),
                        format!("闲置阈值：{} 天", config.xcode_derived_data_days),
                    ],
                })
            })
            .collect();

        items.extend(derived_items);
    }

    // 2. DeviceSupport directories (iOS / watchOS / tvOS)
    for (label, rel) in [
        (
            "iOS DeviceSupport",
            "Library/Developer/Xcode/iOS DeviceSupport",
        ),
        (
            "watchOS DeviceSupport",
            "Library/Developer/Xcode/watchOS DeviceSupport",
        ),
        (
            "tvOS DeviceSupport",
            "Library/Developer/Xcode/tvOS DeviceSupport",
        ),
    ] {
        let support_root = home.join(rel);
        if support_root.is_dir()
            && let Ok(entries) = fs::read_dir(&support_root)
        {
            let dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();

            let support_items: Vec<CleanupItem> = dirs
                .into_par_iter()
                .filter_map(|dir| {
                    let path_str = dir.to_string_lossy().to_string();
                    if config.is_ignored(&path_str) {
                        return None;
                    }
                    let size_bytes = calculate_path_size_bytes(&dir);
                    if size_bytes < min_bytes {
                        return None;
                    }
                    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or(label);
                    let mtime = mtime_epoch_secs(&dir);
                    let inactive = mtime.map(|ts| days_since(ts, now));

                    Some(CleanupItem {
                        id: format!("xcode:devicesupport:{path_str}"),
                        category: CleanupCategory::XcodeAppleDev,
                        subcategory: label.to_string(),
                        title: format!("{label} · {name}"),
                        target_path: path_str.clone(),
                        resource_id: path_str,
                        size_bytes,
                        last_modified_epoch_secs: mtime,
                        inactive_days: inactive,
                        risk: CleanupRiskLevel::Safe,
                        action: CleanupActionKind::MoveToTrash,
                        recommended_selected: true,
                        reason: "历史真机系统版本调试符号缓存，连接对应设备时 Xcode 会自动重新提取"
                            .to_string(),
                        rebuild_hint: Some("重新连接对应 iOS/watchOS 设备即可自动重建".to_string()),
                        group_id: None,
                        group_title: None,
                        is_group_primary: false,
                        project_root: None,
                        protection_reason: None,
                        metadata_notes: vec![format!("调试符号版本：{name}")],
                    })
                })
                .collect();

            items.extend(support_items);
        }
    }

    // 3. CoreSimulator Caches & CocoaPods Cache
    for (id, sub, title, rel, hint) in [
        (
            "coresimulator_caches",
            "CoreSimulator",
            "iOS Simulator 运行时缓存",
            "Library/Developer/CoreSimulator/Caches",
            "模拟器下次启动时自动重建缓存",
        ),
        (
            "cocoapods_cache",
            "CocoaPods",
            "CocoaPods 全局下载缓存",
            "Library/Caches/CocoaPods",
            "下次执行 `pod install` 自动按需拉取",
        ),
        (
            "xcode_previews",
            "Xcode Previews",
            "Xcode SwiftUI Previews 缓存",
            "Library/Developer/Xcode/UserData/Previews",
            "打开 SwiftUI Canvas 时自动重建预览容器",
        ),
    ] {
        let path = home.join(rel);
        let path_str = path.to_string_lossy().to_string();
        if path.is_dir() && !config.is_ignored(&path_str) {
            let size_bytes = calculate_path_size_bytes(&path);
            if size_bytes >= min_bytes {
                let mtime = mtime_epoch_secs(&path);
                items.push(CleanupItem {
                    id: format!("xcode:{id}"),
                    category: CleanupCategory::XcodeAppleDev,
                    subcategory: sub.to_string(),
                    title: title.to_string(),
                    target_path: path_str.clone(),
                    resource_id: path_str,
                    size_bytes,
                    last_modified_epoch_secs: mtime,
                    inactive_days: mtime.map(|ts| days_since(ts, now)),
                    risk: CleanupRiskLevel::Safe,
                    action: CleanupActionKind::MoveToTrash,
                    recommended_selected: true,
                    reason: "Apple 开发环境可安全重建的缓存目录".to_string(),
                    rebuild_hint: Some(hint.to_string()),
                    group_id: None,
                    group_title: None,
                    is_group_primary: false,
                    project_root: None,
                    protection_reason: None,
                    metadata_notes: vec![format!("模块：{sub}")],
                });
            }
        }
    }

    // 4. Xcode Archives (ReviewRequired — contains release dSYMs!)
    let archives_root = home.join("Library/Developer/Xcode/Archives");
    if archives_root.is_dir()
        && let Ok(entries) = fs::read_dir(&archives_root)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let path_str = path.to_string_lossy().to_string();
            if config.is_ignored(&path_str) {
                continue;
            }
            let size_bytes = calculate_path_size_bytes(&path);
            if size_bytes < min_bytes {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Archives");
            let mtime = mtime_epoch_secs(&path);
            items.push(CleanupItem {
                id: format!("xcode:archive:{path_str}"),
                category: CleanupCategory::XcodeAppleDev,
                subcategory: "Xcode Archives".to_string(),
                title: format!("归档目录 · {name}"),
                target_path: path_str.clone(),
                resource_id: path_str,
                size_bytes,
                last_modified_epoch_secs: mtime,
                inactive_days: mtime.map(|ts| days_since(ts, now)),
                risk: CleanupRiskLevel::ReviewRequired,
                action: CleanupActionKind::MoveToTrash,
                recommended_selected: false,
                reason: "Xcode 历史发布归档（含 dSYM 符号表），请确认不再需要排查线上崩溃后再清理"
                    .to_string(),
                rebuild_hint: Some(
                    "移入废纸篓可撤销；线上版本建议确认已上传 dSYM 后再清理".to_string(),
                ),
                group_id: None,
                group_title: None,
                is_group_primary: false,
                project_root: None,
                protection_reason: None,
                metadata_notes: vec!["类型：Xcode Release Archive".to_string()],
            });
        }
    }

    // 5. Advisory: unavailable CoreSimulator devices via `xcrun simctl`
    if let Some(unavail_count) = count_unavailable_simulators()
        && unavail_count > 0
    {
        items.push(CleanupItem {
            id: "xcode:simctl_unavailable".to_string(),
            category: CleanupCategory::XcodeAppleDev,
            subcategory: "CoreSimulator 提示".to_string(),
            title: format!("检测到 {unavail_count} 个不可用的旧版 iOS 模拟器"),
            target_path: home
                .join("Library/Developer/CoreSimulator/Devices")
                .to_string_lossy()
                .to_string(),
            resource_id: "xcode:simctl_unavailable".to_string(),
            size_bytes: 0,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::Protected,
            action: CleanupActionKind::AdvisoryOnly,
            recommended_selected: false,
            reason: format!(
                "当前存在 {unavail_count} 个不可用的旧版模拟器设备，可在终端执行 `xcrun simctl delete unavailable` 安全回收"
            ),
            rebuild_hint: Some("推荐命令：`xcrun simctl delete unavailable`".to_string()),
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: Some("只读提示项，建议使用 Apple 官方 `xcrun simctl` 命令执行".to_string()),
            metadata_notes: vec![format!("不可用模拟器数：{unavail_count}")],
        });
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

fn strip_xcode_hash(name: &str) -> String {
    // Xcode DerivedData names look like "OhMyMac-gbfwtxyqkjz..." -> strip trailing 28-char hash
    if let Some((prefix, suffix)) = name.rsplit_once('-')
        && suffix.len() >= 20
        && suffix.chars().all(|c| c.is_ascii_lowercase())
    {
        return prefix.to_string();
    }
    name.to_string()
}

fn count_unavailable_simulators() -> Option<usize> {
    let output = Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devices", "unavailable", "-j"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let devices = val.get("devices")?.as_object()?;
    let count: usize = devices
        .values()
        .filter_map(|arr| arr.as_array().map(|v| v.len()))
        .sum();
    Some(count)
}
