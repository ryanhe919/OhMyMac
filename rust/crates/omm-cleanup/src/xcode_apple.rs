//! Xcode 构建产物、设备调试符号、模拟器缓存与归档目录扫描。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};
use rayon::prelude::*;

const MIN_XCODE_BYTES: u64 = 10 * 1_048_576; // Apple 开发缓存纳入扫描的最小体积阈值

const DEVICE_SUPPORT_TARGETS: &[(&str, &str)] = &[
    // 各类 Apple 终端设备调试符号目录配置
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
];

/// 描述单个固定路径 Apple 开发工具缓存的规则。
struct XcodeFixedCacheRule {
    id: &'static str,
    subcategory: &'static str,
    title: &'static str,
    rel_path: &'static str,
    rebuild_hint: &'static str,
}

const XCODE_FIXED_CACHE_RULES: &[XcodeFixedCacheRule] = &[
    // 模拟器、依赖管理与预览容器固定缓存目录规则表
    XcodeFixedCacheRule {
        id: "coresimulator_caches",
        subcategory: "CoreSimulator",
        title: "iOS Simulator 运行时缓存",
        rel_path: "Library/Developer/CoreSimulator/Caches",
        rebuild_hint: "模拟器下次启动时自动重建缓存",
    },
    XcodeFixedCacheRule {
        id: "cocoapods_cache",
        subcategory: "CocoaPods",
        title: "CocoaPods 全局下载缓存",
        rel_path: "Library/Caches/CocoaPods",
        rebuild_hint: "下次执行 `pod install` 自动按需拉取",
    },
    XcodeFixedCacheRule {
        id: "xcode_previews",
        subcategory: "Xcode Previews",
        title: "Xcode SwiftUI Previews 缓存",
        rel_path: "Library/Developer/Xcode/UserData/Previews",
        rebuild_hint: "打开 SwiftUI Canvas 时自动重建预览容器",
    },
];

/// 扫描当前用户主目录下的 Xcode 与 Apple 开发环境缓存和产物。
pub fn scan_xcode_apple_dev(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_xcode_apple_dev_in(&home, config, MIN_XCODE_BYTES)
}

/// 在指定主目录与最小体积阈值下扫描 Xcode 与 Apple 开发相关清理项。
pub fn scan_xcode_apple_dev_in(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let mut items = Vec::new();

    items.extend(scan_derived_data(home, config, min_bytes, now));
    items.extend(scan_device_support(home, config, min_bytes, now));
    items.extend(scan_fixed_xcode_caches(home, config, min_bytes, now));
    items.extend(scan_xcode_archives(home, config, min_bytes, now));
    if let Some(sim_item) = build_unavailable_simulators_advisory(home) {
        items.push(sim_item);
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    items
}

/// 扫描各工程对应的 Xcode 增量构建缓存目录。
fn scan_derived_data(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let derived_root = home.join("Library/Developer/Xcode/DerivedData");
    if !derived_root.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&derived_root) else {
        return Vec::new();
    };
    let dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();

    dirs.into_par_iter()
        .filter_map(|dir| build_derived_data_item(dir, config, min_bytes, now))
        .collect()
}

/// 为单个工程的 DerivedData 目录构造清理项。
fn build_derived_data_item(
    dir: PathBuf,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Option<CleanupItem> {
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
        rebuild_hint: Some("Xcode 打开工程编译时会自动重新生成 DerivedData".to_string()),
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
}

/// 扫描各类 Apple 真机系统版本的历史调试符号缓存目录。
fn scan_device_support(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let mut items = Vec::new();
    for (label, rel) in DEVICE_SUPPORT_TARGETS {
        let support_root = home.join(rel);
        items.extend(scan_device_support_root(
            &support_root,
            label,
            config,
            min_bytes,
            now,
        ));
    }
    items
}

/// 扫描单个平台设备调试符号根目录下的版本子目录。
fn scan_device_support_root(
    support_root: &Path,
    label: &str,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    if !support_root.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(support_root) else {
        return Vec::new();
    };
    let dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();

    dirs.into_par_iter()
        .filter_map(|dir| build_device_support_item(dir, label, config, min_bytes, now))
        .collect()
}

/// 为单个版本调试符号目录构建清理项。
fn build_device_support_item(
    dir: PathBuf,
    label: &str,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Option<CleanupItem> {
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
        reason: "历史真机系统版本调试符号缓存，连接对应设备时 Xcode 会自动重新提取".to_string(),
        rebuild_hint: Some("重新连接对应 iOS/watchOS 设备即可自动重建".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![format!("调试符号版本：{name}")],
    })
}

/// 扫描模拟器运行时、CocoaPods 及预览容器等固定缓存目录。
fn scan_fixed_xcode_caches(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let mut items = Vec::new();
    for rule in XCODE_FIXED_CACHE_RULES {
        let path = home.join(rule.rel_path);
        let path_str = path.to_string_lossy().to_string();
        if !path.is_dir() || config.is_ignored(&path_str) {
            continue;
        }
        let size_bytes = calculate_path_size_bytes(&path);
        if size_bytes < min_bytes {
            continue;
        }
        let mtime = mtime_epoch_secs(&path);
        items.push(CleanupItem {
            id: format!("xcode:{}", rule.id),
            category: CleanupCategory::XcodeAppleDev,
            subcategory: rule.subcategory.to_string(),
            title: rule.title.to_string(),
            target_path: path_str.clone(),
            resource_id: path_str,
            size_bytes,
            last_modified_epoch_secs: mtime,
            inactive_days: mtime.map(|ts| days_since(ts, now)),
            risk: CleanupRiskLevel::Safe,
            action: CleanupActionKind::MoveToTrash,
            recommended_selected: true,
            reason: "Apple 开发环境可安全重建的缓存目录".to_string(),
            rebuild_hint: Some(rule.rebuild_hint.to_string()),
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: None,
            metadata_notes: vec![format!("模块：{}", rule.subcategory)],
        });
    }
    items
}

/// 扫描需要人工确认的 Xcode 历史发布归档目录。
fn scan_xcode_archives(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let archives_root = home.join("Library/Developer/Xcode/Archives");
    if !archives_root.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&archives_root) else {
        return Vec::new();
    };

    let mut items = Vec::new();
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
    items
}

/// 检测不可用的旧版模拟器数量并构造只读提醒项。
fn build_unavailable_simulators_advisory(home: &Path) -> Option<CleanupItem> {
    let unavail_count = count_unavailable_simulators()?;
    if unavail_count == 0 {
        return None;
    }

    Some(CleanupItem {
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
        protection_reason: Some(
            "只读提示项，建议使用 Apple 官方 `xcrun simctl` 命令执行".to_string(),
        ),
        metadata_notes: vec![format!("不可用模拟器数：{unavail_count}")],
    })
}

/// 去除 DerivedData 目录名称末尾的随机工程哈希后缀。
fn strip_xcode_hash(name: &str) -> String {
    if let Some((prefix, suffix)) = name.rsplit_once('-')
        && suffix.len() >= 20
        && suffix.chars().all(|c| c.is_ascii_lowercase())
    {
        return prefix.to_string();
    }
    name.to_string()
}

/// 统计当前系统上不可用的旧版模拟器设备总数。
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
