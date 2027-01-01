//! Xcode CoreSimulator 不可用设备清理、运行时镜像检测与 simctl 安全执行。

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use omm_domain::{
    CleanupActionKind, CleanupActionOutcome, CleanupActionRequest, CleanupCategory, CleanupConfig,
    CleanupItem, CleanupRiskLevel,
};
use omm_scanner::calculate_path_size_bytes;
use tokio::time::timeout;

const XCRUN_BINARY: &str = "/usr/bin/xcrun"; // 系统 xcrun 命令绝对路径
const SIMCTL_UNAVAILABLE_RESOURCE_ID: &str = "xcode:simctl_unavailable"; // 不可用模拟器清理动作固定资源标识
const SIMCTL_UNUSED_RUNTIMES_RESOURCE_ID: &str = "xcode:simctl_unused_runtimes"; // 旧版模拟器运行时只读提示固定资源标识
const SIMCTL_IMAGES_PATH: &str = "/Library/Developer/CoreSimulator/Images"; // 系统模拟器运行时镜像目录路径
const SIMCTL_SCAN_TIMEOUT: Duration = Duration::from_secs(12); // 扫描阶段查询 simctl 的最大超时时间
const SIMCTL_POLL_INTERVAL: Duration = Duration::from_millis(25); // 轮询等待 simctl 退出状态的间隔时长
const SIMCTL_PRUNE_TIMEOUT: Duration = Duration::from_secs(60); // 执行 simctl delete unavailable 的最大超时时间

/// 描述单个可识别的 CoreSimulator 运行时镜像记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SimulatorRuntimeEntry {
    pub identifier: String,
    pub platform_id: String,
    pub version: String,
    pub state: String,
    pub deletable: bool,
    pub size_bytes: u64,
    pub path: String,
    pub reason_tag: String,
}

/// 检测不可用的旧版模拟器并构造可直接通过 simctl 执行的清理项。
pub(crate) fn build_unavailable_simulators_advisory(
    home: &Path,
    config: &CleanupConfig,
) -> Option<CleanupItem> {
    let stdout = run_xcrun_with_timeout(
        &["simctl", "list", "devices", "unavailable", "-j"],
        SIMCTL_SCAN_TIMEOUT,
    )?;
    let (count, estimated_bytes) = parse_unavailable_simulators_json(&stdout)?;
    build_unavailable_simulators_item(home, count, estimated_bytes, config)
}

/// 解析 simctl unavailable 设备列表 JSON 并统计设备数量与估算占用字节数。
pub(crate) fn parse_unavailable_simulators_json(raw: &[u8]) -> Option<(usize, u64)> {
    let val: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let devices = val.get("devices")?.as_object()?;
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    for arr in devices.values().filter_map(|v| v.as_array()) {
        for device in arr {
            count += 1;
            if let Some(size) = device.get("dataPathSize").and_then(|v| v.as_u64()) {
                total_bytes = total_bytes.saturating_add(size);
            } else if let Some(data_path) = device.get("dataPath").and_then(|v| v.as_str()) {
                let p = Path::new(data_path);
                if p.is_dir() {
                    total_bytes = total_bytes.saturating_add(calculate_path_size_bytes(p));
                }
            }
        }
    }
    Some((count, total_bytes))
}

/// 根据不可用模拟器统计结果构造支持一键安全清理的候选项。
pub(crate) fn build_unavailable_simulators_item(
    home: &Path,
    unavail_count: usize,
    estimated_bytes: u64,
    config: &CleanupConfig,
) -> Option<CleanupItem> {
    if unavail_count == 0 {
        return None;
    }
    let devices_path = home
        .join("Library/Developer/CoreSimulator/Devices")
        .to_string_lossy()
        .to_string();
    if config.is_ignored(SIMCTL_UNAVAILABLE_RESOURCE_ID) || config.is_ignored(&devices_path) {
        return None;
    }

    Some(CleanupItem {
        id: SIMCTL_UNAVAILABLE_RESOURCE_ID.to_string(),
        category: CleanupCategory::XcodeAppleDev,
        subcategory: "CoreSimulator 模拟器".to_string(),
        title: format!("清理 {unavail_count} 个不可用的旧版 iOS 模拟器"),
        target_path: devices_path,
        resource_id: SIMCTL_UNAVAILABLE_RESOURCE_ID.to_string(),
        size_bytes: estimated_bytes,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Safe,
        action: CleanupActionKind::XcodeUnavailableSimulatorsPrune,
        recommended_selected: true,
        reason: format!(
            "当前存在 {unavail_count} 个不可用的旧版模拟器设备，可通过 `xcrun simctl delete unavailable` 一键安全回收"
        ),
        rebuild_hint: Some(
            "执行 `xcrun simctl delete unavailable` 不可撤销；如需旧版本模拟器可在 Xcode 重新创建"
                .to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            format!("不可用模拟器数：{unavail_count}"),
            "执行命令：xcrun simctl delete unavailable".to_string(),
        ],
    })
}

/// 检测闲置旧版或不可用状态的 CoreSimulator 运行时镜像并生成只读汇总提示。
pub(crate) fn build_unused_runtimes_advisory(config: &CleanupConfig) -> Option<CleanupItem> {
    if config.is_ignored(SIMCTL_UNUSED_RUNTIMES_RESOURCE_ID)
        || config.is_ignored(SIMCTL_IMAGES_PATH)
    {
        return None;
    }
    let stdout = run_xcrun_with_timeout(&["simctl", "runtime", "list", "-j"], SIMCTL_SCAN_TIMEOUT)?;
    let unused = parse_unused_simulator_runtimes_json(&stdout)?;
    build_unused_runtimes_item(&unused, config)
}

/// 解析 simctl runtime list JSON 并筛选不可用或已被新版替代的可删运行时镜像。
pub(crate) fn parse_unused_simulator_runtimes_json(
    raw: &[u8],
) -> Option<Vec<SimulatorRuntimeEntry>> {
    let val: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let root = val.as_object()?;
    let all_entries: Vec<SimulatorRuntimeEntry> = root
        .iter()
        .filter_map(|(key, item)| parse_single_runtime_entry(key, item))
        .collect();
    if all_entries.is_empty() {
        return Some(Vec::new());
    }

    let mut latest_ready_by_platform: HashMap<String, Vec<u64>> = HashMap::new();
    for entry in &all_entries {
        if entry.state.eq_ignore_ascii_case("Ready") {
            let parsed = parse_version_tuple(&entry.version);
            latest_ready_by_platform
                .entry(entry.platform_id.clone())
                .and_modify(|best| {
                    if parsed > *best {
                        *best = parsed.clone();
                    }
                })
                .or_insert(parsed);
        }
    }

    let mut unused = Vec::new();
    for mut entry in all_entries {
        if !entry.deletable {
            continue;
        }
        let is_unusable = !entry.state.eq_ignore_ascii_case("Ready");
        let is_older = latest_ready_by_platform
            .get(&entry.platform_id)
            .is_some_and(|latest| parse_version_tuple(&entry.version) < *latest);
        if is_unusable {
            entry.reason_tag = entry.state.clone();
            unused.push(entry);
        } else if is_older {
            entry.reason_tag = "旧版本".to_string();
            unused.push(entry);
        }
    }
    Some(unused)
}

/// 根据筛选出的旧版或不可用运行时列表构建只读空间汇总提示项。
pub(crate) fn build_unused_runtimes_item(
    unused: &[SimulatorRuntimeEntry],
    config: &CleanupConfig,
) -> Option<CleanupItem> {
    if unused.is_empty()
        || config.is_ignored(SIMCTL_UNUSED_RUNTIMES_RESOURCE_ID)
        || config.is_ignored(SIMCTL_IMAGES_PATH)
    {
        return None;
    }

    let mut seen_paths = HashSet::new();
    let mut unique_bytes = 0u64;
    for entry in unused {
        let dedup_key = if entry.path.is_empty() {
            entry.identifier.as_str()
        } else {
            entry.path.as_str()
        };
        if seen_paths.insert(dedup_key) {
            unique_bytes = unique_bytes.saturating_add(entry.size_bytes);
        }
    }

    let mut notes: Vec<String> = unused
        .iter()
        .take(4)
        .map(|entry| {
            format!(
                "{} {}（{}，{:.2} GB）",
                pretty_platform_name(&entry.platform_id),
                entry.version,
                entry.reason_tag,
                entry.size_bytes as f64 / 1_073_741_824.0
            )
        })
        .collect();
    if unused.len() > 4 {
        notes.push(format!(
            "另有 {} 个旧版或异常运行时未展开",
            unused.len() - 4
        ));
    }
    notes.push("清理命令：xcrun simctl runtime list / delete <ID>".to_string());

    Some(CleanupItem {
        id: SIMCTL_UNUSED_RUNTIMES_RESOURCE_ID.to_string(),
        category: CleanupCategory::XcodeAppleDev,
        subcategory: "CoreSimulator Runtime".to_string(),
        title: format!("检测到 {} 个旧版或不可用 Simulator Runtime", unused.len()),
        target_path: SIMCTL_IMAGES_PATH.to_string(),
        resource_id: SIMCTL_UNUSED_RUNTIMES_RESOURCE_ID.to_string(),
        size_bytes: unique_bytes,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Protected,
        action: CleanupActionKind::AdvisoryOnly,
        recommended_selected: false,
        reason: "检测到已被新版替代或处于不可用状态的模拟器系统镜像，可在 Xcode › Settings › Components 或终端中按需删除释放大量空间".to_string(),
        rebuild_hint: Some("推荐先运行 `xcrun simctl runtime list` 核对后再按需删除".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: Some("系统级模拟器运行时镜像只读提醒，请在确认无旧版调试需求后手动移除".to_string()),
        metadata_notes: notes,
    })
}

/// 以有界超时执行 `xcrun simctl delete unavailable` 并返回执行结果。
pub async fn execute_unavailable_simulators_prune(
    request: &CleanupActionRequest,
) -> CleanupActionOutcome {
    if request.resource_id.trim() != SIMCTL_UNAVAILABLE_RESOURCE_ID {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!(
                "拒绝未知或非法的模拟器清理资源标识：{}",
                request.resource_id
            ),
        };
    }
    if !Path::new(XCRUN_BINARY).is_file() {
        return CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: "未找到系统 /usr/bin/xcrun 工具".to_string(),
        };
    }

    let devices_dir = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join("Library/Developer/CoreSimulator/Devices"));
    let before_bytes = measure_dir_bytes_blocking(devices_dir.clone()).await;

    let fut = tokio::process::Command::new(XCRUN_BINARY)
        .args(["simctl", "delete", "unavailable"])
        .kill_on_drop(true)
        .output();

    match timeout(SIMCTL_PRUNE_TIMEOUT, fut).await {
        Ok(Ok(out)) if out.status.success() => {
            let after_bytes = measure_dir_bytes_blocking(devices_dir).await;
            CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: true,
                reclaimed_bytes: before_bytes.saturating_sub(after_bytes),
                message: "已通过 xcrun simctl delete unavailable 清理不可用的旧版模拟器"
                    .to_string(),
            }
        }
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            CleanupActionOutcome {
                item_id: request.item_id.clone(),
                succeeded: false,
                reclaimed_bytes: 0,
                message: if stderr.is_empty() {
                    format!(
                        "xcrun simctl delete unavailable 失败（状态：{}）",
                        out.status
                    )
                } else {
                    stderr
                },
            }
        }
        Ok(Err(err)) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: format!("启动 xcrun simctl 失败：{err}"),
        },
        Err(_) => CleanupActionOutcome {
            item_id: request.item_id.clone(),
            succeeded: false,
            reclaimed_bytes: 0,
            message: "执行 xcrun simctl delete unavailable 超时（60 秒）".to_string(),
        },
    }
}

/// 在阻塞线程池中统计指定模拟器设备目录的磁盘占用字节数。
async fn measure_dir_bytes_blocking(dir: Option<PathBuf>) -> u64 {
    let Some(path) = dir else {
        return 0;
    };
    tokio::task::spawn_blocking(move || {
        if path.is_dir() {
            calculate_path_size_bytes(&path)
        } else {
            0
        }
    })
    .await
    .unwrap_or(0)
}

/// 在严格超时限制下异步排空标准输出并执行只读 xcrun 子命令。
fn run_xcrun_with_timeout(args: &[&str], limit: Duration) -> Option<Vec<u8>> {
    let mut child = Command::new(XCRUN_BINARY)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout_pipe = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(SIMCTL_POLL_INTERVAL),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let bytes = reader.join().ok()?;
    if status.is_some_and(|s| s.success()) {
        Some(bytes)
    } else {
        None
    }
}

/// 从单条 JSON 对象中解析模拟器运行时元数据字段。
fn parse_single_runtime_entry(
    key: &str,
    item: &serde_json::Value,
) -> Option<SimulatorRuntimeEntry> {
    let obj = item.as_object()?;
    let identifier = obj
        .get("identifier")
        .and_then(|v| v.as_str())
        .unwrap_or(key)
        .to_string();
    let platform_id = obj
        .get("platformIdentifier")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0")
        .to_string();
    let state = obj
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();
    let deletable = obj
        .get("deletable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let size_bytes = obj.get("sizeBytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let path = obj
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    Some(SimulatorRuntimeEntry {
        identifier,
        platform_id,
        version,
        state,
        deletable,
        size_bytes,
        path,
        reason_tag: String::new(),
    })
}

/// 将点分版本号文本解析为便于比较的整数元组序列。
fn parse_version_tuple(raw: &str) -> Vec<u64> {
    raw.split('.')
        .filter_map(|seg| seg.parse::<u64>().ok())
        .collect()
}

/// 将 CoreSimulator 平台标识符转换为简短可读的平台名称。
fn pretty_platform_name(platform_id: &str) -> &'static str {
    let lower = platform_id.to_ascii_lowercase();
    if lower.contains("iphone") {
        "iOS"
    } else if lower.contains("watch") {
        "watchOS"
    } else if lower.contains("appletv") || lower.contains("tvos") {
        "tvOS"
    } else if lower.contains("xr") || lower.contains("vision") {
        "visionOS"
    } else {
        "Simulator"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    type TestResult = Result<(), Box<dyn Error>>;

    /// 验证不可用模拟器 JSON 解析与可一键执行清理项的字段配置正确。
    #[test]
    fn unavailable_simulators_json_builds_actionable_prune_item() -> TestResult {
        let json = br#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-17-5": [
                    {"udid": "A", "name": "iPhone 15", "dataPathSize": 524288000},
                    {"udid": "B", "name": "iPhone 15 Pro", "dataPathSize": 262144000}
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-18-0": []
            }
        }"#;
        let (count, bytes) =
            parse_unavailable_simulators_json(json).ok_or("failed to parse devices")?;
        assert_eq!(count, 2);
        assert_eq!(bytes, 786_432_000);

        let cfg = CleanupConfig::default_macos();
        let item = build_unavailable_simulators_item(Path::new("/Users/demo"), count, bytes, &cfg)
            .ok_or("expected actionable item")?;
        assert_eq!(
            item.action,
            CleanupActionKind::XcodeUnavailableSimulatorsPrune
        );
        assert_eq!(item.risk, CleanupRiskLevel::Safe);
        assert!(item.recommended_selected);
        assert_eq!(item.size_bytes, 786_432_000);
        assert!(item.protection_reason.is_none());
        Ok(())
    }

    /// 验证旧版与不可用运行时识别且按物理路径去重避免重复累计磁盘体积。
    #[test]
    fn unused_runtimes_json_identifies_old_and_unusable_without_double_counting() -> TestResult {
        let json = br#"{
            "NEW-ID": {
                "identifier": "NEW-ID",
                "platformIdentifier": "com.apple.platform.iphonesimulator",
                "version": "18.3",
                "state": "Ready",
                "deletable": true,
                "sizeBytes": 8000000000,
                "path": "/System/Library/AssetsV2/ios-18-3"
            },
            "OLD-READY": {
                "identifier": "OLD-READY",
                "platformIdentifier": "com.apple.platform.iphonesimulator",
                "version": "17.5",
                "state": "Ready",
                "deletable": true,
                "sizeBytes": 7000000000,
                "path": "/System/Library/AssetsV2/ios-17-5"
            },
            "OLD-UNUSABLE-DUP": {
                "identifier": "OLD-UNUSABLE-DUP",
                "platformIdentifier": "com.apple.platform.iphonesimulator",
                "version": "17.5",
                "state": "Unusable",
                "deletable": true,
                "sizeBytes": 7000000000,
                "path": "/System/Library/AssetsV2/ios-17-5"
            }
        }"#;
        let unused =
            parse_unused_simulator_runtimes_json(json).ok_or("failed to parse runtimes")?;
        assert_eq!(unused.len(), 2);

        let cfg = CleanupConfig::default_macos();
        let item = build_unused_runtimes_item(&unused, &cfg).ok_or("expected runtime advisory")?;
        assert_eq!(item.action, CleanupActionKind::AdvisoryOnly);
        assert_eq!(item.risk, CleanupRiskLevel::Protected);
        assert!(!item.recommended_selected);
        assert_eq!(item.size_bytes, 7_000_000_000);

        let mut ignored_by_id = cfg.clone();
        ignored_by_id
            .ignored_paths
            .push(SIMCTL_UNUSED_RUNTIMES_RESOURCE_ID.to_string());
        assert!(build_unused_runtimes_item(&unused, &ignored_by_id).is_none());

        let mut ignored_by_path = cfg;
        ignored_by_path
            .ignored_paths
            .push(SIMCTL_IMAGES_PATH.to_string());
        assert!(build_unused_runtimes_item(&unused, &ignored_by_path).is_none());
        Ok(())
    }

    /// 验证不可用模拟器清理执行器严格拒绝非白名单资源标识以防止误调用或注入。
    #[tokio::test]
    async fn execute_prune_rejects_unexpected_resource_id() {
        let req = CleanupActionRequest {
            item_id: "xcode:simctl_unavailable".to_string(),
            action: CleanupActionKind::XcodeUnavailableSimulatorsPrune,
            resource_id: "all; rm -rf /".to_string(),
            target_path: "/private/tmp/sim".to_string(),
        };
        let outcome = execute_unavailable_simulators_prune(&req).await;
        assert!(!outcome.succeeded);
        assert_eq!(outcome.reclaimed_bytes, 0);
    }
}

#[cfg(test)]
#[path = "xcode_simctl_cov_tests.rs"]
mod cov_tests;
