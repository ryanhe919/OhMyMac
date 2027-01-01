//! 应用关联启动代理、守护进程与内嵌登录项扫描模块。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{LaunchItemRecord, LaunchItemScope, SoftwareItem};

use crate::path_matching::home_dir;

const LAUNCHCTL_BINARY: &str = "/bin/launchctl"; // 查询用户会话启动项状态的系统命令路径

/// 当前登录用户会话中已加载服务及显式禁用状态快照。
struct LaunchctlState {
    loaded_labels: HashSet<String>,
    disabled_overrides: HashMap<String, bool>,
}

/// 单个待扫描启动项配置目录及其作用域与权限元数据。
struct LaunchScanDir {
    dir: PathBuf,
    scope: LaunchItemScope,
    requires_admin: bool,
}

/// 匹配启动项配置与目标应用所需的标识与路径条件。
struct LaunchMatchQuery<'a> {
    bundle_lower: Option<&'a str>,
    install_path: &'a str,
    install_lower: &'a str,
}

/// 发现与目标软件关联的全部启动代理、系统守护进程及内嵌登录项。
pub(crate) fn inspect_app_launch_items(item: &SoftwareItem) -> Vec<LaunchItemRecord> {
    let mut records = Vec::new();
    let bundle_lower = item.bundle_id.as_deref().map(str::to_ascii_lowercase);
    let install_lower = item.install_path.to_ascii_lowercase();
    let query = LaunchMatchQuery {
        bundle_lower: bundle_lower.as_deref(),
        install_path: &item.install_path,
        install_lower: &install_lower,
    };

    let home = home_dir();
    let state = query_launchctl_user_state();
    let scan_dirs = collect_launch_scan_dirs(home.as_deref());
    let mut seen_paths = HashSet::new();

    for scan_dir in &scan_dirs {
        scan_launch_plist_dir(scan_dir, &query, &state, &mut seen_paths, &mut records);
    }

    collect_embedded_login_items(item, &state, &mut records);
    records.sort_by(|a, b| a.label.cmp(&b.label));
    records
}

/// 构建用户级与全局级启动项配置扫描目录清单。
fn collect_launch_scan_dirs(home: Option<&Path>) -> Vec<LaunchScanDir> {
    let mut scan_dirs = Vec::new();
    if let Some(h) = home {
        scan_dirs.push(LaunchScanDir {
            dir: h.join("Library/LaunchAgents"),
            scope: LaunchItemScope::UserAgent,
            requires_admin: false,
        });
    }
    scan_dirs.push(LaunchScanDir {
        dir: PathBuf::from("/Library/LaunchAgents"),
        scope: LaunchItemScope::GlobalAgent,
        requires_admin: true,
    });
    scan_dirs.push(LaunchScanDir {
        dir: PathBuf::from("/Library/LaunchDaemons"),
        scope: LaunchItemScope::GlobalDaemon,
        requires_admin: true,
    });
    scan_dirs
}

/// 扫描单个启动项配置目录并将匹配目标应用的记录加入结果列表。
fn scan_launch_plist_dir(
    scan_dir: &LaunchScanDir,
    query: &LaunchMatchQuery<'_>,
    state: &LaunchctlState,
    seen_paths: &mut HashSet<String>,
    records: &mut Vec<LaunchItemRecord>,
) {
    let Ok(entries) = fs::read_dir(&scan_dir.dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(record) = parse_matching_launch_plist(&path, scan_dir, query, state)
            && seen_paths.insert(record.plist_path.clone())
        {
            records.push(record);
        }
    }
}

/// 解析单个启动项属性列表文件并在命中目标应用时返回启动项记录。
fn parse_matching_launch_plist(
    path: &Path,
    scan_dir: &LaunchScanDir,
    query: &LaunchMatchQuery<'_>,
    state: &LaunchctlState,
) -> Option<LaunchItemRecord> {
    let is_plist = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("plist"));
    if !is_plist {
        return None;
    }
    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(path) else {
        return None;
    };

    let filename_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string()
        });
    let label_lower = label.to_ascii_lowercase();

    let program_args = extract_program_args(&dict);
    let program = program_args.first().cloned();
    let assoc_bundles = extract_associated_bundles(&dict);

    let matches_bundle = query.bundle_lower.is_some_and(|bid| {
        label_lower == bid
            || label_lower.starts_with(&format!("{bid}."))
            || filename_lower.starts_with(&format!("{bid}."))
            || assoc_bundles
                .iter()
                .any(|b| b == bid || b.starts_with(&format!("{bid}.")))
    });
    let matches_path = query.install_path.ends_with(".app")
        && program_args
            .iter()
            .any(|arg| arg.to_ascii_lowercase().starts_with(query.install_lower));

    if !(matches_bundle || matches_path) {
        return None;
    }

    let path_str = path.to_string_lossy().to_string();
    let run_at_load = dict
        .get("RunAtLoad")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let keep_alive = match dict.get("KeepAlive") {
        Some(plist::Value::Boolean(b)) => *b,
        Some(plist::Value::Dictionary(_)) => true,
        _ => false,
    };
    let plist_disabled = dict
        .get("Disabled")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let is_disabled = state
        .disabled_overrides
        .get(&label)
        .copied()
        .unwrap_or(plist_disabled);
    let is_loaded = state.loaded_labels.contains(&label);

    Some(LaunchItemRecord {
        id: format!("launch:{path_str}"),
        label,
        plist_path: path_str,
        scope: scan_dir.scope,
        program,
        run_at_load,
        keep_alive,
        is_disabled,
        is_loaded,
        requires_admin: scan_dir.requires_admin,
    })
}

/// 从启动项配置字典中提取可执行程序路径及参数列表。
fn extract_program_args(dict: &plist::Dictionary) -> Vec<String> {
    let mut program_args = Vec::new();
    if let Some(p) = dict.get("Program").and_then(|v| v.as_string()) {
        program_args.push(p.to_string());
    }
    if let Some(plist::Value::Array(arr)) = dict.get("ProgramArguments") {
        for value in arr {
            if let Some(arg) = value.as_string() {
                program_args.push(arg.to_string());
            }
        }
    }
    program_args
}

/// 从启动项配置字典中提取关联应用标识列表。
fn extract_associated_bundles(dict: &plist::Dictionary) -> Vec<String> {
    let mut assoc_bundles = Vec::new();
    match dict.get("AssociatedBundleIdentifiers") {
        Some(plist::Value::String(s)) => assoc_bundles.push(s.to_ascii_lowercase()),
        Some(plist::Value::Array(arr)) => {
            for value in arr {
                if let Some(bid) = value.as_string() {
                    assoc_bundles.push(bid.to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
    assoc_bundles
}

/// 发现应用程序包内部嵌入的登录启动辅助应用记录。
fn collect_embedded_login_items(
    item: &SoftwareItem,
    state: &LaunchctlState,
    records: &mut Vec<LaunchItemRecord>,
) {
    if !item.install_path.ends_with(".app") {
        return;
    }
    let login_items_dir = PathBuf::from(&item.install_path).join("Contents/Library/LoginItems");
    let Ok(entries) = fs::read_dir(&login_items_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let helper_path = entry.path();
        let is_app = helper_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"));
        if !is_app {
            continue;
        }
        let meta = omm_scanner::parse_app_bundle_metadata(&helper_path);
        let label = meta.bundle_id.or(meta.display_name).unwrap_or_else(|| {
            helper_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("LoginItem")
                .to_string()
        });
        let path_str = helper_path.to_string_lossy().to_string();
        let is_loaded = state.loaded_labels.contains(&label);
        let is_disabled = state
            .disabled_overrides
            .get(&label)
            .copied()
            .unwrap_or(false);

        records.push(LaunchItemRecord {
            id: format!("loginitem:{path_str}"),
            label,
            plist_path: path_str,
            scope: LaunchItemScope::LoginItem,
            program: meta.executable_name,
            run_at_load: true,
            keep_alive: false,
            is_disabled,
            is_loaded,
            requires_admin: false,
        });
    }
}

/// 查询当前用户图形会话的启动项加载与禁用状态。
fn query_launchctl_user_state() -> LaunchctlState {
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}");
    let Ok(output) = std::process::Command::new(LAUNCHCTL_BINARY)
        .args(["print", &target])
        .output()
    else {
        return LaunchctlState {
            loaded_labels: HashSet::new(),
            disabled_overrides: HashMap::new(),
        };
    };
    if !output.status.success() {
        return LaunchctlState {
            loaded_labels: HashSet::new(),
            disabled_overrides: HashMap::new(),
        };
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_launchctl_output(&text)
}

/// 解析用户会话启动项状态输出中的已加载服务与禁用覆写表。
fn parse_launchctl_output(text: &str) -> LaunchctlState {
    let mut loaded_labels = HashSet::new();
    let mut disabled_overrides = HashMap::new();
    let mut in_services = false;
    let mut in_disabled = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "services = {" {
            in_services = true;
            in_disabled = false;
            continue;
        }
        if trimmed == "disabled services = {" {
            in_disabled = true;
            in_services = false;
            continue;
        }
        if trimmed == "}" {
            in_services = false;
            in_disabled = false;
            continue;
        }
        if in_services {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                loaded_labels.insert(parts[2].to_string());
            }
        } else if in_disabled && let Some((lhs, rhs)) = trimmed.split_once("=>") {
            let lbl = lhs.trim().trim_matches('"').to_string();
            let state = rhs.trim();
            if !lbl.is_empty() {
                disabled_overrides.insert(lbl, state == "disabled");
            }
        }
    }

    LaunchctlState {
        loaded_labels,
        disabled_overrides,
    }
}

#[cfg(test)]
#[path = "launch_items_tests.rs"]
mod tests;
