//! 全机登录项与后台启动项并行扫描、孤立残留交叉核验与 BTM 清单聚合模块。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    BackgroundItemKind, GlobalStartupInventory, GlobalStartupItem, MacOsSafetyGuard,
    ProcessSnapshot, SafetyGuard,
};
use omm_scanner::now_epoch_secs;
use rayon::prelude::*;

use crate::btm_parser::{
    BtmRecord, LaunchctlSnapshot, query_btm_records_async, query_launchctl_snapshot_async,
};
use crate::process_guard::normalize_lower_path;
use crate::process_monitor::{extract_enclosing_app_bundle, sample_running_processes_async};
use crate::startup_app_index::{
    InstalledAppIndex, ProcessIndex, derive_display_name, extract_program_args,
    is_apple_or_self_startup_item, is_generic_interpreter, is_plist_path,
    resolve_plist_program_path, scan_embedded_app_items,
};

/// 描述可注入的全局启动项与后台项扫描目录及快照配置（支持测试完全隔离）。
#[derive(Debug, Default, Clone)]
pub struct StartupScanConfig {
    /// 待扫描的 LaunchAgents / LaunchDaemons 目录及其分类与权限属性。
    pub plist_dirs: Vec<(PathBuf, BackgroundItemKind, bool)>,
    /// 待扫描应用内嵌 LoginItems 与 LaunchAgents 的应用安装目录列表。
    pub app_dirs: Vec<PathBuf>,
    /// 预索引的已安装应用表（为空时自动按 app_dirs 扫描构建）。
    pub installed_apps: Option<InstalledAppIndex>,
    /// 可注入的 launchctl 运行与禁用状态快照。
    pub launchctl: LaunchctlSnapshot,
    /// 可注入的实时进程快照（用于单次关联 PID/CPU/RAM）。
    pub processes: ProcessSnapshot,
    /// 可注入的 sfltool dumpbtm 解析记录列表。
    pub btm_records: Vec<BtmRecord>,
}

/// 异步扫描全机登录项、后台启动代理、守护进程与 BTM 条目并关联单次实时进程快照。
pub async fn scan_global_startup_items_async() -> GlobalStartupInventory {
    let (launchctl, btm_records, process_res) = tokio::join!(
        query_launchctl_snapshot_async(),
        query_btm_records_async(),
        sample_running_processes_async(),
    );
    let processes = process_res.unwrap_or_else(|_| ProcessSnapshot {
        sampled_at_epoch_secs: now_epoch_secs(),
        ..ProcessSnapshot::default()
    });
    match tokio::task::spawn_blocking(move || {
        let config = default_startup_scan_config(launchctl, processes, btm_records);
        scan_global_startup_items_with_config(&config)
    })
    .await
    {
        Ok(inventory) => inventory,
        Err(_) => GlobalStartupInventory {
            scanned_at_epoch_secs: now_epoch_secs(),
            ..GlobalStartupInventory::default()
        },
    }
}

/// 使用可注入配置执行并行 plist 解析、孤立残留判定、BTM 合并与实时进程关联。
pub fn scan_global_startup_items_with_config(config: &StartupScanConfig) -> GlobalStartupInventory {
    let installed_apps = config
        .installed_apps
        .clone()
        .unwrap_or_else(|| InstalledAppIndex::scan_app_dirs(&config.app_dirs));
    let proc_index = ProcessIndex::from_snapshot(&config.processes);

    let mut all_items = scan_plist_directories(
        &config.plist_dirs,
        &installed_apps,
        &config.launchctl,
        &proc_index,
    );
    let mut embedded = scan_embedded_app_items(&config.app_dirs, &config.launchctl, &proc_index);
    all_items.append(&mut embedded);

    merge_btm_records(
        &config.btm_records,
        &installed_apps,
        &config.launchctl,
        &proc_index,
        &mut all_items,
    );

    partition_and_sort_inventory(all_items)
}

/// 构建当前 macOS 宿主机默认的全机登录项与后台项扫描目录配置。
fn default_startup_scan_config(
    launchctl: LaunchctlSnapshot,
    processes: ProcessSnapshot,
    btm_records: Vec<BtmRecord>,
) -> StartupScanConfig {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut plist_dirs = Vec::new();
    if let Some(ref home_dir) = home {
        plist_dirs.push((
            home_dir.join("Library/LaunchAgents"),
            BackgroundItemKind::UserLaunchAgent,
            false,
        ));
    }
    plist_dirs.push((
        PathBuf::from("/Library/LaunchAgents"),
        BackgroundItemKind::GlobalLaunchAgent,
        true,
    ));
    plist_dirs.push((
        PathBuf::from("/Library/LaunchDaemons"),
        BackgroundItemKind::GlobalLaunchDaemon,
        true,
    ));

    let mut app_dirs = vec![PathBuf::from("/Applications")];
    if let Some(ref home_dir) = home {
        app_dirs.push(home_dir.join("Applications"));
    }
    let mut index_dirs = app_dirs.clone();
    index_dirs.push(PathBuf::from("/System/Applications"));
    index_dirs.push(PathBuf::from("/System/Applications/Utilities"));
    let installed_apps = InstalledAppIndex::scan_app_dirs(&index_dirs);

    StartupScanConfig {
        plist_dirs,
        app_dirs,
        installed_apps: Some(installed_apps),
        launchctl,
        processes,
        btm_records,
    }
}

/// 并行遍历全部 LaunchAgents/LaunchDaemons 配置目录并解析属性列表条目。
fn scan_plist_directories(
    plist_dirs: &[(PathBuf, BackgroundItemKind, bool)],
    installed_apps: &InstalledAppIndex,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> Vec<GlobalStartupItem> {
    let mut jobs: Vec<(PathBuf, BackgroundItemKind, bool)> = Vec::new();
    for (dir, kind, requires_admin) in plist_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if is_plist_path(&path) {
                jobs.push((path, *kind, *requires_admin));
            }
        }
    }

    jobs.par_iter()
        .filter_map(|(path, kind, requires_admin)| {
            parse_launch_plist_item(
                path,
                *kind,
                *requires_admin,
                installed_apps,
                launchctl,
                proc_index,
            )
        })
        .collect()
}

/// 解析单个 LaunchAgent 或 LaunchDaemon 属性列表并完成孤立判定、系统保护与进程关联。
fn parse_launch_plist_item(
    path: &Path,
    kind: BackgroundItemKind,
    requires_admin: bool,
    installed_apps: &InstalledAppIndex,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> Option<GlobalStartupItem> {
    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(path) else {
        return None;
    };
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
    let program_args = extract_program_args(&dict);
    let program_path = resolve_plist_program_path(&dict, path, &program_args);
    let assoc_bundles = extract_associated_bundles(&dict);
    let plist_str = path.to_string_lossy().to_string();

    let enclosing_app = program_path
        .as_deref()
        .and_then(extract_enclosing_app_bundle)
        .or_else(|| find_app_bundle_in_args(&program_args));
    let matched_host =
        installed_apps.match_host_app(enclosing_app.as_deref(), &label, &assoc_bundles);
    let host_app_name = matched_host.as_ref().map(|(n, _)| n.clone()).or_else(|| {
        enclosing_app
            .as_ref()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned)
    });
    let host_bundle_id = matched_host.and_then(|(_, bid)| bid);

    let is_apple_system = is_apple_or_self_startup_item(
        &label,
        Some(&plist_str),
        program_path.as_deref(),
        host_bundle_id.as_deref(),
    );
    let (is_orphaned, orphan_note) = if is_apple_system {
        (false, None)
    } else {
        detect_orphan_status(
            enclosing_app.as_deref(),
            program_path.as_deref(),
            &assoc_bundles,
            installed_apps,
        )
    };

    let plist_disabled = dict
        .get("Disabled")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let is_disabled = launchctl
        .disabled_overrides
        .get(&label)
        .copied()
        .unwrap_or(plist_disabled);
    let live_proc = proc_index.correlate(&label, program_path.as_deref(), launchctl);
    let can_remove_to_trash = !is_apple_system && !requires_admin && is_user_trashable_plist(path);

    Some(GlobalStartupItem {
        id: format!("{}:{}", kind.id(), plist_str),
        label: label.clone(),
        display_name: derive_display_name(&label, host_app_name.as_deref()),
        kind,
        plist_path: Some(plist_str),
        program_path,
        host_app_name,
        host_bundle_id,
        is_enabled: !is_disabled,
        is_running: live_proc.is_some(),
        running_pid: live_proc.map(|p| p.pid),
        cpu_percent_tenths: live_proc.map_or(0, |p| p.cpu_percent_tenths),
        memory_bytes: live_proc.map_or(0, |p| p.memory_bytes),
        is_orphaned,
        is_apple_system,
        requires_admin,
        can_toggle_directly: !is_apple_system,
        can_remove_to_trash,
        status_note: build_plist_status_note(is_apple_system, orphan_note, requires_admin),
    })
}

/// 将 sfltool dumpbtm 解析的 BTM 条目合并至全局启动项，并用 BTM 权威状态同步已有条目。
fn merge_btm_records(
    btm_records: &[BtmRecord],
    installed_apps: &InstalledAppIndex,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
    items: &mut Vec<GlobalStartupItem>,
) {
    let mut index_by_label: HashMap<String, usize> = HashMap::with_capacity(items.len());
    let mut index_by_path: HashMap<String, usize> = HashMap::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        index_by_label.insert(item.label.to_ascii_lowercase(), idx);
        if let Some(ref plist_path) = item.plist_path {
            index_by_path.insert(normalize_lower_path(Path::new(plist_path)), idx);
        }
    }

    for record in btm_records {
        let id_lower = record.identifier.to_ascii_lowercase();
        let path_lower = record
            .url_path
            .as_deref()
            .map(|p| normalize_lower_path(Path::new(p)));
        let existing_idx = index_by_label.get(&id_lower).copied().or_else(|| {
            path_lower
                .as_ref()
                .and_then(|p| index_by_path.get(p).copied())
        });
        if let Some(idx) = existing_idx {
            items[idx].is_enabled = record.is_enabled;
            continue;
        }
        let new_idx = items.len();
        items.push(build_btm_startup_item(
            record,
            installed_apps,
            launchctl,
            proc_index,
        ));
        index_by_label.insert(id_lower, new_idx);
        if let Some(p) = path_lower {
            index_by_path.insert(p, new_idx);
        }
    }
}

/// 将单条 BTM 记录转换为包含孤立检测、系统保护与进程关联的全局启动项。
fn build_btm_startup_item(
    record: &BtmRecord,
    installed_apps: &InstalledAppIndex,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> GlobalStartupItem {
    let type_lower = record.item_type.to_ascii_lowercase();
    let kind = if type_lower.contains("login") || type_lower.starts_with("app") {
        BackgroundItemKind::LoginItem
    } else {
        BackgroundItemKind::BtmBackgroundTask
    };
    let resolved_program = resolve_btm_program(record);
    let enclosing_app = record
        .url_path
        .as_deref()
        .filter(|p| p.to_ascii_lowercase().ends_with(".app"))
        .map(PathBuf::from)
        .or_else(|| {
            resolved_program
                .as_deref()
                .and_then(extract_enclosing_app_bundle)
        });
    let matched_host =
        installed_apps.match_host_app(enclosing_app.as_deref(), &record.identifier, &[]);
    let host_app_name = matched_host
        .as_ref()
        .map(|(n, _)| n.clone())
        .or_else(|| Some(record.name.clone()));
    let host_bundle_id = matched_host
        .and_then(|(_, bid)| bid)
        .or_else(|| record.parent_identifier.clone());
    let is_apple_system = is_apple_or_self_startup_item(
        &record.identifier,
        record.url_path.as_deref(),
        resolved_program.as_deref(),
        host_bundle_id.as_deref(),
    );
    let (is_orphaned, orphan_note) = if is_apple_system {
        (false, None)
    } else {
        detect_orphan_status(
            enclosing_app.as_deref(),
            resolved_program.as_deref(),
            &[],
            installed_apps,
        )
    };
    let live_proc =
        proc_index.correlate(&record.identifier, resolved_program.as_deref(), launchctl);
    let default_note =
        "由 macOS 后台任务管理 (BTM) 保护，请在「系统设置 › 通用 › 登录项与扩展」中调整";

    GlobalStartupItem {
        id: format!("btm:{}:{}", kind.id(), record.identifier),
        label: record.identifier.clone(),
        display_name: record.name.clone(),
        kind,
        plist_path: record.url_path.clone(),
        program_path: resolved_program,
        host_app_name,
        host_bundle_id,
        is_enabled: record.is_enabled,
        is_running: live_proc.is_some(),
        running_pid: live_proc.map(|p| p.pid),
        cpu_percent_tenths: live_proc.map_or(0, |p| p.cpu_percent_tenths),
        memory_bytes: live_proc.map_or(0, |p| p.memory_bytes),
        is_orphaned,
        is_apple_system,
        requires_admin: false,
        can_toggle_directly: false,
        can_remove_to_trash: false,
        status_note: orphan_note.or_else(|| Some(default_note.to_string())),
    }
}

/// 检测目标启动项关联的宿主应用包、关联 Bundle ID 或可执行文件是否已丢失以识别孤立残留项。
fn detect_orphan_status(
    enclosing_app: Option<&Path>,
    program_path: Option<&str>,
    assoc_bundles: &[String],
    installed_apps: &InstalledAppIndex,
) -> (bool, Option<String>) {
    if let Some(app_path) = enclosing_app {
        let norm = normalize_lower_path(app_path);
        let exists_in_index = installed_apps.by_path.contains_key(&norm);
        if !exists_in_index && !app_path.exists() {
            return (
                true,
                Some(format!(
                    "关联宿主应用已卸载或不存在：{}",
                    app_path.display()
                )),
            );
        }
        return (false, None);
    }
    if !assoc_bundles.is_empty() {
        let any_installed = assoc_bundles
            .iter()
            .any(|bid| installed_apps.by_bundle_id.contains_key(bid));
        let program_still_exists = program_path.is_some_and(|exe| {
            let norm = normalize_lower_path(Path::new(exe));
            exe.starts_with('/') && !is_generic_interpreter(&norm) && Path::new(exe).exists()
        });
        if !any_installed && !program_still_exists {
            return (
                true,
                Some(format!(
                    "关联宿主应用已卸载或未安装：{}",
                    assoc_bundles.join(", ")
                )),
            );
        }
    }
    if let Some(exe) = program_path {
        let norm = normalize_lower_path(Path::new(exe));
        if exe.starts_with('/') && !is_generic_interpreter(&norm) && !Path::new(exe).exists() {
            return (true, Some(format!("目标可执行程序已丢失：{exe}")));
        }
    }
    (false, None)
}

/// 将全量条目拆分为登录项与后台项两类，按孤立与运行态排序并汇总计数。
fn partition_and_sort_inventory(items: Vec<GlobalStartupItem>) -> GlobalStartupInventory {
    let mut login_items = Vec::new();
    let mut background_items = Vec::new();
    let mut orphaned_count: u32 = 0;
    let mut running_count: u32 = 0;

    for item in items {
        if item.is_orphaned {
            orphaned_count = orphaned_count.saturating_add(1);
        }
        if item.is_running {
            running_count = running_count.saturating_add(1);
        }
        if item.kind == BackgroundItemKind::LoginItem {
            login_items.push(item);
        } else {
            background_items.push(item);
        }
    }

    sort_startup_items(&mut login_items);
    sort_startup_items(&mut background_items);

    GlobalStartupInventory {
        login_items,
        background_items,
        orphaned_count,
        running_count,
        scanned_at_epoch_secs: now_epoch_secs(),
    }
}

/// 按孤立项优先、运行态优先及名称字母顺序对启动项列表执行确定性排序。
fn sort_startup_items(items: &mut [GlobalStartupItem]) {
    items.sort_by(|lhs, rhs| {
        rhs.is_orphaned
            .cmp(&lhs.is_orphaned)
            .then_with(|| rhs.is_running.cmp(&lhs.is_running))
            .then_with(|| lhs.is_apple_system.cmp(&rhs.is_apple_system))
            .then_with(|| {
                lhs.display_name
                    .to_ascii_lowercase()
                    .cmp(&rhs.display_name.to_ascii_lowercase())
            })
            .then_with(|| lhs.label.cmp(&rhs.label))
    });
}

/// 校验非管理员启动项 plist 是否通过安全护栏且属于用户可写移除目标。
fn is_user_trashable_plist(path: &Path) -> bool {
    let guard = MacOsSafetyGuard;
    guard.validate_removable(path).is_ok() && !MacOsSafetyGuard::requires_admin(path)
}

/// 生成面向用户展示的 plist 启动项备注说明。
fn build_plist_status_note(
    is_apple_system: bool,
    orphan_note: Option<String>,
    requires_admin: bool,
) -> Option<String> {
    if is_apple_system {
        return Some("macOS 系统内置或受保护服务，仅支持只读查看".to_string());
    }
    if orphan_note.is_some() {
        return orphan_note;
    }
    if requires_admin {
        return Some("全机共享后台项，切换启停需管理员授权".to_string());
    }
    None
}

/// 结合 BTM URL 与相对可执行路径解析完整的程序绝对路径。
fn resolve_btm_program(record: &BtmRecord) -> Option<String> {
    let exe = record.executable_path.as_deref()?;
    if exe.starts_with('/') {
        return Some(exe.to_string());
    }
    record
        .url_path
        .as_deref()
        .map(|base| Path::new(base).join(exe).to_string_lossy().to_string())
}

/// 从属性列表字典提取 AssociatedBundleIdentifiers 关联包标识列表。
fn extract_associated_bundles(dict: &plist::Dictionary) -> Vec<String> {
    let mut bundles = Vec::new();
    match dict.get("AssociatedBundleIdentifiers") {
        Some(plist::Value::String(s)) => bundles.push(s.to_ascii_lowercase()),
        Some(plist::Value::Array(arr)) => {
            for value in arr {
                if let Some(bid) = value.as_string() {
                    bundles.push(bid.to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
    bundles
}

/// 在通过 /usr/bin/open 等启动器调用的参数列表中查找附带的 .app 绝对路径。
fn find_app_bundle_in_args(args: &[String]) -> Option<PathBuf> {
    for arg in args {
        if arg.starts_with('/') && arg.to_ascii_lowercase().ends_with(".app") {
            return Some(PathBuf::from(arg));
        }
        if let Some(bundle) = extract_enclosing_app_bundle(arg) {
            return Some(bundle);
        }
    }
    None
}
