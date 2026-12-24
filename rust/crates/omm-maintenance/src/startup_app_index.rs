//! 索引已安装应用元数据、关联实时进程并扫描应用包内置 LoginItems 与后台辅助组件。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use omm_domain::{
    BackgroundItemKind, DomainError, GlobalStartupItem, ProcessSample, ProcessSnapshot,
};
use rayon::prelude::*;

use crate::btm_parser::LaunchctlSnapshot;
use crate::process_guard::{normalize_lower_path, path_has_dot_traversal};
use crate::process_monitor::extract_enclosing_app_bundle;

/// 封装从启动项属性列表文件中提取的标签与主程序路径元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlistMetadata {
    /// 属性列表中显式声明的 Label 字段（若有）。
    pub label: Option<String>,
    /// 结合 Program、ProgramArguments 与 BundleProgram 解析得到的主程序路径。
    pub program_path: Option<String>,
}

/// 解析单个启动项属性列表文件的标签与主程序路径供安全校验与启停控制使用。
pub fn inspect_launch_plist_metadata(path: &Path) -> Result<LaunchPlistMetadata, DomainError> {
    let value = plist::Value::from_file(path).map_err(|err| {
        DomainError::InvalidArgument(format!("无法解析 plist 文件 {}: {err}", path.display()))
    })?;
    let dict = value.as_dictionary().ok_or_else(|| {
        DomainError::InvalidArgument(format!("plist 顶层不是字典对象: {}", path.display()))
    })?;
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(ToOwned::to_owned);
    let args = extract_program_args(dict);
    let program_path = resolve_plist_program_path(dict, path, &args);
    Ok(LaunchPlistMetadata {
        label,
        program_path,
    })
}

const GENERIC_INTERPRETER_BINARIES: &[&str] = &[
    // 不应作为孤立应用主体或直接按路径反向匹配进程的通用系统解释器路径
    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",
    "/usr/bin/env",
    "/usr/bin/open",
    "/usr/bin/osascript",
    "/usr/bin/python3",
    "/usr/bin/perl",
    "/usr/bin/ruby",
];

/// 描述全机扫描时已安装应用的包路径、Bundle ID 与展示名称索引。
#[derive(Debug, Default, Clone)]
pub struct InstalledAppIndex {
    /// 已安装 .app 小写规范路径到展示名称及 Bundle ID 的映射。
    pub by_path: HashMap<String, (String, Option<String>)>,
    /// 已安装应用小写 Bundle ID 到展示名称及安装路径的映射。
    pub by_bundle_id: HashMap<String, (String, String)>,
}

impl InstalledAppIndex {
    /// 从一组应用目录快速索引全部顶层 .app 应用包的元数据。
    pub fn scan_app_dirs(dirs: &[PathBuf]) -> Self {
        let mut app_paths = Vec::new();
        for dir in dirs {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if is_app_bundle_path(&path) {
                        app_paths.push(path);
                    }
                }
            }
        }
        let parsed: Vec<(PathBuf, String, Option<String>)> = app_paths
            .par_iter()
            .map(|path| {
                let meta = omm_scanner::parse_app_bundle_metadata(path);
                let name = meta
                    .display_name
                    .or_else(|| {
                        path.file_stem()
                            .and_then(|s| s.to_str())
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| "Unknown".to_string());
                (path.clone(), name, meta.bundle_id)
            })
            .collect();

        let mut index = Self::default();
        for (path, name, bundle_id) in parsed {
            let norm = normalize_lower_path(&path);
            if let Some(ref bid) = bundle_id {
                index
                    .by_bundle_id
                    .insert(bid.to_ascii_lowercase(), (name.clone(), norm.clone()));
            }
            index.by_path.insert(norm, (name, bundle_id));
        }
        index
    }

    /// 按路径或标签前缀匹配已安装宿主应用的名称与 Bundle ID。
    pub(crate) fn match_host_app(
        &self,
        bundle_path: Option<&Path>,
        label: &str,
        assoc_bundles: &[String],
    ) -> Option<(String, Option<String>)> {
        if let Some(path) = bundle_path {
            let norm = normalize_lower_path(path);
            if let Some(found) = self.by_path.get(&norm) {
                return Some(found.clone());
            }
        }
        for assoc in assoc_bundles {
            if let Some((name, _)) = self.by_bundle_id.get(assoc) {
                return Some((name.clone(), Some(assoc.clone())));
            }
        }
        let label_lower = label.to_ascii_lowercase();
        if let Some((name, _)) = self.by_bundle_id.get(&label_lower) {
            return Some((name.clone(), Some(label_lower)));
        }
        self.by_bundle_id
            .iter()
            .find(|(bid, _)| label_lower.starts_with(&format!("{bid}.")))
            .map(|(bid, (name, _))| (name.clone(), Some(bid.clone())))
    }
}

/// 封装用于单次 O(1) 进程关联查询的实时进程索引。
pub(crate) struct ProcessIndex<'a> {
    by_pid: HashMap<u32, &'a ProcessSample>,
    by_exe_lower: HashMap<String, &'a ProcessSample>,
}

impl<'a> ProcessIndex<'a> {
    /// 基于单次进程快照构建按 PID 与规范可执行路径索引的查找表。
    pub(crate) fn from_snapshot(snapshot: &'a ProcessSnapshot) -> Self {
        let mut by_pid = HashMap::with_capacity(snapshot.processes.len());
        let mut by_exe_lower: HashMap<String, &'a ProcessSample> = HashMap::new();
        for sample in &snapshot.processes {
            by_pid.insert(sample.pid, sample);
            if let Some(ref exe) = sample.executable_path {
                let norm = normalize_lower_path(Path::new(exe));
                if !is_generic_interpreter(&norm) {
                    by_exe_lower
                        .entry(norm)
                        .and_modify(|existing| {
                            if sample.cpu_percent_tenths > existing.cpu_percent_tenths {
                                *existing = sample;
                            }
                        })
                        .or_insert(sample);
                }
            }
        }
        Self {
            by_pid,
            by_exe_lower,
        }
    }

    /// 优先按 launchd 运行 PID、次优先按专属可执行路径关联实时进程指标。
    pub(crate) fn correlate(
        &self,
        label: &str,
        program_path: Option<&str>,
        launchctl: &LaunchctlSnapshot,
    ) -> Option<&'a ProcessSample> {
        if let Some(&pid) = launchctl.running_pids.get(label)
            && let Some(&sample) = self.by_pid.get(&pid)
        {
            return Some(sample);
        }
        let exe = program_path?;
        let norm = normalize_lower_path(Path::new(exe));
        if is_generic_interpreter(&norm) {
            return None;
        }
        self.by_exe_lower.get(&norm).copied()
    }
}

/// 判断给定标签、属性列表路径或程序路径是否属于 Apple 系统或 OhMyMac 自身受保护项。
pub fn is_apple_or_self_startup_item(
    label: &str,
    plist_path: Option<&str>,
    program_path: Option<&str>,
    host_bundle_id: Option<&str>,
) -> bool {
    let label_lower = label.trim().to_ascii_lowercase();
    if label_lower.starts_with("com.apple.") || label_lower.contains("ohmymac") {
        return true;
    }
    if host_bundle_id
        .map(str::to_ascii_lowercase)
        .is_some_and(|bid| bid.starts_with("com.apple.") || bid.contains("ohmymac"))
    {
        return true;
    }
    for candidate in [plist_path, program_path].into_iter().flatten() {
        let path = Path::new(candidate);
        if path_has_dot_traversal(path) {
            return true;
        }
        if is_protected_startup_path(&normalize_lower_path(path)) {
            return true;
        }
        if let Ok(canon) = fs::canonicalize(path)
            && is_protected_startup_path(&normalize_lower_path(&canon))
        {
            return true;
        }
    }
    false
}

/// 检查小写规范路径是否命中 Apple 系统目录、特权二进制目录或 OhMyMac 自身应用包。
fn is_protected_startup_path(lower: &str) -> bool {
    lower.starts_with("/system/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/library/apple/")
        || lower.starts_with("/usr/libexec/")
        || lower.starts_with("/usr/sbin/")
        || lower.contains("/ohmymac.app/")
}

/// 扫描已安装应用包内置的 LoginItems 与 LaunchAgents 辅助后台项。
pub(crate) fn scan_embedded_app_items(
    app_dirs: &[PathBuf],
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> Vec<GlobalStartupItem> {
    let mut app_bundles = Vec::new();
    for dir in app_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if is_app_bundle_path(&path) {
                app_bundles.push(path);
            }
        }
    }

    app_bundles
        .par_iter()
        .flat_map(|app_path| collect_single_app_embedded(app_path, launchctl, proc_index))
        .collect()
}

/// 结合 Program、ProgramArguments 与 macOS 13+ BundleProgram 解析启动项主程序路径。
pub(crate) fn resolve_plist_program_path(
    dict: &plist::Dictionary,
    plist_path: &Path,
    program_args: &[String],
) -> Option<String> {
    if let Some(first) = program_args.first()
        && !first.trim().is_empty()
    {
        return Some(first.clone());
    }
    let bundle_program = dict
        .get("BundleProgram")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if bundle_program.starts_with('/') {
        return Some(bundle_program.to_string());
    }
    let plist_str = plist_path.to_string_lossy();
    if let Some(enclosing_app) = extract_enclosing_app_bundle(&plist_str) {
        let rel = bundle_program.trim_start_matches('/');
        let resolved = if rel.to_ascii_lowercase().starts_with("contents/") {
            enclosing_app.join(rel)
        } else {
            enclosing_app.join("Contents").join(rel)
        };
        return Some(resolved.to_string_lossy().to_string());
    }
    Some(bundle_program.to_string())
}

/// 从属性列表字典提取 Program 与 ProgramArguments 字符串列表。
pub(crate) fn extract_program_args(dict: &plist::Dictionary) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(p) = dict.get("Program").and_then(|v| v.as_string()) {
        args.push(p.to_string());
    }
    if let Some(plist::Value::Array(arr)) = dict.get("ProgramArguments") {
        for value in arr {
            if let Some(arg) = value.as_string() {
                args.push(arg.to_string());
            }
        }
    }
    args
}

/// 为启动项生成直观易读的展示名称。
pub(crate) fn derive_display_name(label: &str, host_app_name: Option<&str>) -> String {
    if let Some(host) = host_app_name
        && !host.trim().is_empty()
    {
        return format!("{host} ({})", short_label_tail(label));
    }
    short_label_tail(label).to_string()
}

/// 判断路径扩展名是否为 .plist 属性列表文件。
pub(crate) fn is_plist_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("plist"))
}

/// 判断路径是否为 .app 应用程序包目录。
pub(crate) fn is_app_bundle_path(path: &Path) -> bool {
    path.is_dir()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

/// 判断可执行路径是否属于通用脚本解释器或系统启动包装命令。
pub(crate) fn is_generic_interpreter(normalized_lower: &str) -> bool {
    GENERIC_INTERPRETER_BINARIES.contains(&normalized_lower)
}

/// 采集单个 .app 应用包内的 LoginItems 辅助应用与 SMAppService 内置启动代理。
fn collect_single_app_embedded(
    app_path: &Path,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> Vec<GlobalStartupItem> {
    let host_meta = omm_scanner::parse_app_bundle_metadata(app_path);
    let host_name = host_meta
        .display_name
        .or_else(|| {
            app_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "App".to_string());
    let host_bundle_id = host_meta.bundle_id;
    let mut items = Vec::new();

    collect_login_item_bundles(
        &app_path.join("Contents/Library/LoginItems"),
        &host_name,
        host_bundle_id.as_deref(),
        launchctl,
        proc_index,
        &mut items,
    );
    for sub in [
        "Contents/Library/LaunchAgents",
        "Contents/Library/LaunchDaemons",
    ] {
        collect_embedded_plists(
            &app_path.join(sub),
            &host_name,
            host_bundle_id.as_deref(),
            launchctl,
            proc_index,
            &mut items,
        );
    }
    items
}

/// 收集指定应用 LoginItems 目录下的全部内嵌辅助登录应用。
fn collect_login_item_bundles(
    login_dir: &Path,
    host_name: &str,
    host_bundle_id: Option<&str>,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
    items: &mut Vec<GlobalStartupItem>,
) {
    let Ok(entries) = fs::read_dir(login_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let helper = entry.path();
        if is_app_bundle_path(&helper) {
            items.push(build_embedded_login_item(
                &helper,
                host_name,
                host_bundle_id,
                launchctl,
                proc_index,
            ));
        }
    }
}

/// 收集指定应用内嵌启动代理目录中的全部属性列表辅助项。
fn collect_embedded_plists(
    sub_dir: &Path,
    host_name: &str,
    host_bundle_id: Option<&str>,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
    items: &mut Vec<GlobalStartupItem>,
) {
    let Ok(entries) = fs::read_dir(sub_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let plist_path = entry.path();
        if is_plist_path(&plist_path)
            && let Some(item) = build_embedded_helper_item(
                &plist_path,
                host_name,
                host_bundle_id,
                launchctl,
                proc_index,
            )
        {
            items.push(item);
        }
    }
}

/// 构造单个应用内嵌 LoginItem 辅助应用的启动项记录。
fn build_embedded_login_item(
    helper_path: &Path,
    host_name: &str,
    host_bundle_id: Option<&str>,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> GlobalStartupItem {
    let meta = omm_scanner::parse_app_bundle_metadata(helper_path);
    let fallback = helper_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("LoginItem")
        .to_string();
    let label = meta.bundle_id.clone().unwrap_or_else(|| fallback.clone());
    let display_name = meta.display_name.unwrap_or(fallback);
    let helper_str = helper_path.to_string_lossy().to_string();
    let program_path = meta.executable_name.map(|exe| {
        helper_path
            .join("Contents/MacOS")
            .join(exe)
            .to_string_lossy()
            .to_string()
    });
    let is_apple_system = is_apple_or_self_startup_item(
        &label,
        Some(&helper_str),
        program_path.as_deref(),
        host_bundle_id,
    );
    let is_disabled = launchctl
        .disabled_overrides
        .get(&label)
        .copied()
        .unwrap_or(false);
    let live_proc = proc_index.correlate(&label, program_path.as_deref(), launchctl);
    let is_enabled =
        !is_disabled && (launchctl.loaded_labels.contains(&label) || live_proc.is_some());

    GlobalStartupItem {
        id: format!("login_item:{helper_str}"),
        label,
        display_name,
        kind: BackgroundItemKind::LoginItem,
        plist_path: Some(helper_str),
        program_path,
        host_app_name: Some(host_name.to_string()),
        host_bundle_id: host_bundle_id.map(ToOwned::to_owned),
        is_enabled,
        is_running: live_proc.is_some(),
        running_pid: live_proc.map(|p| p.pid),
        cpu_percent_tenths: live_proc.map_or(0, |p| p.cpu_percent_tenths),
        memory_bytes: live_proc.map_or(0, |p| p.memory_bytes),
        is_orphaned: false,
        is_apple_system,
        requires_admin: false,
        can_toggle_directly: false,
        can_remove_to_trash: false,
        status_note: Some("由 macOS 登录项与扩展管理，可在系统设置中切换".to_string()),
    }
}

/// 构造单个应用内置 SMAppService LaunchAgent/LaunchDaemon 辅助项记录。
fn build_embedded_helper_item(
    plist_path: &Path,
    host_name: &str,
    host_bundle_id: Option<&str>,
    launchctl: &LaunchctlSnapshot,
    proc_index: &ProcessIndex<'_>,
) -> Option<GlobalStartupItem> {
    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(plist_path) else {
        return None;
    };
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            plist_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("EmbeddedHelper")
                .to_string()
        });
    let plist_str = plist_path.to_string_lossy().to_string();
    let program_args = extract_program_args(&dict);
    let program_path = resolve_plist_program_path(&dict, plist_path, &program_args);
    let is_apple_system = is_apple_or_self_startup_item(
        &label,
        Some(&plist_str),
        program_path.as_deref(),
        host_bundle_id,
    );
    let is_disabled = launchctl
        .disabled_overrides
        .get(&label)
        .copied()
        .unwrap_or(false);
    let live_proc = proc_index.correlate(&label, program_path.as_deref(), launchctl);
    let is_enabled =
        !is_disabled && (launchctl.loaded_labels.contains(&label) || live_proc.is_some());

    Some(GlobalStartupItem {
        id: format!("embedded_helper:{plist_str}"),
        label: label.clone(),
        display_name: derive_display_name(&label, Some(host_name)),
        kind: BackgroundItemKind::EmbeddedHelper,
        plist_path: Some(plist_str),
        program_path,
        host_app_name: Some(host_name.to_string()),
        host_bundle_id: host_bundle_id.map(ToOwned::to_owned),
        is_enabled,
        is_running: live_proc.is_some(),
        running_pid: live_proc.map(|p| p.pid),
        cpu_percent_tenths: live_proc.map_or(0, |p| p.cpu_percent_tenths),
        memory_bytes: live_proc.map_or(0, |p| p.memory_bytes),
        is_orphaned: false,
        is_apple_system,
        requires_admin: false,
        can_toggle_directly: false,
        can_remove_to_trash: false,
        status_note: Some("应用包内置后台组件，受 macOS BTM 托管".to_string()),
    })
}

/// 截取反向域名服务标签的末尾语义段作为短名称。
fn short_label_tail(label: &str) -> &str {
    let trimmed = label.trim();
    if let Some(tail) = trimmed.rsplit('.').next()
        && !tail.is_empty()
    {
        return tail;
    }
    trimmed
}
