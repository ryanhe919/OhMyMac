//! 扫描用户与系统 LaunchAgents/LaunchDaemons 中目标程序已缺失的失效启动项配置。

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{days_since, file_disk_bytes, mtime_epoch_secs, now_epoch_secs};

use crate::system_cache_scan::requires_admin_or_readonly;

const SYSTEM_EXECUTABLE_PREFIXES: &[&str] = &[
    // 跳过判定的苹果与系统内置可执行文件小写路径前缀列表
    "/system/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/library/apple/",
];

/// 封装构造单条失效启动项清理记录所需的已解析上下文。
struct BrokenLaunchSpec<'a> {
    path: &'a Path,
    path_str: &'a str,
    label: &'a str,
    exec: &'a str,
    origin: LaunchItemOrigin,
}

/// 标识启动项配置文件所处的权限作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchItemOrigin {
    UserAgent,
    SystemAgent,
    SystemDaemon,
}

impl LaunchItemOrigin {
    /// 返回启动项作用域的可读路径位置说明。
    fn location_label(self) -> &'static str {
        match self {
            Self::UserAgent => "~/Library/LaunchAgents",
            Self::SystemAgent => "/Library/LaunchAgents",
            Self::SystemDaemon => "/Library/LaunchDaemons",
        }
    }

    /// 判断该启动项作用域是否属于需要管理员权限的系统级目录。
    fn is_system_scope(self) -> bool {
        matches!(self, Self::SystemAgent | Self::SystemDaemon)
    }
}

/// 扫描当前用户与系统目录中目标可执行文件已丢失的失效启动项。
pub fn scan_broken_launch_items(config: &CleanupConfig) -> Vec<CleanupItem> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    scan_broken_launch_items_in(&home, Some(Path::new("/Library")), config)
}

/// 在指定主目录与可选系统资源库目录下扫描失效登录项与启动项。
pub fn scan_broken_launch_items_in(
    home: &Path,
    system_library: Option<&Path>,
    config: &CleanupConfig,
) -> Vec<CleanupItem> {
    let now = now_epoch_secs();
    let current_uid = fs::metadata(home).ok().map(|m| m.uid());
    let mut items = scan_launch_dir(
        &home.join("Library/LaunchAgents"),
        LaunchItemOrigin::UserAgent,
        config,
        current_uid,
        now,
    );
    if let Some(sys_lib) = system_library {
        items.extend(scan_launch_dir(
            &sys_lib.join("LaunchAgents"),
            LaunchItemOrigin::SystemAgent,
            config,
            current_uid,
            now,
        ));
        items.extend(scan_launch_dir(
            &sys_lib.join("LaunchDaemons"),
            LaunchItemOrigin::SystemDaemon,
            config,
            current_uid,
            now,
        ));
    }

    items.sort_by(|a, b| a.title.cmp(&b.title));
    items
}

/// 遍历单个启动项配置目录并收集目标程序缺失的失效配置项。
fn scan_launch_dir(
    dir: &Path,
    origin: LaunchItemOrigin,
    config: &CleanupConfig,
    current_uid: Option<u32>,
    now: i64,
) -> Vec<CleanupItem> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(item) = evaluate_launch_plist(&path, origin, config, current_uid, now) {
            items.push(item);
        }
    }
    items
}

/// 解析单个启动项 Plist 并检测其声明的可执行文件是否已从磁盘丢失。
fn evaluate_launch_plist(
    path: &Path,
    origin: LaunchItemOrigin,
    config: &CleanupConfig,
    current_uid: Option<u32>,
    now: i64,
) -> Option<CleanupItem> {
    let file_name = path.file_name()?.to_str()?;
    if file_name.starts_with('.') || !file_name.to_ascii_lowercase().ends_with(".plist") {
        return None;
    }
    if is_protected_label_or_name(file_name) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let path_str = path.to_string_lossy().to_string();
    if config.is_ignored(&path_str) {
        return None;
    }

    let val = plist::Value::from_file(path).ok()?;
    let dict = val.as_dictionary()?;
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .unwrap_or_else(|| file_name.trim_end_matches(".plist"));
    if is_protected_label_or_name(label) {
        return None;
    }

    let exec = extract_target_executable(dict)?;
    if !exec.starts_with('/') || is_system_executable(&exec) {
        return None;
    }
    if !is_missing_executable(Path::new(&exec)) {
        return None;
    }

    let spec = BrokenLaunchSpec {
        path,
        path_str: &path_str,
        label,
        exec: &exec,
        origin,
    };
    build_broken_launch_item(&spec, current_uid, now)
}

/// 按权限作用域与安全守卫校验结果构造单条失效启动项记录。
fn build_broken_launch_item(
    spec: &BrokenLaunchSpec<'_>,
    current_uid: Option<u32>,
    now: i64,
) -> Option<CleanupItem> {
    let requires_admin =
        spec.origin.is_system_scope() || requires_admin_or_readonly(spec.path, current_uid);
    if !requires_admin && MacOsSafetyGuard.validate_removable(spec.path).is_err() {
        return None;
    }

    let size_bytes = fs::symlink_metadata(spec.path)
        .map(|m| file_disk_bytes(&m))
        .unwrap_or(0);
    let mtime = mtime_epoch_secs(spec.path);
    let (risk, action, protection_reason) = if requires_admin {
        let reason = if spec.origin.is_system_scope() {
            format!(
                "位于系统目录 {}，移除系统级启动项需要管理员权限",
                spec.origin.location_label()
            )
        } else {
            format!(
                "位于 {} 但当前用户无写权限（只读或属主非当前用户），无法直接移入废纸篓",
                spec.origin.location_label()
            )
        };
        (
            CleanupRiskLevel::Protected,
            CleanupActionKind::AdvisoryOnly,
            Some(reason),
        )
    } else {
        (
            CleanupRiskLevel::ReviewRequired,
            CleanupActionKind::MoveToTrash,
            None,
        )
    };

    Some(CleanupItem {
        id: format!("broken_launch:{}", spec.path_str),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "损坏的登录项与启动项".to_string(),
        title: format!("失效启动项 · {}", spec.label),
        target_path: spec.path_str.to_string(),
        resource_id: spec.path_str.to_string(),
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, now)),
        risk,
        action,
        recommended_selected: false,
        reason: format!(
            "启动项指向的可执行文件已不存在（{}），可能为已卸载软件遗留配置",
            spec.exec
        ),
        rebuild_hint: Some("移入废纸篓可随时还原；若关联软件已重装请勿删除".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason,
        metadata_notes: vec![
            format!("位置：{}", spec.origin.location_label()),
            format!("Label：{}", spec.label),
            format!("缺失目标：{}", spec.exec),
        ],
    })
}

/// 从启动项字典的 Program 或 ProgramArguments 首项提取目标程序路径。
fn extract_target_executable(dict: &plist::Dictionary) -> Option<String> {
    if let Some(prog) = dict.get("Program").and_then(|v| v.as_string()) {
        let trimmed = prog.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let args = dict.get("ProgramArguments")?.as_array()?;
    let first = args.first()?.as_string()?.trim();
    if first.is_empty() {
        return None;
    }
    Some(first.to_string())
}

/// 判断启动项标签或文件名是否属于苹果系统或自身应用保护范围。
fn is_protected_label_or_name(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("com.apple.")
        || lower.starts_with("apple.")
        || lower.starts_with("dev.ohmymac")
}

/// 判断规整后的目标可执行路径是否位于系统保留目录前缀之下。
fn is_system_executable(exec: &str) -> bool {
    let normalized = collapse_slashes_lower(exec);
    SYSTEM_EXECUTABLE_PREFIXES
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
}

/// 折叠路径中的重复斜杠并转换为 ASCII 小写以便进行前缀比较。
fn collapse_slashes_lower(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_slash = false;
        }
    }
    out
}

/// 确认目标可执行文件确实缺失并忽略权限不足导致的误判。
fn is_missing_executable(exec_path: &Path) -> bool {
    match fs::metadata(exec_path) {
        Ok(_) => false,
        Err(err) => err.kind() == ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::os::unix::fs::{PermissionsExt, symlink};

    type TestResult = Result<(), Box<dyn Error>>;

    /// 将单条启动项测试字典写入指定路径的 XML Plist 文件。
    fn write_launch_plist(
        path: &Path,
        label: &str,
        program: Option<&str>,
        args: Option<&[&str]>,
    ) -> TestResult {
        let mut dict = plist::Dictionary::new();
        dict.insert("Label".to_string(), plist::Value::String(label.to_string()));
        if let Some(p) = program {
            dict.insert("Program".to_string(), plist::Value::String(p.to_string()));
        }
        if let Some(items) = args {
            let values = items
                .iter()
                .map(|s| plist::Value::String((*s).to_string()))
                .collect();
            dict.insert("ProgramArguments".to_string(), plist::Value::Array(values));
        }
        plist::Value::Dictionary(dict).to_file_xml(path)?;
        Ok(())
    }

    /// 验证失效用户启动项可移入废纸篓、系统启动项为只读保护且有效或苹果项被跳过。
    #[test]
    fn broken_launch_items_distinguishes_user_system_valid_and_apple() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let home = root.join("home");
        let sys_lib = root.join("SystemLib");
        let user_agents = home.join("Library/LaunchAgents");
        let sys_agents = sys_lib.join("LaunchAgents");
        let sys_daemons = sys_lib.join("LaunchDaemons");
        fs::create_dir_all(&user_agents)?;
        fs::create_dir_all(&sys_agents)?;
        fs::create_dir_all(&sys_daemons)?;

        let existing_bin = root.join("existing-agent-bin");
        fs::write(&existing_bin, b"#!/bin/sh\n")?;
        let missing_bin = root.join("deleted-app/Contents/MacOS/Agent");

        write_launch_plist(
            &user_agents.join("com.example.broken.plist"),
            "com.example.broken",
            None,
            Some(&[&missing_bin.to_string_lossy(), "--daemon"]),
        )?;
        write_launch_plist(
            &user_agents.join("com.example.valid.plist"),
            "com.example.valid",
            Some(&existing_bin.to_string_lossy()),
            None,
        )?;
        write_launch_plist(
            &user_agents.join("com.apple.system.plist"),
            "com.apple.system",
            Some(&missing_bin.to_string_lossy()),
            None,
        )?;
        write_launch_plist(
            &user_agents.join("com.example.usrtool.plist"),
            "com.example.usrtool",
            Some("/usr/local/nonexistent_system_tool"),
            None,
        )?;
        write_launch_plist(
            &sys_daemons.join("com.vendor.ghostdaemon.plist"),
            "com.vendor.ghostdaemon",
            Some(&missing_bin.to_string_lossy()),
            None,
        )?;
        symlink(
            user_agents.join("com.example.broken.plist"),
            user_agents.join("com.example.symlink.plist"),
        )?;

        let cfg = CleanupConfig::default_macos();
        let items = scan_broken_launch_items_in(&home, Some(&sys_lib), &cfg);
        assert_eq!(items.len(), 2);

        let user_item = items
            .iter()
            .find(|i| i.title.contains("com.example.broken"))
            .ok_or("missing broken user launch agent")?;
        assert_eq!(user_item.action, CleanupActionKind::MoveToTrash);
        assert_eq!(user_item.risk, CleanupRiskLevel::ReviewRequired);
        assert!(!user_item.recommended_selected);
        assert_eq!(user_item.subcategory, "损坏的登录项与启动项");

        let sys_item = items
            .iter()
            .find(|i| i.title.contains("com.vendor.ghostdaemon"))
            .ok_or("missing broken system launch daemon")?;
        assert_eq!(sys_item.action, CleanupActionKind::AdvisoryOnly);
        assert_eq!(sys_item.risk, CleanupRiskLevel::Protected);
        assert!(sys_item.protection_reason.is_some());
        Ok(())
    }

    /// 验证大小写与重复斜杠系统路径会被跳过且只读用户启动项给出准确的用户作用域提示。
    #[test]
    fn launch_items_normalizes_system_paths_and_labels_readonly_user_agents_accurately()
    -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let user_agents = home.join("Library/LaunchAgents");
        fs::create_dir_all(&user_agents)?;

        write_launch_plist(
            &user_agents.join("com.example.sysvariant.plist"),
            "com.example.sysvariant",
            Some("//SYSTEM/Library/CoreServices/MissingDaemon"),
            None,
        )?;
        let readonly_user = user_agents.join("com.example.readonly.plist");
        write_launch_plist(
            &readonly_user,
            "com.example.readonly",
            Some("/Applications/DeletedTool.app/Contents/MacOS/Tool"),
            None,
        )?;
        fs::set_permissions(&readonly_user, fs::Permissions::from_mode(0o444))?;

        let cfg = CleanupConfig::default_macos();
        let items = scan_broken_launch_items_in(&home, None, &cfg);
        fs::set_permissions(&readonly_user, fs::Permissions::from_mode(0o644))?;

        assert_eq!(items.len(), 1);
        assert_eq!(items[0].action, CleanupActionKind::AdvisoryOnly);
        assert_eq!(items[0].risk, CleanupRiskLevel::Protected);
        let reason = items[0]
            .protection_reason
            .as_deref()
            .ok_or("missing protection reason")?;
        assert!(reason.contains("~/Library/LaunchAgents"));
        assert!(!reason.contains("系统目录"));
        Ok(())
    }
}
