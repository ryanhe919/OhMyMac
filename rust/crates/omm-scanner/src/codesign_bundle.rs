//! 提供应用包文件系统边界保护、自身包识别、可写性校验与内嵌代码组件枚举能力。

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use omm_domain::{MacOsSafetyGuard, SafetyGuard};

use crate::macho::is_macho_file_header;
use crate::plist_parser::read_app_bundle_plist_info;

const PROTECTED_SYSTEM_PREFIXES: &[&str] = &[
    // 禁止任何修改的系统应用目录前缀列表
    "/system/",
    "/library/apple/",
    "/usr/",
];
const SELF_BUNDLE_ID_PREFIX: &str = "dev.ohmymac."; // 本应用自身受保护的 Bundle ID 前缀
const NESTED_CODE_SUBDIRS: &[&str] = &[
    // 需纳入代码签名复检的应用内嵌可执行与框架目录列表
    "Contents/MacOS",
    "Contents/Frameworks",
    "Contents/PlugIns",
    "Contents/Helpers",
    "Contents/XPCServices",
    "Contents/Library/LoginItems",
    "Contents/Library/SystemExtensions",
    "Contents/Library/Spotlight",
    "Contents/Library/QuickLook",
];
const NESTED_BUNDLE_EXTS: &[&str] = &[
    // 需作为独立签名实体检验的内嵌包扩展名列表
    "app",
    "appex",
    "bundle",
    "framework",
    "kext",
    "plugin",
    "systemextension",
    "xpc",
];
const MAX_NESTED_WALK_DEPTH: usize = 6; // 遍历内嵌代码组件的最大目录深度
const MAX_NESTED_COMPONENTS: usize = 128; // 单应用允许逐项检签的内嵌代码组件数量上限

/// 检查应用包路径的系统边界、自身身份、App Store 收据与当前用户可写所有权前置条件。
pub fn check_bundle_filesystem_protection(app_path: &Path) -> Option<String> {
    let raw_lower = app_path.to_string_lossy().to_ascii_lowercase();
    if PROTECTED_SYSTEM_PREFIXES
        .iter()
        .any(|prefix| raw_lower.starts_with(prefix))
    {
        return Some("系统内置应用（/System/），受 SIP 与系统卷保护禁止修改".to_string());
    }

    if let Err(err) = MacOsSafetyGuard.validate_removable(app_path) {
        return Some(format!("命中系统与自身安全护栏，禁止修改（{err}）"));
    }

    if let Ok(canon) = fs::canonicalize(app_path) {
        let canon_lower = canon.to_string_lossy().to_ascii_lowercase();
        if PROTECTED_SYSTEM_PREFIXES
            .iter()
            .any(|prefix| canon_lower.starts_with(prefix))
        {
            return Some("应用指向系统卷内置目录，受 SIP 保护禁止修改".to_string());
        }
        if let Err(err) = MacOsSafetyGuard.validate_removable(&canon) {
            return Some(format!("规范路径命中安全护栏，禁止修改（{err}）"));
        }
    }

    if is_ohmymac_self_bundle(app_path) {
        return Some("OhMyMac 自身应用包受自保护策略锁定，禁止自我修改".to_string());
    }

    if app_path.join("Contents/_MASReceipt/receipt").exists() {
        return Some(
            "Mac App Store 应用（含 _MASReceipt 收据），修改会破坏商店签名校验".to_string(),
        );
    }

    check_bundle_writable_ownership(app_path)
}

/// 枚举应用包内除主可执行文件之外的全部内嵌签名包与 Mach-O 代码组件，超限时返回错误。
pub(crate) fn collect_nested_code_components(app_path: &Path) -> Result<Vec<PathBuf>, String> {
    let main_exec = resolve_main_executable(app_path);
    let mut components = Vec::new();

    for rel_dir in NESTED_CODE_SUBDIRS {
        let dir = app_path.join(rel_dir);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        walk_nested_code_dir(&dir, main_exec.as_deref(), &mut components)?;
    }

    components.sort();
    components.dedup();
    Ok(components)
}

/// 校验单个内嵌代码组件非 root 拥有且对当前用户可写。
pub(crate) fn check_component_writable(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let current_uid = unsafe { libc::geteuid() };
    if meta.uid() == 0 && current_uid != 0 {
        return Some("内嵌组件由 root 拥有，当前用户无权修改".to_string());
    }
    if !is_path_writable(path) {
        return Some("内嵌组件对当前用户不可写".to_string());
    }
    None
}

/// 判断目标应用包是否为 OhMyMac 自身应用包（按 Bundle ID 识别）。
fn is_ohmymac_self_bundle(app_path: &Path) -> bool {
    let Some(info) = read_app_bundle_plist_info(app_path) else {
        return false;
    };
    info.bundle_id.as_deref().is_some_and(|bid| {
        let lower = bid.trim().to_ascii_lowercase();
        lower == "dev.ohmymac.app" || lower.starts_with(SELF_BUNDLE_ID_PREFIX)
    })
}

/// 校验应用包及其 Contents 目录非 root 拥有且当前用户具备写权限。
fn check_bundle_writable_ownership(app_path: &Path) -> Option<String> {
    let meta = match fs::metadata(app_path) {
        Ok(m) => m,
        Err(_) => {
            return Some("无法读取应用包元数据或路径不存在，禁止修改".to_string());
        }
    };
    let current_uid = unsafe { libc::geteuid() };
    if meta.uid() == 0 && current_uid != 0 {
        return Some("应用由 root 管理员拥有，当前用户无权直接修改包内容".to_string());
    }
    if !is_path_writable(app_path) {
        return Some("应用包对当前用户不可写，禁止执行瘦身裁剪".to_string());
    }
    let contents = app_path.join("Contents");
    if let Ok(cmeta) = fs::symlink_metadata(&contents) {
        if cmeta.file_type().is_symlink() || !cmeta.is_dir() {
            return Some("应用 Contents 目录异常或为符号链接，禁止修改".to_string());
        }
        if cmeta.uid() == 0 && current_uid != 0 {
            return Some("应用 Contents 目录由 root 拥有，禁止直接修改".to_string());
        }
        if !is_path_writable(&contents) {
            return Some("应用 Contents 目录对当前用户不可写，禁止执行瘦身裁剪".to_string());
        }
    }
    None
}

/// 遍历单个内嵌代码目录树并收集所有独立签名包及 Mach-O 二进制路径。
fn walk_nested_code_dir(
    root: &Path,
    main_exec: Option<&Path>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_NESTED_WALK_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if is_nested_bundle_dir(&child) {
                    push_nested_component(out, child.clone())?;
                }
                stack.push((child, depth + 1));
            } else if meta.is_file()
                && main_exec.is_none_or(|main| main != child.as_path())
                && is_macho_file_header(&child)
            {
                push_nested_component(out, child)?;
            }
        }
    }
    Ok(())
}

/// 将发现的内嵌代码组件加入列表并在超出上限时触发失败封闭保护。
fn push_nested_component(out: &mut Vec<PathBuf>, path: PathBuf) -> Result<(), String> {
    if out.len() >= MAX_NESTED_COMPONENTS {
        return Err("应用包含过多内嵌代码组件，按安全策略拒绝自动重签".to_string());
    }
    out.push(path);
    Ok(())
}

/// 判断目录是否属于具有独立代码签名边界的内嵌 macOS 包。
fn is_nested_bundle_dir(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            NESTED_BUNDLE_EXTS
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

/// 从 Info.plist 读取应用包主可执行文件路径以避免重复检验主二进制。
fn resolve_main_executable(app_path: &Path) -> Option<PathBuf> {
    let info_path = app_path.join("Contents/Info.plist");
    let plist::Value::Dictionary(dict) = plist::Value::from_file(&info_path).ok()? else {
        return None;
    };
    let exec_name = dict.get("CFBundleExecutable")?.as_string()?.trim();
    if exec_name.is_empty() || exec_name.contains('/') {
        return None;
    }
    Some(app_path.join("Contents/MacOS").join(exec_name))
}

/// 调用 POSIX access 检查路径对当前进程有效用户是否可写。
fn is_path_writable(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}
