//! 不可绕过的核心系统进程、系统路径前缀、特权属主及 OhMyMac 自身进程终止防护护栏。

use std::path::{Path, PathBuf};

use omm_domain::{DomainError, ProcessSample};

const PROTECTED_SYSTEM_PROCESS_NAMES: &[&str] = &[
    // 严禁终止的 macOS 与类 Unix 核心系统进程及守护服务名称（小写匹配）
    "kernel_task",
    "launchd",
    "windowserver",
    "loginwindow",
    "syspolicyd",
    "trustd",
    "securityd",
    "opendirectoryd",
    "notifyd",
    "configd",
    "powerd",
    "diskarbitrationd",
    "fseventsd",
    "mds",
    "mds_stores",
    "logd",
    "usereventagent",
    "coreaudiod",
    "bluetoothd",
    "airportd",
    "mdnsresponder",
    "systemuiserver",
    "dock",
    "finder",
    "cfprefsd",
    "distnoted",
    "lsd",
    "runningboardd",
    "tccd",
    "endpointsecurityd",
    "sandboxd",
    "amfid",
    "watchdogd",
    "hidd",
    "windowmanager",
    "controlcenter",
    "notificationcenter",
    "init",
    "systemd",
];

const PROTECTED_EXEC_PREFIXES: &[&str] = &[
    // 禁止终止的系统内置可执行程序所在绝对路径前缀（小写匹配）
    "/system/",
    "/sbin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/library/apple/",
];

/// 描述当前运行中 OhMyMac 进程及宿主用户上下文以便判定自保护边界。
#[derive(Debug, Clone)]
pub struct SelfProcessContext {
    /// 当前进程编号。
    pub current_pid: u32,
    /// 当前有效用户编号。
    pub effective_uid: u32,
    /// 当前登录用户名（若可解析）。
    pub current_user: Option<String>,
    /// 当前运行中的 OhMyMac 应用包根路径小写表示（若位于 .app 内）。
    pub self_bundle_lower: Option<String>,
}

impl SelfProcessContext {
    /// 采集当前宿主机进程编号、有效用户与 OhMyMac 自身应用包路径上下文。
    pub fn current() -> Self {
        let current_pid = std::process::id();
        let effective_uid = current_effective_uid();
        let current_user = current_username();
        let self_bundle_lower = resolve_self_app_bundle().map(|p| normalize_lower_path(&p));
        Self {
            current_pid,
            effective_uid,
            current_user,
            self_bundle_lower,
        }
    }
}

/// 封装单项进程保护护栏的判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessProtectionVerdict {
    /// 目标进程是否受系统或安全保护禁止终止。
    pub is_system_protected: bool,
    /// 目标进程是否归属当前 OhMyMac 自身或祖先应用进程。
    pub is_self_process: bool,
    /// 触发保护护栏时的中文说明原因。
    pub reason: Option<String>,
}

/// 使用当前进程上下文校验目标进程是否允许发送终止信号。
pub fn validate_terminable_process(sample: &ProcessSample) -> Result<(), DomainError> {
    let ctx = SelfProcessContext::current();
    validate_terminable_process_with_context(sample, &ctx)
}

/// 使用指定上下文执行不可绕过的核心系统与自身进程终止防护校验。
pub fn validate_terminable_process_with_context(
    sample: &ProcessSample,
    ctx: &SelfProcessContext,
) -> Result<(), DomainError> {
    if sample.is_self_process {
        return Err(protected_process_error(
            sample,
            sample
                .protection_reason
                .as_deref()
                .unwrap_or("OhMyMac 自身进程受保护，禁止终止"),
        ));
    }
    let verdict = evaluate_process_protection(
        sample.pid,
        &sample.name,
        sample.executable_path.as_deref(),
        sample.bundle_id.as_deref(),
        &sample.user_name,
        ctx,
    );
    if verdict.is_system_protected || verdict.is_self_process {
        let reason = verdict
            .reason
            .as_deref()
            .unwrap_or("受保护的系统或核心进程，禁止终止");
        return Err(protected_process_error(sample, reason));
    }
    if sample.is_system_protected {
        let reason = sample
            .protection_reason
            .as_deref()
            .unwrap_or("受保护的系统或核心进程，禁止终止");
        return Err(protected_process_error(sample, reason));
    }
    Ok(())
}

/// 依据 PID、进程名、可执行路径、包标识与所属用户评估进程保护状态。
pub fn evaluate_process_protection(
    pid: u32,
    name: &str,
    executable_path: Option<&str>,
    bundle_id: Option<&str>,
    user_name: &str,
    ctx: &SelfProcessContext,
) -> ProcessProtectionVerdict {
    if pid == 0 {
        return protected_verdict(false, "系统内核进程 kernel_task (PID 0) 不可终止");
    }
    if pid == 1 {
        return protected_verdict(false, "系统核心初始化进程 launchd (PID 1) 不可终止");
    }
    if pid == ctx.current_pid || is_ohmymac_self_target(name, executable_path, bundle_id, ctx) {
        return protected_verdict(true, "OhMyMac 自身及应用包内进程不可终止");
    }
    if let Some(matched) = match_protected_process_name(name, executable_path) {
        return protected_verdict(
            false,
            format!("核心系统进程 {matched} 受安全保护，禁止终止"),
        );
    }
    if let Some(prefix) = match_protected_executable_prefix(executable_path) {
        return protected_verdict(
            false,
            format!("位于受保护系统目录 ({prefix}) 内的进程禁止终止"),
        );
    }
    if ctx.effective_uid != 0
        && let Some(reason) = check_non_root_owner_protection(user_name, ctx)
    {
        return protected_verdict(false, reason);
    }
    ProcessProtectionVerdict {
        is_system_protected: false,
        is_self_process: false,
        reason: None,
    }
}

/// 判断目标进程是否归属于运行中的 OhMyMac 应用包或自标识进程。
pub(crate) fn is_ohmymac_self_target(
    name: &str,
    executable_path: Option<&str>,
    bundle_id: Option<&str>,
    ctx: &SelfProcessContext,
) -> bool {
    let name_lower = name.trim().to_ascii_lowercase();
    if name_lower == "ohmymac" || name_lower == "ohmymacapp" {
        return true;
    }
    if bundle_id
        .map(str::to_ascii_lowercase)
        .is_some_and(|bid| bid.contains("ohmymac"))
    {
        return true;
    }
    if let Some(exe) = executable_path {
        let exe_lower = normalize_lower_path(Path::new(exe));
        if let Some(ref self_bundle) = ctx.self_bundle_lower
            && (exe_lower == *self_bundle || exe_lower.starts_with(&format!("{self_bundle}/")))
        {
            return true;
        }
        if exe_lower.contains("/ohmymac.app/") {
            return true;
        }
    }
    false
}

/// 构造命中保护护栏时的统一判定结构。
pub(crate) fn protected_verdict(
    is_self: bool,
    reason: impl Into<String>,
) -> ProcessProtectionVerdict {
    ProcessProtectionVerdict {
        is_system_protected: true,
        is_self_process: is_self,
        reason: Some(reason.into()),
    }
}

/// 将路径规整为折叠斜杠的小写字符串以防大小写或重复斜杠绕过。
pub(crate) fn normalize_lower_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch.to_ascii_lowercase());
            prev_slash = false;
        }
    }
    let trimmed = collapsed.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 检查进程名称或可执行基名是否命中核心系统进程保护名单。
fn match_protected_process_name(name: &str, executable_path: Option<&str>) -> Option<&'static str> {
    let name_lower = name.trim().to_ascii_lowercase();
    if let Some(&hit) = PROTECTED_SYSTEM_PROCESS_NAMES
        .iter()
        .find(|&&item| item == name_lower)
    {
        return Some(hit);
    }
    if let Some(exe) = executable_path
        && let Some(leaf) = Path::new(exe).file_name().and_then(|s| s.to_str())
    {
        let leaf_lower = leaf.to_ascii_lowercase();
        if let Some(&hit) = PROTECTED_SYSTEM_PROCESS_NAMES
            .iter()
            .find(|&&item| item == leaf_lower)
        {
            return Some(hit);
        }
    }
    None
}

/// 检查可执行文件路径或其规范目标是否位于受保护的系统目录前缀之下。
fn match_protected_executable_prefix(executable_path: Option<&str>) -> Option<&'static str> {
    let raw = executable_path?;
    let normalized = normalize_lower_path(Path::new(raw));
    if let Some(hit) = find_protected_prefix(&normalized) {
        return Some(hit);
    }
    if let Ok(canon) = std::fs::canonicalize(raw) {
        let canon_lower = normalize_lower_path(&canon);
        return find_protected_prefix(&canon_lower);
    }
    None
}

/// 在小写规范路径中查找命中的受保护系统目录前缀。
fn find_protected_prefix(normalized_lower: &str) -> Option<&'static str> {
    let with_slash = if normalized_lower == "/" {
        "/".to_string()
    } else {
        format!("{normalized_lower}/")
    };
    PROTECTED_EXEC_PREFIXES
        .iter()
        .copied()
        .find(|prefix| normalized_lower.starts_with(prefix) || with_slash.starts_with(prefix))
}

/// 在非 root 运行时拒绝终止 root、系统服务账户或其他用户拥有的进程。
fn check_non_root_owner_protection(user_name: &str, ctx: &SelfProcessContext) -> Option<String> {
    let trimmed = user_name.trim();
    if trimmed.is_empty() {
        return Some("无法确认进程属主，按安全策略拒绝终止".to_string());
    }
    if trimmed.eq_ignore_ascii_case("root") || trimmed.starts_with('_') {
        return Some(format!(
            "系统或特权账户 ({trimmed}) 所属进程受保护，禁止终止"
        ));
    }
    if let Some(ref current_user) = ctx.current_user
        && !trimmed.eq_ignore_ascii_case(current_user)
    {
        return Some(format!("其他用户 ({trimmed}) 所属进程受保护，禁止终止"));
    }
    None
}

/// 构造受保护进程拒绝终止的领域错误对象。
fn protected_process_error(sample: &ProcessSample, reason: &str) -> DomainError {
    let display_path = sample
        .executable_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("pid:{}", sample.pid)));
    DomainError::ProtectedPath {
        path: display_path,
        reason: format!("{} (PID {}): {}", sample.name, sample.pid, reason),
    }
}

/// 解析当前可执行文件所属的 OhMyMac .app 应用包根目录（若以独立二进制运行则返回空）。
fn resolve_self_app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    for ancestor in exe.ancestors() {
        if ancestor
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// 获取当前进程的有效 Unix 用户编号。
#[cfg(unix)]
fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 在非 Unix 平台返回默认普通用户编号占位。
#[cfg(not(unix))]
fn current_effective_uid() -> u32 {
    501
}

/// 获取当前进程运行用户的用户名。
fn current_username() -> Option<String> {
    std::env::var("USER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("LOGNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}
