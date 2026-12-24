//! 不可绕过的核心系统进程、系统路径前缀、数值 UID 属主、祖先链及自身进程终止防护护栏。

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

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

/// 描述当前运行中 OhMyMac 进程、父祖先链及宿主有效 UID 上下文以便判定自保护边界。
#[derive(Debug, Clone)]
pub struct SelfProcessContext {
    /// 当前进程编号。
    pub current_pid: u32,
    /// 当前进程的直接父进程编号。
    pub parent_pid: u32,
    /// 当前进程向上追溯得到的全部祖先进程编号集合。
    pub ancestor_pids: HashSet<u32>,
    /// 当前有效用户编号。
    pub effective_uid: u32,
    /// 当前有效 UID 对应的系统账户名（通过 passwd 解析，不依赖可伪造环境变量）。
    pub current_user: Option<String>,
    /// 当前运行中的 OhMyMac 应用包根路径小写表示（若位于 .app 内）。
    pub self_bundle_lower: Option<String>,
}

impl SelfProcessContext {
    /// 采集当前宿主机进程编号、直接父 PID、有效 UID 与 OhMyMac 自身应用包路径上下文。
    pub fn current() -> Self {
        let current_pid = std::process::id();
        let parent_pid = current_parent_pid();
        let effective_uid = current_effective_uid();
        let current_user = resolve_os_username(effective_uid);
        let self_bundle_lower = resolve_self_app_bundle().map(|p| normalize_lower_path(&p));
        let mut ancestor_pids = HashSet::new();
        if parent_pid > 1 {
            ancestor_pids.insert(parent_pid);
        }
        Self {
            current_pid,
            parent_pid,
            ancestor_pids,
            effective_uid,
            current_user,
            self_bundle_lower,
        }
    }

    /// 合并从实时进程表追溯得到的祖先 PID 集合并返回更新后的上下文。
    pub fn with_ancestors(mut self, ancestors: HashSet<u32>) -> Self {
        self.ancestor_pids.extend(ancestors);
        if self.parent_pid > 1 {
            self.ancestor_pids.insert(self.parent_pid);
        }
        self
    }
}

/// 封装待护栏评估的目标进程核心身份属性。
#[derive(Debug, Clone, Copy)]
pub struct ProcessIdentity<'a> {
    /// 目标进程编号。
    pub pid: u32,
    /// 目标进程数值型属主 UID（若实机采样可用）。
    pub uid: Option<u32>,
    /// 目标进程展示名称。
    pub name: &'a str,
    /// 目标进程可执行路径。
    pub executable_path: Option<&'a str>,
    /// 目标进程所属应用包标识。
    pub bundle_id: Option<&'a str>,
    /// 目标进程属主用户名字符串。
    pub user_name: &'a str,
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

/// 使用指定上下文执行不可绕过的核心系统、祖先链与自身进程终止防护校验。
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
    let identity = ProcessIdentity {
        pid: sample.pid,
        uid: sample.uid,
        name: &sample.name,
        executable_path: sample.executable_path.as_deref(),
        bundle_id: sample.bundle_id.as_deref(),
        user_name: &sample.user_name,
    };
    let verdict = evaluate_process_protection(identity, ctx);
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

/// 依据 PID、数值 UID、进程名、可执行路径与祖先链评估进程保护状态。
pub fn evaluate_process_protection(
    identity: ProcessIdentity<'_>,
    ctx: &SelfProcessContext,
) -> ProcessProtectionVerdict {
    if identity.pid == 0 {
        return protected_verdict(false, "系统内核进程 kernel_task (PID 0) 不可终止");
    }
    if identity.pid == 1 {
        return protected_verdict(false, "系统核心初始化进程 launchd (PID 1) 不可终止");
    }
    if identity.pid > i32::MAX as u32 {
        return protected_verdict(
            false,
            format!("越界或非法进程编号 PID {} 禁止发送信号", identity.pid),
        );
    }
    if identity.pid == ctx.current_pid
        || (ctx.parent_pid > 1 && identity.pid == ctx.parent_pid)
        || ctx.ancestor_pids.contains(&identity.pid)
        || is_ohmymac_self_target(
            identity.name,
            identity.executable_path,
            identity.bundle_id,
            ctx,
        )
    {
        return protected_verdict(true, "OhMyMac 自身、父进程及祖先链进程不可终止");
    }
    if let Some(matched) = match_protected_process_name(identity.name, identity.executable_path) {
        return protected_verdict(
            false,
            format!("核心系统进程 {matched} 受安全保护，禁止终止"),
        );
    }
    if let Some(reason) = match_protected_executable_path(identity.executable_path) {
        return protected_verdict(false, reason);
    }
    if ctx.effective_uid != 0
        && let Some(reason) = check_non_root_owner_protection(identity.uid, identity.user_name, ctx)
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

/// 判断原始路径文本或组件中是否包含相对跳转段落 . 或 ..。
pub(crate) fn path_has_dot_traversal(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
}

/// 对路径执行词法折叠（解析 . 与 .. 及重复斜杠）并输出小写标准路径字符串。
pub(crate) fn normalize_lower_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let is_abs = raw.starts_with('/');
    let mut stack: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if is_abs || stack.last().is_some_and(|top| top != "..") {
                let _ = stack.pop();
            } else {
                stack.push("..".to_string());
            }
            continue;
        }
        stack.push(seg.to_ascii_lowercase());
    }
    if is_abs {
        if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else {
        stack.join("/")
    }
}

/// 构造命中保护护栏时的统一判定结构。
fn protected_verdict(is_self: bool, reason: impl Into<String>) -> ProcessProtectionVerdict {
    ProcessProtectionVerdict {
        is_system_protected: true,
        is_self_process: is_self,
        reason: Some(reason.into()),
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

/// 检查可执行文件路径是否含穿越段或指向受保护系统目录前缀。
fn match_protected_executable_path(executable_path: Option<&str>) -> Option<String> {
    let raw = executable_path?;
    let path = Path::new(raw);
    if path_has_dot_traversal(path) {
        return Some("可执行路径包含非法相对穿越段，按安全策略拒绝终止".to_string());
    }
    let normalized = normalize_lower_path(path);
    if let Some(hit) = find_protected_prefix(&normalized) {
        return Some(format!("位于受保护系统目录 ({hit}) 内的进程禁止终止"));
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        let canon_lower = normalize_lower_path(&canon);
        if let Some(hit) = find_protected_prefix(&canon_lower) {
            return Some(format!("规范目标位于受保护系统目录 ({hit}) 内，禁止终止"));
        }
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

/// 优先依据数值 UID、降级依据系统账户名拦截非当前普通用户的特权或他户进程。
fn check_non_root_owner_protection(
    uid: Option<u32>,
    user_name: &str,
    ctx: &SelfProcessContext,
) -> Option<String> {
    if let Some(proc_uid) = uid {
        if proc_uid == 0 {
            return Some("root (UID 0) 特权进程受安全保护，禁止普通用户终止".to_string());
        }
        if proc_uid != ctx.effective_uid {
            return Some(format!(
                "非当前用户属主进程 (UID {proc_uid} != {}) 受保护，禁止终止",
                ctx.effective_uid
            ));
        }
        return None;
    }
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

/// 获取当前进程的直接父进程编号。
#[cfg(unix)]
fn current_parent_pid() -> u32 {
    let raw = unsafe { libc::getppid() };
    u32::try_from(raw).unwrap_or(0)
}

/// 在非 Unix 平台返回父进程编号占位值。
#[cfg(not(unix))]
fn current_parent_pid() -> u32 {
    0
}

/// 通过操作系统 passwd 数据库按有效 UID 解析真实系统用户名，避免信任可伪造的 USER 环境变量。
#[cfg(unix)]
fn resolve_os_username(uid: u32) -> Option<String> {
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            uid as libc::uid_t,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    let pw_name = unsafe { (*result).pw_name };
    if pw_name.is_null() {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(pw_name) };
    cstr.to_str()
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
}

/// 在非 Unix 平台返回空的操作系统用户名。
#[cfg(not(unix))]
fn resolve_os_username(_uid: u32) -> Option<String> {
    None
}
