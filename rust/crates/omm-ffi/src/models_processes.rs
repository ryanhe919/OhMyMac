//! 面向 Swift 宿主的全局登录与后台项、实时进程采样及安全进程控制 FFI 类型定义。

/// 跨 FFI 传输的全局登录与后台启动项分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBackgroundItemKind {
    LoginItem,
    UserLaunchAgent,
    GlobalLaunchAgent,
    GlobalLaunchDaemon,
    EmbeddedHelper,
    BtmBackgroundTask,
}

/// 跨 FFI 传输的单条全局登录项或后台启动项记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGlobalStartupItem {
    pub id: String,
    pub label: String,
    pub display_name: String,
    pub kind: FfiBackgroundItemKind,
    pub plist_path: Option<String>,
    pub program_path: Option<String>,
    pub host_app_name: Option<String>,
    pub host_bundle_id: Option<String>,
    pub is_enabled: bool,
    pub is_running: bool,
    pub running_pid: Option<u32>,
    pub cpu_percent_tenths: u32,
    pub memory_bytes: u64,
    pub is_orphaned: bool,
    pub is_apple_system: bool,
    pub requires_admin: bool,
    pub can_toggle_directly: bool,
    pub can_remove_to_trash: bool,
    pub status_note: Option<String>,
}

/// 跨 FFI 传输的全机登录项与后台启动项聚合清单。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGlobalStartupInventory {
    pub login_items: Vec<FfiGlobalStartupItem>,
    pub background_items: Vec<FfiGlobalStartupItem>,
    pub orphaned_count: u32,
    pub running_count: u32,
    pub scanned_at_epoch_secs: i64,
}

/// 跨 FFI 传输的单条活跃进程采样与保护状态记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiProcessSample {
    pub pid: u32,
    pub ppid: u32,
    pub uid: Option<u32>,
    pub name: String,
    pub executable_path: Option<String>,
    pub bundle_id: Option<String>,
    pub user_name: String,
    pub cpu_percent_tenths: u32,
    pub memory_bytes: u64,
    pub cpu_time_secs: u64,
    pub is_system_protected: bool,
    pub is_self_process: bool,
    pub is_gui_app: bool,
    pub protection_reason: Option<String>,
}

/// 跨 FFI 传输的全机实时进程采样快照。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiProcessSnapshot {
    pub processes: Vec<FfiProcessSample>,
    pub heavy_cpu_count: u32,
    pub heavy_memory_count: u32,
    pub total_process_count: u32,
    pub sampled_at_epoch_secs: i64,
}

/// 跨 FFI 传输的进程终止信号类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiProcessSignalKind {
    GracefulTerminate,
    ForceKill,
}

/// 跨 FFI 传输的单次进程退出或强杀执行回执。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiProcessActionResult {
    pub pid: u32,
    pub process_name: String,
    pub succeeded: bool,
    pub message: String,
}
