//! 面向 Swift 宿主暴露的文件粉碎机覆写模式、目标预检计划与执行报告 FFI 模型定义。

/// 跨 FFI 传输的文件粉碎机覆写轮数模式枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiShredOverwriteMode {
    SinglePassRandom,
    ThreePassRandom,
}

/// 跨 FFI 传输的待粉碎文件系统条目类别枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiShredTargetKind {
    File,
    Directory,
    Symlink,
}

/// 跨 FFI 传输的待粉碎目标安全护栏判定状态枚举。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiShredTargetSafety {
    Allowed,
    Blocked { reason: String },
}

/// 跨 FFI 传输的单个待粉碎目标预检详情记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiShredTargetInspection {
    pub path: String,
    pub canonical_path: Option<String>,
    pub name: String,
    pub kind: FfiShredTargetKind,
    pub size_bytes: u64,
    pub item_count: u64,
    pub is_user_immutable: bool,
    pub is_system_immutable: bool,
    pub occupying_processes: Vec<String>,
    pub safety: FfiShredTargetSafety,
}

/// 跨 FFI 传输的文件粉碎预检总览计划记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiShredPlanReport {
    pub targets: Vec<FfiShredTargetInspection>,
    pub allowed_count: u32,
    pub blocked_count: u32,
    pub total_allowed_bytes: u64,
    pub apfs_cow_notice: String,
}

/// 跨 FFI 传输的单个粉碎目标执行结果记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiShredItemOutcome {
    pub path: String,
    pub succeeded: bool,
    pub bytes_shredded: u64,
    pub unlocked_immutable: bool,
    pub error: Option<String>,
}

/// 跨 FFI 传输的文件粉碎批量执行汇总报告记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiShredExecutionReport {
    pub dry_run: bool,
    pub mode: FfiShredOverwriteMode,
    pub outcomes: Vec<FfiShredItemOutcome>,
    pub shredded_count: u32,
    pub failed_count: u32,
    pub total_shredded_bytes: u64,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}
