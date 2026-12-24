//! 文件粉碎机领域模型与跨语言 FFI 传输模型之间的双向转换实现。

use omm_domain::{
    ShredExecutionReport, ShredItemOutcome, ShredOverwriteMode, ShredPlanReport,
    ShredTargetInspection, ShredTargetKind, ShredTargetSafety,
};

use crate::models_shredder::{
    FfiShredExecutionReport, FfiShredItemOutcome, FfiShredOverwriteMode, FfiShredPlanReport,
    FfiShredTargetInspection, FfiShredTargetKind, FfiShredTargetSafety,
};

impl From<ShredOverwriteMode> for FfiShredOverwriteMode {
    /// 将领域覆写模式枚举转换为 FFI 覆写模式枚举。
    fn from(value: ShredOverwriteMode) -> Self {
        match value {
            ShredOverwriteMode::SinglePassRandom => Self::SinglePassRandom,
            ShredOverwriteMode::ThreePassRandom => Self::ThreePassRandom,
        }
    }
}

impl From<FfiShredOverwriteMode> for ShredOverwriteMode {
    /// 将 FFI 覆写模式枚举还原为领域覆写模式枚举。
    fn from(value: FfiShredOverwriteMode) -> Self {
        match value {
            FfiShredOverwriteMode::SinglePassRandom => Self::SinglePassRandom,
            FfiShredOverwriteMode::ThreePassRandom => Self::ThreePassRandom,
        }
    }
}

impl From<ShredTargetKind> for FfiShredTargetKind {
    /// 将领域目标类别枚举转换为 FFI 枚举。
    fn from(value: ShredTargetKind) -> Self {
        match value {
            ShredTargetKind::File => Self::File,
            ShredTargetKind::Directory => Self::Directory,
            ShredTargetKind::Symlink => Self::Symlink,
        }
    }
}

impl From<ShredTargetSafety> for FfiShredTargetSafety {
    /// 将领域目标安全准入结果转换为 FFI 枚举。
    fn from(value: ShredTargetSafety) -> Self {
        match value {
            ShredTargetSafety::Allowed => Self::Allowed,
            ShredTargetSafety::Blocked(reason) => Self::Blocked { reason },
        }
    }
}

impl From<ShredTargetInspection> for FfiShredTargetInspection {
    /// 将领域单个粉碎目标预检记录转换为 FFI 记录。
    fn from(value: ShredTargetInspection) -> Self {
        Self {
            path: value.path,
            canonical_path: value.canonical_path,
            name: value.name,
            kind: value.kind.into(),
            size_bytes: value.size_bytes,
            item_count: value.item_count,
            is_user_immutable: value.is_user_immutable,
            is_system_immutable: value.is_system_immutable,
            occupying_processes: value.occupying_processes,
            safety: value.safety.into(),
        }
    }
}

impl From<ShredPlanReport> for FfiShredPlanReport {
    /// 将领域粉碎预检总览计划转换为 FFI 记录。
    fn from(value: ShredPlanReport) -> Self {
        Self {
            targets: value.targets.into_iter().map(Into::into).collect(),
            allowed_count: value.allowed_count,
            blocked_count: value.blocked_count,
            total_allowed_bytes: value.total_allowed_bytes,
            apfs_cow_notice: value.apfs_cow_notice,
        }
    }
}

impl From<ShredItemOutcome> for FfiShredItemOutcome {
    /// 将领域单项粉碎执行结果转换为 FFI 记录。
    fn from(value: ShredItemOutcome) -> Self {
        Self {
            path: value.path,
            succeeded: value.succeeded,
            bytes_shredded: value.bytes_shredded,
            unlocked_immutable: value.unlocked_immutable,
            error: value.error,
        }
    }
}

impl From<ShredExecutionReport> for FfiShredExecutionReport {
    /// 将领域粉碎执行汇总报告转换为 FFI 记录。
    fn from(value: ShredExecutionReport) -> Self {
        Self {
            dry_run: value.dry_run,
            mode: value.mode.into(),
            outcomes: value.outcomes.into_iter().map(Into::into).collect(),
            shredded_count: value.shredded_count,
            failed_count: value.failed_count,
            total_shredded_bytes: value.total_shredded_bytes,
            duration_ms: value.duration_ms,
            warnings: value.warnings,
        }
    }
}
