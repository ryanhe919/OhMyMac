//! 全局登录项、后台启动项、实时进程采样与进程控制领域模型和 FFI 类型之间的转换实现。

use omm_domain::{
    BackgroundItemKind, GlobalStartupInventory, GlobalStartupItem, ProcessActionResult,
    ProcessSample, ProcessSignalKind, ProcessSnapshot,
};

use crate::models_processes::{
    FfiBackgroundItemKind, FfiGlobalStartupInventory, FfiGlobalStartupItem, FfiProcessActionResult,
    FfiProcessSample, FfiProcessSignalKind, FfiProcessSnapshot,
};

impl From<BackgroundItemKind> for FfiBackgroundItemKind {
    /// 将领域后台启动项分类枚举转换为 FFI 枚举。
    fn from(value: BackgroundItemKind) -> Self {
        match value {
            BackgroundItemKind::LoginItem => Self::LoginItem,
            BackgroundItemKind::UserLaunchAgent => Self::UserLaunchAgent,
            BackgroundItemKind::GlobalLaunchAgent => Self::GlobalLaunchAgent,
            BackgroundItemKind::GlobalLaunchDaemon => Self::GlobalLaunchDaemon,
            BackgroundItemKind::EmbeddedHelper => Self::EmbeddedHelper,
            BackgroundItemKind::BtmBackgroundTask => Self::BtmBackgroundTask,
        }
    }
}

impl From<GlobalStartupItem> for FfiGlobalStartupItem {
    /// 将领域全局启动项记录转换为 FFI 传输记录。
    fn from(value: GlobalStartupItem) -> Self {
        Self {
            id: value.id,
            label: value.label,
            display_name: value.display_name,
            kind: value.kind.into(),
            plist_path: value.plist_path,
            program_path: value.program_path,
            host_app_name: value.host_app_name,
            host_bundle_id: value.host_bundle_id,
            is_enabled: value.is_enabled,
            is_running: value.is_running,
            running_pid: value.running_pid,
            cpu_percent_tenths: value.cpu_percent_tenths,
            memory_bytes: value.memory_bytes,
            is_orphaned: value.is_orphaned,
            is_apple_system: value.is_apple_system,
            requires_admin: value.requires_admin,
            can_toggle_directly: value.can_toggle_directly,
            can_remove_to_trash: value.can_remove_to_trash,
            status_note: value.status_note,
        }
    }
}

impl From<GlobalStartupInventory> for FfiGlobalStartupInventory {
    /// 将领域全机登录与后台项清单转换为 FFI 传输记录。
    fn from(value: GlobalStartupInventory) -> Self {
        Self {
            login_items: value.login_items.into_iter().map(Into::into).collect(),
            background_items: value.background_items.into_iter().map(Into::into).collect(),
            orphaned_count: value.orphaned_count,
            running_count: value.running_count,
            scanned_at_epoch_secs: value.scanned_at_epoch_secs,
        }
    }
}

impl From<ProcessSample> for FfiProcessSample {
    /// 将领域进程采样记录转换为 FFI 传输记录。
    fn from(value: ProcessSample) -> Self {
        Self {
            pid: value.pid,
            ppid: value.ppid,
            uid: value.uid,
            name: value.name,
            executable_path: value.executable_path,
            bundle_id: value.bundle_id,
            user_name: value.user_name,
            cpu_percent_tenths: value.cpu_percent_tenths,
            memory_bytes: value.memory_bytes,
            cpu_time_secs: value.cpu_time_secs,
            is_system_protected: value.is_system_protected,
            is_self_process: value.is_self_process,
            is_gui_app: value.is_gui_app,
            protection_reason: value.protection_reason,
        }
    }
}

impl From<ProcessSnapshot> for FfiProcessSnapshot {
    /// 将领域进程快照转换为 FFI 传输记录。
    fn from(value: ProcessSnapshot) -> Self {
        Self {
            processes: value.processes.into_iter().map(Into::into).collect(),
            heavy_cpu_count: value.heavy_cpu_count,
            heavy_memory_count: value.heavy_memory_count,
            total_process_count: value.total_process_count,
            sampled_at_epoch_secs: value.sampled_at_epoch_secs,
        }
    }
}

impl From<FfiProcessSignalKind> for ProcessSignalKind {
    /// 将 FFI 进程信号类型枚举转换为领域枚举。
    fn from(value: FfiProcessSignalKind) -> Self {
        match value {
            FfiProcessSignalKind::GracefulTerminate => Self::GracefulTerminate,
            FfiProcessSignalKind::ForceKill => Self::ForceKill,
        }
    }
}

impl From<ProcessActionResult> for FfiProcessActionResult {
    /// 将领域进程操作回执转换为 FFI 传输记录。
    fn from(value: ProcessActionResult) -> Self {
        Self {
            pid: value.pid,
            process_name: value.process_name,
            succeeded: value.succeeded,
            message: value.message,
        }
    }
}
