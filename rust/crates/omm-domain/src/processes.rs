//! 定义全局登录项、后台启动项、实时进程采样与进程信号控制领域模型。

use serde::{Deserialize, Serialize};

/// 标识全局登录项或后台启动项的来源与托管类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundItemKind {
    /// 用户或应用内嵌的开机登录启动项。
    LoginItem,
    /// 当前用户目录下的 LaunchAgents 后台代理。
    UserLaunchAgent,
    /// 全机共享目录下的 LaunchAgents 后台代理。
    GlobalLaunchAgent,
    /// 系统级全机共享目录下的 LaunchDaemons 守护进程。
    GlobalLaunchDaemon,
    /// 应用包内置的后台辅助代理或守护进程组件。
    EmbeddedHelper,
    /// 由 macOS 后台任务管理数据库上报的 BTM 后台任务。
    BtmBackgroundTask,
}

impl BackgroundItemKind {
    /// 返回后台启动项分类对应的稳定 snake_case 字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::LoginItem => "login_item",
            Self::UserLaunchAgent => "user_launch_agent",
            Self::GlobalLaunchAgent => "global_launch_agent",
            Self::GlobalLaunchDaemon => "global_launch_daemon",
            Self::EmbeddedHelper => "embedded_helper",
            Self::BtmBackgroundTask => "btm_background_task",
        }
    }
}

/// 描述全机扫描聚合的单条登录项或后台启动项及其运行态关联指标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalStartupItem {
    /// 条目全局唯一标识。
    pub id: String,
    /// 后台服务标签或登录项标识符。
    pub label: String,
    /// 面向用户展示的条目名称。
    pub display_name: String,
    /// 启动项所属来源与托管分类。
    pub kind: BackgroundItemKind,
    /// 对应的属性列表或登录项包路径。
    pub plist_path: Option<String>,
    /// 关联启动的可执行程序路径。
    pub program_path: Option<String>,
    /// 推断或匹配到的宿主应用名称。
    pub host_app_name: Option<String>,
    /// 推断或匹配到的宿主应用包标识符。
    pub host_bundle_id: Option<String>,
    /// 当前是否处于启用状态。
    pub is_enabled: bool,
    /// 当前是否存在实时关联的活跃进程。
    pub is_running: bool,
    /// 实时关联的活跃进程编号。
    pub running_pid: Option<u32>,
    /// 实时关联进程的 CPU 占用率（单位为十分之一百分点）。
    pub cpu_percent_tenths: u32,
    /// 实时关联进程的常驻内存占用字节数。
    pub memory_bytes: u64,
    /// 宿主应用或可执行文件是否已缺失的孤立残留标记。
    pub is_orphaned: bool,
    /// 是否属于 Apple 系统内置或 OhMyMac 自身受保护条目。
    pub is_apple_system: bool,
    /// 启停或修改该条目是否需要管理员权限。
    pub requires_admin: bool,
    /// 是否允许应用内直接通过 launchctl 切换启停状态。
    pub can_toggle_directly: bool,
    /// 是否允许通过安全校验移入系统废纸篓。
    pub can_remove_to_trash: bool,
    /// 面向用户展示的状态备注、孤立原因或系统设置引导文案。
    pub status_note: Option<String>,
}

/// 描述全机登录项与后台启动项扫描聚合后的完整清单元数据。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalStartupInventory {
    /// 全局开机登录项列表。
    pub login_items: Vec<GlobalStartupItem>,
    /// 全局后台代理、守护进程与内嵌辅助组件列表。
    pub background_items: Vec<GlobalStartupItem>,
    /// 已检测到的孤立残留启动项总数。
    pub orphaned_count: u32,
    /// 当前正在运行的启动项总数。
    pub running_count: u32,
    /// 本次扫描完成时的 Unix 秒级时间戳。
    pub scanned_at_epoch_secs: i64,
}

/// 描述单次实时进程采样采集到的单个活跃进程资源指标与保护状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSample {
    /// 进程编号。
    pub pid: u32,
    /// 父进程编号。
    pub ppid: u32,
    /// 进程所属数值型系统用户编号（实机采样始终填充，测试构造可选）。
    #[serde(default)]
    pub uid: Option<u32>,
    /// 面向用户展示的进程或应用名称。
    pub name: String,
    /// 进程对应的可执行文件绝对路径。
    pub executable_path: Option<String>,
    /// 若进程归属应用包则为其 Bundle ID。
    pub bundle_id: Option<String>,
    /// 进程所属系统用户名。
    pub user_name: String,
    /// 瞬时 CPU 占用率（单位为十分之一百分点）。
    pub cpu_percent_tenths: u32,
    /// 常驻物理内存占用字节数。
    pub memory_bytes: u64,
    /// 进程累计消耗的 CPU 秒数（用于衡量持续能耗）。
    pub cpu_time_secs: u64,
    /// 是否命中不可终止的系统或安全保护护栏。
    pub is_system_protected: bool,
    /// 是否属于当前 OhMyMac 自身或祖先进程。
    pub is_self_process: bool,
    /// 是否识别为桌面端图形应用进程。
    pub is_gui_app: bool,
    /// 当命中保护护栏时向用户解释不可终止的原因。
    pub protection_reason: Option<String>,
}

/// 描述全机实时进程采样的完整快照与高负载计数摘要。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    /// 按负载优先排序的活跃进程采样列表。
    pub processes: Vec<ProcessSample>,
    /// 达到高 CPU 占用阈值的进程数量。
    pub heavy_cpu_count: u32,
    /// 达到高内存占用阈值的进程数量。
    pub heavy_memory_count: u32,
    /// 本次采样捕获的活跃进程总数。
    pub total_process_count: u32,
    /// 本次采样完成时的 Unix 秒级时间戳。
    pub sampled_at_epoch_secs: i64,
}

/// 标识发送给目标进程的终止信号类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSignalKind {
    /// 发送优雅终止信号 SIGTERM 请求目标进程自行清理退出。
    GracefulTerminate,
    /// 发送强制终止信号 SIGKILL 立即结束无响应进程。
    ForceKill,
}

impl ProcessSignalKind {
    /// 返回进程信号枚举对应的稳定 snake_case 字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::GracefulTerminate => "graceful_terminate",
            Self::ForceKill => "force_kill",
        }
    }
}

/// 描述单次进程退出或强制终止操作的执行回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessActionResult {
    /// 目标进程编号。
    pub pid: u32,
    /// 目标进程名称。
    pub process_name: String,
    /// 信号投递或进程退出操作是否成功。
    pub succeeded: bool,
    /// 面向用户展示的结果或失败说明文案。
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证后台启动项分类与进程信号枚举输出稳定的 snake_case 标识符。
    #[test]
    fn startup_kind_and_process_signal_ids_are_stable() {
        assert_eq!(BackgroundItemKind::LoginItem.id(), "login_item");
        assert_eq!(
            BackgroundItemKind::UserLaunchAgent.id(),
            "user_launch_agent"
        );
        assert_eq!(
            BackgroundItemKind::GlobalLaunchAgent.id(),
            "global_launch_agent"
        );
        assert_eq!(
            BackgroundItemKind::GlobalLaunchDaemon.id(),
            "global_launch_daemon"
        );
        assert_eq!(BackgroundItemKind::EmbeddedHelper.id(), "embedded_helper");
        assert_eq!(
            BackgroundItemKind::BtmBackgroundTask.id(),
            "btm_background_task"
        );
        assert_eq!(
            ProcessSignalKind::GracefulTerminate.id(),
            "graceful_terminate"
        );
        assert_eq!(ProcessSignalKind::ForceKill.id(), "force_kill");
    }

    /// 验证全局启动项清单与进程快照模型构造字段与相等性语义一致。
    #[test]
    fn startup_inventory_and_process_snapshot_preserve_fields() {
        let inventory = GlobalStartupInventory {
            login_items: vec![GlobalStartupItem {
                id: "login:raycast".to_string(),
                label: "com.raycast.macos".to_string(),
                display_name: "Raycast".to_string(),
                kind: BackgroundItemKind::LoginItem,
                plist_path: Some("/Applications/Raycast.app".to_string()),
                program_path: Some("/Applications/Raycast.app/Contents/MacOS/Raycast".to_string()),
                host_app_name: Some("Raycast".to_string()),
                host_bundle_id: Some("com.raycast.macos".to_string()),
                is_enabled: true,
                is_running: true,
                running_pid: Some(420),
                cpu_percent_tenths: 15,
                memory_bytes: 128_000_000,
                is_orphaned: false,
                is_apple_system: false,
                requires_admin: false,
                can_toggle_directly: false,
                can_remove_to_trash: false,
                status_note: None,
            }],
            background_items: vec![],
            orphaned_count: 0,
            running_count: 1,
            scanned_at_epoch_secs: 1_766_550_000,
        };
        assert_eq!(inventory.clone(), inventory);
        assert_eq!(inventory.running_count, 1);

        let snapshot = ProcessSnapshot {
            processes: vec![ProcessSample {
                pid: 420,
                ppid: 1,
                uid: Some(501),
                name: "Raycast".to_string(),
                executable_path: Some(
                    "/Applications/Raycast.app/Contents/MacOS/Raycast".to_string(),
                ),
                bundle_id: Some("com.raycast.macos".to_string()),
                user_name: "demo".to_string(),
                cpu_percent_tenths: 15,
                memory_bytes: 128_000_000,
                cpu_time_secs: 42,
                is_system_protected: false,
                is_self_process: false,
                is_gui_app: true,
                protection_reason: None,
            }],
            heavy_cpu_count: 0,
            heavy_memory_count: 0,
            total_process_count: 1,
            sampled_at_epoch_secs: 1_766_550_000,
        };
        assert_eq!(snapshot.clone(), snapshot);
        assert_eq!(snapshot.total_process_count, 1);
    }
}
