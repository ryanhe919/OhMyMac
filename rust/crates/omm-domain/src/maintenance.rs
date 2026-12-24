//! 定义系统性能维护任务、卷选项、执行请求、流式日志、结果回执与总览领域模型。

use serde::{Deserialize, Serialize};

/// 标识系统性能维护套件内置的八项维护任务类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceTaskId {
    /// 采集前后内存指标并尝试释放非活跃磁盘缓存内存。
    FreeUpRam,
    /// 刷新目录服务缓存并向 mDNSResponder 发送重载信号。
    FlushDnsCache,
    /// 检查选定用户卷索引状态并触发 Spotlight 索引重建。
    ReindexSpotlight,
    /// 评估 APFS 可清除空间并安全瘦身本地 Time Machine 快照。
    FreeUpPurgeableSpace,
    /// 校验 Apple Mail 已退出后备份并压缩优化 Envelope Index 数据库。
    SpeedUpMail,
    /// 严格只读执行启动磁盘文件系统校验并输出结构化结论。
    VerifyStartupDisk,
    /// 重建当前用户域 Launch Services 注册表并审计修复主目录顶层权限。
    RepairHomePermissionsAndLaunchServices,
    /// 执行适配现代 macOS 的用户字体缓存重置与诊断日志安全巡检维护。
    PeriodicMaintenance,
}

impl MaintenanceTaskId {
    /// 按固定展示顺序返回全部八项系统维护任务标识。
    pub fn all() -> Vec<Self> {
        vec![
            Self::FreeUpRam,
            Self::FlushDnsCache,
            Self::ReindexSpotlight,
            Self::FreeUpPurgeableSpace,
            Self::SpeedUpMail,
            Self::VerifyStartupDisk,
            Self::RepairHomePermissionsAndLaunchServices,
            Self::PeriodicMaintenance,
        ]
    }

    /// 返回维护任务对应的稳定 snake_case 字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::FreeUpRam => "free_up_ram",
            Self::FlushDnsCache => "flush_dns_cache",
            Self::ReindexSpotlight => "reindex_spotlight",
            Self::FreeUpPurgeableSpace => "free_up_purgeable_space",
            Self::SpeedUpMail => "speed_up_mail",
            Self::VerifyStartupDisk => "verify_startup_disk",
            Self::RepairHomePermissionsAndLaunchServices => {
                "repair_home_permissions_and_launch_services"
            }
            Self::PeriodicMaintenance => "periodic_maintenance",
        }
    }

    /// 将稳定字符串标识解析为对应的系统维护任务枚举。
    pub fn from_id(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        Self::all().into_iter().find(|task| task.id() == normalized)
    }
}

/// 标识单条维护任务执行结束后的终态结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceTaskStatus {
    /// 任务完整成功完成。
    Succeeded,
    /// 任务部分完成或部分步骤受权限限制。
    Partial,
    /// 任务执行失败。
    Failed,
    /// 任务被安全护栏、前置条件或管理员权限要求阻止。
    Blocked,
    /// 任务被用户主动取消或中断。
    Cancelled,
}

impl MaintenanceTaskStatus {
    /// 返回任务终态的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
            Self::Cancelled => "cancelled",
        }
    }
}

/// 标识单条维护任务的风险等级与提权要求分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceRiskLevel {
    /// 低风险且无需管理员权限的常规安全维护任务。
    Safe,
    /// 需管理员提权执行或提权才能完整生效的系统维护任务。
    RequiresAdmin,
    /// 涉及本地快照瘦身等不可逆动作，需用户显式勾选确认。
    DestructiveReview,
}

impl MaintenanceRiskLevel {
    /// 返回任务风险等级的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::RequiresAdmin => "requires_admin",
            Self::DestructiveReview => "destructive_review",
        }
    }
}

/// 描述单项维护任务的展示元数据、风险分级与权限提示信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceTaskDescriptor {
    /// 任务唯一枚举标识。
    pub id: MaintenanceTaskId,
    /// 面向用户展示的任务标题。
    pub title: String,
    /// 任务用途与执行边界说明。
    pub summary: String,
    /// 任务风险与权限等级分类。
    pub risk: MaintenanceRiskLevel,
    /// 任务完整生效是否需要管理员权限。
    pub requires_admin: bool,
    /// 任务是否支持指定目标卷路径执行。
    pub supports_volume_selection: bool,
    /// 界面加载时是否默认安全预选该任务。
    pub recommended_selected: bool,
    /// 可选的权限要求、安全前置条件或不可逆提示说明。
    pub privilege_note: Option<String>,
}

/// 描述可供 Spotlight 索引维护选择的已挂载用户卷信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceVolumeOption {
    /// 卷的规范化绝对挂载路径。
    pub path: String,
    /// 面向用户展示的卷名称。
    pub name: String,
    /// 当前查询到的 Spotlight 索引状态描述。
    pub indexing_status: String,
    /// 该卷是否为当前系统的启动根卷。
    pub is_startup_disk: bool,
}

/// 描述一次批量执行系统维护任务时的输入请求载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceRunRequest {
    /// 待按序执行的维护任务标识集合。
    pub task_ids: Vec<MaintenanceTaskId>,
    /// 可选的目标卷路径（用于 Spotlight 重建任务）。
    pub target_volume: Option<String>,
    /// 可选的调用方指定操作编号（用于日志关联与取消控制）。
    pub operation_id: Option<String>,
}

/// 描述单项系统维护任务执行后的详细回执与前后指标对比。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceTaskResult {
    /// 执行对应的维护任务标识。
    pub task_id: MaintenanceTaskId,
    /// 本次任务的执行终态。
    pub status: MaintenanceTaskStatus,
    /// 面向用户展示的一句话执行结论。
    pub summary: String,
    /// 完整诊断详情、回滚结果或管理员提权指引。
    pub detail: String,
    /// 执行前采集的状态指标文本。
    pub before_metric: Option<String>,
    /// 执行后采集的状态指标文本。
    pub after_metric: Option<String>,
    /// 本次任务实测释放或缩减的字节数。
    pub reclaimed_bytes: u64,
    /// 本次任务实际耗时毫秒数。
    pub duration_ms: u64,
    /// 任务是否因缺少管理员权限而受阻或需要终端提权执行。
    pub requires_admin_elevation: bool,
    /// 采集保留的关键执行日志行列表。
    pub logs: Vec<String>,
}

/// 描述一次批量系统维护执行产出的汇总报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceRunReport {
    /// 按执行顺序排列的单项任务结果列表。
    pub results: Vec<MaintenanceTaskResult>,
    /// 执行成功或部分完成的任务计数。
    pub succeeded_count: u32,
    /// 执行失败的任务计数。
    pub failed_count: u32,
    /// 被安全护栏或权限前置条件阻止的任务计数。
    pub blocked_count: u32,
    /// 全部任务合计实测释放的字节数。
    pub total_reclaimed_bytes: u64,
    /// 本次批量执行的总耗时毫秒数。
    pub duration_ms: u64,
    /// 报告完成时的 Unix 秒级时间戳。
    pub completed_at_epoch_secs: i64,
}

/// 描述系统维护执行过程中实时推送的单条流式日志事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceLogEvent {
    /// 本次批量维护任务关联的操作编号。
    pub operation_id: String,
    /// 产生该条日志的维护任务标识。
    pub task_id: MaintenanceTaskId,
    /// 日志流来源类型（status、stdout 或 stderr）。
    pub stream: String,
    /// 单行日志正文内容。
    pub line: String,
    /// 事件生成时的 Unix 秒级时间戳。
    pub timestamp_epoch_secs: i64,
}

/// 描述系统性能维护工作区首屏所需的任务目录、可选卷与实时内存概览。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceOverview {
    /// 全部八项内置系统维护任务的描述列表。
    pub tasks: Vec<MaintenanceTaskDescriptor>,
    /// 通过安全过滤的可选 Spotlight 目标卷列表。
    pub volumes: Vec<MaintenanceVolumeOption>,
    /// 宿主机物理内存总字节数。
    pub ram_total_bytes: u64,
    /// 宿主机当前可用内存估算字节数。
    pub ram_available_bytes: u64,
    /// 最近一次记录的性能维护运行 Unix 秒级时间戳。
    pub last_run_epoch_secs: Option<i64>,
    /// 默认推荐预选的安全维护任务数量。
    pub recommended_task_count: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证八项维护任务枚举的顺序、唯一标识往返解析与非法标识拒绝行为。
    #[test]
    fn maintenance_task_ids_round_trip_and_cover_all_eight_routines() {
        let all = MaintenanceTaskId::all();
        assert_eq!(all.len(), 8);
        for task in all {
            assert_eq!(MaintenanceTaskId::from_id(task.id()), Some(task));
            assert_eq!(
                MaintenanceTaskId::from_id(&task.id().to_uppercase()),
                Some(task)
            );
        }
        assert_eq!(MaintenanceTaskId::from_id("unknown_task"), None);
        assert_eq!(MaintenanceTaskId::from_id(""), None);
    }

    /// 验证状态与风险等级枚举输出稳定的 snake_case 字符串标识。
    #[test]
    fn maintenance_status_and_risk_ids_are_stable() {
        assert_eq!(MaintenanceTaskStatus::Succeeded.id(), "succeeded");
        assert_eq!(MaintenanceTaskStatus::Partial.id(), "partial");
        assert_eq!(MaintenanceTaskStatus::Failed.id(), "failed");
        assert_eq!(MaintenanceTaskStatus::Blocked.id(), "blocked");
        assert_eq!(MaintenanceTaskStatus::Cancelled.id(), "cancelled");

        assert_eq!(MaintenanceRiskLevel::Safe.id(), "safe");
        assert_eq!(MaintenanceRiskLevel::RequiresAdmin.id(), "requires_admin");
        assert_eq!(
            MaintenanceRiskLevel::DestructiveReview.id(),
            "destructive_review"
        );
    }
}
