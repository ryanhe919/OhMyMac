//! 后台健康告警、废纸篓卸载残留提议与只读定时计划任务子命令参数定义。

use clap::{Args, Subcommand};

/// 后台守护健康告警、废纸篓联动与定时计划任务顶层子命令集合。
#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Manage background health alert thresholds and persisted alert events
    Alerts {
        #[command(subcommand)]
        action: DaemonAlertsCommand,
    },
    /// Manage read-only scheduled task rules and manual read-only runs
    Schedule {
        #[command(subcommand)]
        action: DaemonScheduleCommand,
    },
    /// Inspect persisted Trash .app leftover offers
    TrashOffers {
        /// Only show active (undismissed) offers
        #[arg(long)]
        active_only: bool,
    },
}

/// 后台健康告警配置与历史查询子命令集合。
#[derive(Debug, Subcommand)]
pub enum DaemonAlertsCommand {
    /// Show or update persisted health alert thresholds and cooldown configuration
    Config(DaemonAlertsConfigArgs),
    /// List persisted health alert events
    List(DaemonAlertsListArgs),
    /// Acknowledge and dismiss a health alert by ID
    Ack {
        /// Health alert event ID
        id: String,
    },
}

/// 后台健康告警配置查看或更新参数集合。
#[derive(Debug, Args)]
pub struct DaemonAlertsConfigArgs {
    /// Enable or disable background health alerts (true|false)
    #[arg(long)]
    pub enabled: Option<bool>,
    /// Low startup disk free percentage threshold (3..=40)
    #[arg(long)]
    pub low_disk_percent: Option<u8>,
    /// Low startup disk free capacity threshold in GB (1..=200)
    #[arg(long)]
    pub low_disk_gb: Option<u32>,
    /// Trash overflow capacity threshold in GB (1..=200)
    #[arg(long)]
    pub trash_gb: Option<u32>,
    /// Memory pressure used percentage threshold (60..=98)
    #[arg(long)]
    pub memory_percent: Option<u8>,
    /// Consecutive high-memory samples required before alerting (1..=12)
    #[arg(long)]
    pub memory_samples: Option<u32>,
    /// Enable or disable hung application alerts (true|false)
    #[arg(long)]
    pub hung_apps: Option<bool>,
    /// Enable or disable real-time malware threat alerts (true|false)
    #[arg(long)]
    pub malware: Option<bool>,
    /// Enable or disable Trash .app leftover watcher (true|false)
    #[arg(long)]
    pub trash_watcher: Option<bool>,
    /// Cooldown window per alert subject in minutes (5..=1440)
    #[arg(long)]
    pub cooldown_minutes: Option<u32>,
}

/// 后台健康告警事件列表查询参数集合。
#[derive(Debug, Args)]
pub struct DaemonAlertsListArgs {
    /// Maximum number of alerts to return
    #[arg(long, default_value_t = 50)]
    pub limit: u32,
    /// Only show active (unacknowledged) alerts
    #[arg(long)]
    pub active_only: bool,
}

/// 只读定时计划任务规则与手动触发子命令集合。
#[derive(Debug, Subcommand)]
pub enum DaemonScheduleCommand {
    /// List all persisted read-only scheduled task rules
    List,
    /// Update a read-only scheduled task rule (read-only enforcement cannot be disabled)
    Config(DaemonScheduleConfigArgs),
    /// Execute a scheduled task immediately in strict read-only mode (0 files deleted)
    Run(DaemonScheduleRunArgs),
}

/// 更新单条只读定时计划任务规则的参数集合。
#[derive(Debug, Args)]
pub struct DaemonScheduleConfigArgs {
    /// Target scheduled task: smart-care or rule-check
    #[arg(long)]
    pub task: String,
    /// Enable or disable this scheduled rule (true|false)
    #[arg(long)]
    pub enabled: Option<bool>,
    /// Schedule frequency: off, daily, weekly, or monthly
    #[arg(long)]
    pub frequency: Option<String>,
    /// Preferred execution hour (0..=23)
    #[arg(long)]
    pub hour: Option<u8>,
}

/// 立即以严格只读模式运行单次定时计划任务的参数集合。
#[derive(Debug, Args)]
pub struct DaemonScheduleRunArgs {
    /// Target scheduled task: smart-care or rule-check
    #[arg(long)]
    pub task: String,
}
