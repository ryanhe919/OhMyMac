//! 恶意软件查杀、签名规则库更新与 0700 隔离区命令行子命令参数定义。

use std::path::PathBuf;

use clap::{Args, Subcommand};

/// 恶意软件查杀与签名规则库子命令集合。
#[derive(Debug, Subcommand)]
pub enum ProtectCommand {
    /// Scan macOS startup items, applications, downloads, or custom directories for malware
    Scan(ProtectScanArgs),
    /// Show active malware rule DB version, last scan summary, quarantine count, and whitelist count
    Status,
    /// Verify Ed25519 + SHA-256 signature and apply a signed malware rule bundle from file or HTTPS URL
    UpdateRules(ProtectUpdateRulesArgs),
    /// Inspect or update real-time malware monitor status and periodic scan configuration
    Realtime {
        #[command(subcommand)]
        action: ProtectRealtimeCommand,
    },
    /// Run an incremental malware scan skipping clean files unmodified since the previous scan
    ScanIncremental(ProtectIncrementalScanArgs),
}

/// 恶意软件查杀子命令参数集合。
#[derive(Debug, Args)]
pub struct ProtectScanArgs {
    /// Scan depth mode: quick, balanced, or deep
    #[arg(long, default_value = "quick")]
    pub mode: String,
    /// Optional custom file or directory path to scan (repeatable; skips host default targets when specified)
    #[arg(long = "path")]
    pub paths: Vec<PathBuf>,
}

/// 签名规则包热更新子命令参数集合。
#[derive(Debug, Args)]
pub struct ProtectUpdateRulesArgs {
    /// Path to a local Ed25519-signed malware rule bundle JSON file
    #[arg(long, conflicts_with = "url")]
    pub bundle_file: Option<PathBuf>,
    /// Public HTTPS URL hosting an Ed25519-signed malware rule bundle JSON
    #[arg(long, conflicts_with = "bundle_file")]
    pub url: Option<String>,
}

/// 实时恶意软件监控状态与配置管理子命令集合。
#[derive(Debug, Subcommand)]
pub enum ProtectRealtimeCommand {
    /// Print current real-time monitor status, watched paths count, alert count, and last incremental scan summary
    Status,
    /// View or update persisted real-time monitor and periodic incremental scan configuration
    Config(ProtectRealtimeConfigArgs),
}

/// 实时恶意软件监控持久化配置更新参数集合。
#[derive(Debug, Args)]
pub struct ProtectRealtimeConfigArgs {
    /// Enable or disable real-time malware monitoring (true or false)
    #[arg(long)]
    pub enabled: Option<bool>,
    /// Periodic background incremental scan frequency: off, 6h, daily, or weekly
    #[arg(long)]
    pub frequency: Option<String>,
    /// Event coalescing debounce window in milliseconds (clamped to 50..=10000)
    #[arg(long)]
    pub debounce_ms: Option<u64>,
    /// Token-bucket IO/CPU rate limit in files per second (clamped to 1..=500)
    #[arg(long)]
    pub max_files_per_sec: Option<u32>,
    /// Enable or disable threat alert auto-notifications (true or false)
    #[arg(long)]
    pub auto_notify: Option<bool>,
}

/// 后台静默增量恶意软件扫描子命令参数集合。
#[derive(Debug, Args)]
pub struct ProtectIncrementalScanArgs {
    /// Optional custom directory or file path to scan incrementally (repeatable; skips host defaults when specified)
    #[arg(long = "path")]
    pub paths: Vec<PathBuf>,
}

/// 0700 安全隔离区与误报白名单子命令集合。
#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List all entries currently isolated in the 0700 quarantine vault
    List,
    /// Isolate a regular file into the 0700 quarantine vault (de-executable & obfuscated)
    Isolate(QuarantineIsolateArgs),
    /// Restore a quarantined file to its original path (verifies SHA-256, strips SUID bits)
    Restore(QuarantineRestoreArgs),
    /// Permanently overwrite and destroy a quarantined entry (requires --force)
    Delete(QuarantineDeleteArgs),
    /// Manage persisted malware whitelist entries (SHA-256 digest or canonical absolute path)
    Whitelist {
        #[command(subcommand)]
        action: QuarantineWhitelistCommand,
    },
}

/// 手动将常规文件移入安全隔离区的参数集合。
#[derive(Debug, Args)]
pub struct QuarantineIsolateArgs {
    /// Absolute path to the regular file to isolate
    pub path: PathBuf,
    /// Optional reason describing why the file is being quarantined
    #[arg(long, default_value = "Manual CLI quarantine isolation")]
    pub reason: String,
}

/// 安全还原隔离区文件的参数集合。
#[derive(Debug, Args)]
pub struct QuarantineRestoreArgs {
    /// Quarantine entry ID returned by `omm quarantine list`
    pub id: String,
    /// Also add the restored file SHA-256 digest to the persisted malware whitelist
    #[arg(long)]
    pub whitelist: bool,
}

/// 永久销毁隔离区条目的参数集合。
#[derive(Debug, Args)]
pub struct QuarantineDeleteArgs {
    /// Quarantine entry ID returned by `omm quarantine list`
    pub id: String,
    /// Explicitly confirm irreversible zero-overwrite and permanent deletion
    #[arg(long)]
    pub force: bool,
}

/// 恶意软件误报白名单管理子命令集合。
#[derive(Debug, Subcommand)]
pub enum QuarantineWhitelistCommand {
    /// List all persisted malware whitelist entries
    List,
    /// Add a 64-hex SHA-256 digest or canonical absolute file path to the malware whitelist
    Add {
        /// 64-character SHA-256 hex digest or absolute canonical path
        target: String,
        /// Optional note explaining why this item is trusted
        #[arg(long)]
        note: Option<String>,
    },
    /// Remove a malware whitelist entry by its ID
    Remove {
        /// Whitelist entry ID (e.g. mwl:...)
        id: String,
    },
}
