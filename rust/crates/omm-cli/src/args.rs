//! 命令行参数结构体与子命令定义。

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::args_daemon::DaemonCommand;
use crate::args_mail::MailCommand;
use crate::args_protect::{ProtectCommand, QuarantineCommand};

/// OhMyMac 命令行工具顶层参数定义。
#[derive(Debug, Parser)]
#[command(
    name = "omm",
    version,
    about = "OhMyMac CLI — shares the same Rust core engine as the OhMyMac macOS app"
)]
pub struct Cli {
    /// Emit machine-readable JSON to stdout
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// 命令行工具支持的顶层子命令集合。
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print Rust core engine health and registered providers
    Ping,
    /// Scan installed macOS applications and Homebrew packages
    Scan {
        /// Optional maximum rows printed in table mode
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Inspect associated directories, caches, preferences, and containers for an application
    Inspect {
        /// Substring match on app name, bundle ID, or software ID
        query: String,
    },
    /// Scan global reclaimable caches, ShipIt/Brew caches, and orphan leftovers
    Space,
    /// Check outdated Homebrew Formulae and Casks
    BrewOutdated {
        /// Include auto-updating Casks (--greedy)
        #[arg(long)]
        greedy: bool,
    },
    /// Adopt (or force-upgrade) an independent macOS app via Homebrew Cask (Route A)
    AdoptCask(AdoptCaskArgs),
    /// Verify whether a path passes the OhMyMac removal safety guard
    CheckSafety {
        /// Absolute path to evaluate
        path: PathBuf,
    },
    /// Deep Cleanup scanning & configuration commands
    Cleanup {
        #[command(subcommand)]
        action: CleanupCommand,
    },
    /// My Clutter scan (Downloads classification, 4-policy duplicates, Large&Old, AI clutter)
    Clutter(ClutterArgs),
    /// View persisted activity history and cumulative space reclaimed statistics
    History(HistoryArgs),
    /// Manage cross-module global ignore list rules
    Ignore {
        #[command(subcommand)]
        action: IgnoreCommand,
    },
    /// Run 5-in-1 Smart Care health check, reclaimable summary, and recommendations
    SmartCare(SmartCareArgs),
    /// Performance maintenance routines (list tasks/volumes or run routines)
    Perf {
        #[command(subcommand)]
        action: PerfCommand,
    },
    /// Inspect macOS app extensions, system/audio plugins, and browser extensions
    Extensions {
        #[command(subcommand)]
        action: ExtensionsCommand,
    },
    /// Inventory global Login Items, LaunchAgents, LaunchDaemons, and orphaned helpers
    LaunchItems,
    /// Sample top running heavy CPU/memory processes with system protection indicators
    Processes {
        /// Maximum process rows printed in table mode
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Analyze directory disk usage with hardlink deduplication and Top-N level breakdown
    SpaceLens(SpaceLensArgs),
    /// Irreversibly overwrite and unlink sensitive or uchg-locked files (dry-run by default; requires --force)
    Shred(ShredArgs),
    /// Pre-scan similar images via perceptual hashing (dHash + pHash) and time-window bucketing
    SimilarImages(SimilarImagesArgs),
    /// Sample live hardware and system telemetry (disk, RAM, CPU, network, battery, external devices)
    Metrics(MetricsArgs),
    /// Scan and clean browser privacy traces, system recent items, Wi-Fi history, and Cookie whitelist
    Privacy {
        #[command(subcommand)]
        action: PrivacyCommand,
    },
    /// Scan macOS files for malware, check protection status, and verify signed rule updates
    Protect {
        #[command(subcommand)]
        action: ProtectCommand,
    },
    /// Manage the 0700 malware quarantine vault and persisted whitelist
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCommand,
    },
    /// Analyze local iCloud Drive and FileProvider cloud storage without triggering cloud downloads
    Cloud {
        #[command(subcommand)]
        action: CloudCommand,
    },
    /// Universal IMAPS email cleanup presets, header-only local analysis, and RFC 8058 unsubscribe validation
    Mail {
        #[command(subcommand)]
        action: MailCommand,
    },
    /// Chromium Browser Care Native Messaging host, manifest setup, telemetry status, and tab cleanup actions
    BrowserCare {
        #[command(subcommand)]
        action: BrowserCareCommand,
    },
    /// Background health alerts, Trash .app leftover offers, and read-only scheduled tasks
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },
}

/// Homebrew Cask 接管或覆写子命令的参数集合。
#[derive(Debug, Args)]
pub struct AdoptCaskArgs {
    /// Homebrew Cask token (e.g. blender, stats)
    pub token: String,
    /// Optional custom Applications directory (defaults to /Applications)
    #[arg(long)]
    pub appdir: Option<PathBuf>,
    /// Overwrite an outdated local `.app` via `--force` instead of non-destructive `--adopt`
    #[arg(long)]
    pub force: bool,
    /// Skip interactive confirmation prompt for `--force` overwrite
    #[arg(long)]
    pub yes: bool,
}

/// 深度清理子命令集合。
#[derive(Debug, Subcommand)]
pub enum CleanupCommand {
    /// Run a read-only deep cleanup scan (never deletes anything automatically)
    Scan(CleanupScanArgs),
    /// Show persisted Deep Cleanup configuration
    Config,
    /// Add a path or Docker/Ollama resource ID to the permanent ignore list
    Ignore { path_or_id: String },
}

/// 深度清理只读扫描子命令的参数集合。
#[derive(Debug, Args)]
pub struct CleanupScanArgs {
    /// Override stale project inactivity threshold in days
    #[arg(long)]
    pub stale_days: Option<u32>,
    /// Filter to one or more category IDs (e.g. stale_project_artifacts, duplicate_files, docker_slimming)
    #[arg(long = "category")]
    pub categories: Vec<String>,
    /// Additional scan directory for duplicates / installers / large files
    #[arg(long = "dir")]
    pub scan_dirs: Vec<String>,
    /// Additional project root for stale project scanning
    #[arg(long = "project-root")]
    pub project_roots: Vec<String>,
    /// Maximum items printed in table mode
    #[arg(long, default_value_t = 40)]
    pub limit: usize,
}

/// 操作历史查询子命令的参数集合。
#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Maximum number of activity records to return
    #[arg(long, default_value_t = 50)]
    pub limit: u32,
    /// Filter records by module ID (e.g. cleanup, applications, smart_care)
    #[arg(long)]
    pub module: Option<String>,
    /// Show aggregated cumulative summary instead of individual events
    #[arg(long)]
    pub summary: bool,
}

/// 全局忽略清单管理子命令集合。
#[derive(Debug, Subcommand)]
pub enum IgnoreCommand {
    /// List persisted ignore rules
    List {
        /// Optional scope filter (global, cleanup, applications, clutter, protection, performance)
        #[arg(long)]
        scope: Option<String>,
    },
    /// Add a path or identifier to the global ignore list
    Add(IgnoreAddArgs),
    /// Remove an ignore rule by its ID
    Remove {
        /// Unique rule ID (e.g. ign:...)
        id: String,
    },
}

/// 新增全局忽略规则子命令的参数集合。
#[derive(Debug, Args)]
pub struct IgnoreAddArgs {
    /// Path prefix or exact resource identifier to ignore
    pub target: String,
    /// Target scope (global, cleanup, applications, clutter, protection, performance)
    #[arg(long, default_value = "global")]
    pub scope: String,
    /// Optional match kind override (path_prefix or exact_id)
    #[arg(long)]
    pub match_kind: Option<String>,
    /// Optional note describing why the rule was added
    #[arg(long)]
    pub note: Option<String>,
}

/// 智能养护五合一扫描子命令的可选覆盖参数集合。
#[derive(Debug, Args)]
pub struct SmartCareArgs {
    /// Enable deeper inactivity thresholds for this Smart Care run
    #[arg(long)]
    pub deep: bool,
    /// Skip system & developer junk cleanup scanning for this run
    #[arg(long)]
    pub skip_cleanup: bool,
    /// Skip software & package update checks for this run
    #[arg(long)]
    pub skip_updates: bool,
    /// Skip duplicates, installers, large files, and stale project scanning for this run
    #[arg(long)]
    pub skip_clutter: bool,
}

/// 性能维护子命令集合。
#[derive(Debug, Subcommand)]
pub enum PerfCommand {
    /// List all 8 maintenance routines, selectable Spotlight volumes, and live RAM summary
    List,
    /// Execute one or more maintenance routines by task ID
    Run(PerfRunArgs),
}

/// 性能维护任务运行子命令参数集合。
#[derive(Debug, Args)]
pub struct PerfRunArgs {
    /// One or more maintenance task IDs (e.g. periodic_maintenance, verify_startup_disk)
    #[arg(required = true)]
    pub task_ids: Vec<String>,
    /// Optional target volume path for Spotlight reindexing (e.g. / or /Volumes/Data)
    #[arg(long)]
    pub volume: Option<String>,
}

/// 系统扩展与插件管理子命令集合。
#[derive(Debug, Subcommand)]
pub enum ExtensionsCommand {
    /// List installed macOS app extensions, system plugins, audio plugins, and browser extensions
    List(ExtensionsListArgs),
}

/// 扩展清单查询子命令的参数集合。
#[derive(Debug, Args)]
pub struct ExtensionsListArgs {
    /// Filter results to a single extension category (e.g. app_extension_and_widget, browser_extension, audio_plugin)
    #[arg(long)]
    pub category: Option<String>,
}

/// 空间透镜目录占用分析子命令的参数集合。
#[derive(Debug, Args)]
pub struct SpaceLensArgs {
    /// Absolute directory path to analyze (defaults to current user HOME directory)
    pub path: Option<PathBuf>,
    /// Maximum directory tree depth to expand in output
    #[arg(long, default_value_t = 1)]
    pub depth: usize,
    /// Maximum top nodes returned per directory level
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

/// 个人杂乱文件整理扫描子命令的参数集合。
#[derive(Debug, Args)]
pub struct ClutterArgs {
    /// Optional target directory or mounted external volume to scan (repeatable)
    #[arg(long = "path")]
    pub paths: Vec<PathBuf>,
    /// Duplicate primary-copy retention policy: newest, oldest, shortest, or documents
    #[arg(long, default_value = "newest")]
    pub policy: String,
    /// Minimum size in MB for Large & Old files (default: 100 MB)
    #[arg(long, default_value_t = 100)]
    pub min_mb: u64,
    /// Minimum inactivity days for Large & Old files (default: 0 = all ages)
    #[arg(long, default_value_t = 0)]
    pub min_days: u32,
    /// Maximum rows printed per section in table mode
    #[arg(long, default_value_t = 40)]
    pub limit: usize,
}

/// 敏感文件粉碎子命令的参数集合。
#[derive(Debug, Args)]
pub struct ShredArgs {
    /// Absolute file or directory paths to inspect or irreversibly shred
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Number of overwrite passes before truncation and unlink (1 or 3)
    #[arg(long, default_value_t = 1)]
    pub passes: u8,
    /// Explicitly execute irreversible overwrite and unlink (omit for safe dry-run)
    #[arg(long)]
    pub force: bool,
}

/// 相似图片第一阶段预扫描子命令的参数集合。
#[derive(Debug, Args)]
pub struct SimilarImagesArgs {
    /// Optional absolute directory path to scan (defaults to user Pictures/Downloads/Desktop/Documents)
    pub path: Option<PathBuf>,
    /// Maximum perceptual hash Hamming distance for Stage 1 bucketing (default: 12)
    #[arg(long, default_value_t = 12)]
    pub max_distance: u32,
    /// Shooting-time window in hours (0 disables the time-window filter, default: 24)
    #[arg(long, default_value_t = 24)]
    pub window_hours: u64,
    /// Maximum candidate buckets printed in table mode
    #[arg(long, default_value_t = 30)]
    pub limit: usize,
}

/// 实时硬件与系统监控指标采集及网络测速子命令的参数集合。
#[derive(Debug, Args)]
pub struct MetricsArgs {
    /// Sampling mode: background (low-overhead) or active (live sensors and Top-5 processes)
    #[arg(long, default_value = "active")]
    pub mode: String,
    /// Run an on-demand macOS networkQuality speed test instead of telemetry snapshot
    #[arg(long)]
    pub speed_test: bool,
}

/// 隐私痕迹清理与 Cookie 白名单管理子命令集合。
#[derive(Debug, Subcommand)]
pub enum PrivacyCommand {
    /// Scan browser privacy traces, system recent items (.sfl3), and preferred Wi-Fi history
    Scan,
    /// Clean selected privacy finding IDs (supports --dry-run and protects running browsers & whitelisted cookies)
    Clean(PrivacyCleanArgs),
    /// Manage persisted Cookie whitelist domains protected from cleanup
    Whitelist {
        #[command(subcommand)]
        action: PrivacyWhitelistCommand,
    },
}

/// 隐私痕迹清理子命令参数集合。
#[derive(Debug, Args)]
pub struct PrivacyCleanArgs {
    /// One or more privacy finding IDs returned by `omm privacy scan` (repeatable or comma-separated)
    #[arg(long = "ids", alias = "id", value_delimiter = ',', required = true)]
    pub ids: Vec<String>,
    /// Preview cleanup impact without modifying files, SQLite databases, or Wi-Fi settings
    #[arg(long)]
    pub dry_run: bool,
}

/// 持久化 Cookie 站点白名单子命令集合。
#[derive(Debug, Subcommand)]
pub enum PrivacyWhitelistCommand {
    /// List all persisted Cookie whitelist domains
    List,
    /// Add a normalized domain to the persisted Cookie whitelist
    Add {
        /// Domain name to protect (e.g. github.com, google.com)
        domain: String,
    },
    /// Remove a domain from the persisted Cookie whitelist
    Remove {
        /// Domain name to remove from protection
        domain: String,
    },
}

/// 云盘存储只读元数据扫描与第三方云盘直连分析子命令集合。
#[derive(Debug, Subcommand)]
pub enum CloudCommand {
    /// Read-only metadata scan of iCloud Drive and ~/Library/CloudStorage/* (zero hydration)
    Scan(CloudScanArgs),
    /// List official OAuth 2.0 PKCE provider descriptors, scopes, and redirect URIs (zero secrets)
    OauthProviders,
    /// Analyze a local JSON fixture or provider export for remote cloud large, stale, duplicate, and trash items
    AnalyzeRemote(CloudAnalyzeRemoteArgs),
}

/// 第三方云盘本地 JSON 导出分析子命令参数集合。
#[derive(Debug, Args)]
pub struct CloudAnalyzeRemoteArgs {
    /// Target remote cloud provider: google-drive, onedrive, or dropbox
    #[arg(long)]
    pub provider: String,
    /// Path to a local JSON fixture or provider API export file (symlinks rejected)
    #[arg(long)]
    pub input: PathBuf,
    /// Minimum size in MB for large remote files (default: 100)
    #[arg(long, default_value_t = 100)]
    pub min_size_mb: u64,
    /// Minimum inactivity age in days for stale remote files (default: 180)
    #[arg(long, default_value_t = 180)]
    pub min_age_days: u32,
}

/// 云盘只读元数据扫描子命令参数集合。
#[derive(Debug, Args)]
pub struct CloudScanArgs {
    /// Filter to a single provider (icloud_drive, google_drive, onedrive, dropbox, box, other)
    #[arg(long)]
    pub provider: Option<String>,
    /// Minimum size threshold in MB (default: 0)
    #[arg(long, default_value_t = 0)]
    pub min_size_mb: u64,
    /// Minimum inactivity threshold in days (default: 0)
    #[arg(long, default_value_t = 0)]
    pub min_age_days: u32,
    /// Only list locally downloaded files (exclude cloud-only dataless placeholders from items)
    #[arg(long)]
    pub downloaded_only: bool,
    /// Maximum items returned and printed in table mode
    #[arg(long, default_value_t = 50)]
    pub limit: u32,
}

/// 浏览器管家（Browser Care）Native Messaging 宿主、清单管理与标签治理子命令集合。
#[derive(Debug, Subcommand)]
pub enum BrowserCareCommand {
    /// Run the Chromium Native Messaging 4-byte LE framed stdio bridge loop
    Host(BrowserCareHostArgs),
    /// Show connected browser tab telemetry and Native Messaging Host registration status
    Status(BrowserCareStatusArgs),
    /// Install Native Messaging Host manifest for Chrome, Arc, Edge, and/or Brave
    InstallHost(BrowserCareInstallArgs),
    /// Uninstall Native Messaging Host manifest for selected Chromium browsers
    UninstallHost(BrowserCareUninstallArgs),
    /// Dispatch a live tab governance action (close-duplicates, discard-inactive, close-domain)
    Action(BrowserCareActionArgs),
}

/// Native Messaging 常驻宿主子命令参数集合。
#[derive(Debug, Args)]
pub struct BrowserCareHostArgs {
    /// Optional default Chromium browser to bind socket for immediately (chrome, arc, edge, brave)
    #[arg(long)]
    pub browser: Option<String>,
    /// Optional override for private 0700 bridge directory
    #[arg(long)]
    pub bridge_dir: Option<PathBuf>,
}

/// 浏览器管家状态查询子命令参数集合。
#[derive(Debug, Args)]
pub struct BrowserCareStatusArgs {
    /// Optional override for private 0700 bridge directory
    #[arg(long)]
    pub bridge_dir: Option<PathBuf>,
    /// Optional override for browser Application Support directory
    #[arg(long)]
    pub app_support_dir: Option<PathBuf>,
}

/// Native Messaging Host 清单安装子命令参数集合。
#[derive(Debug, Args)]
pub struct BrowserCareInstallArgs {
    /// Exact 32-character lowercase [a-p] Chromium extension ID
    #[arg(long)]
    pub extension_id: String,
    /// Target browser(s): chrome, arc, edge, brave, or all (repeatable or comma-separated)
    #[arg(long, value_delimiter = ',', default_value = "all")]
    pub browser: Vec<String>,
    /// Optional explicit absolute path to the non-symlink omm host executable
    #[arg(long)]
    pub host_path: Option<PathBuf>,
    /// Optional override for browser Application Support directory
    #[arg(long)]
    pub app_support_dir: Option<PathBuf>,
}

/// Native Messaging Host 清单卸载子命令参数集合。
#[derive(Debug, Args)]
pub struct BrowserCareUninstallArgs {
    /// Target browser(s): chrome, arc, edge, brave, or all (repeatable or comma-separated)
    #[arg(long, value_delimiter = ',', default_value = "all")]
    pub browser: Vec<String>,
    /// Optional override for browser Application Support directory
    #[arg(long)]
    pub app_support_dir: Option<PathBuf>,
}

/// 浏览器标签治理动作执行子命令参数集合。
#[derive(Debug, Args)]
pub struct BrowserCareActionArgs {
    /// Action opcode: close-duplicates, discard-inactive, or close-domain
    pub kind: String,
    /// Optional single target browser (chrome, arc, edge, brave); omit for all connected browsers
    #[arg(long)]
    pub browser: Option<String>,
    /// Minimum idle duration in minutes for discard-inactive (default: 30)
    #[arg(long, default_value_t = 30)]
    pub min_idle_minutes: u32,
    /// Normalized target domain required for close-domain (e.g. github.com)
    #[arg(long)]
    pub domain: Option<String>,
    /// Optional override for private 0700 bridge directory
    #[arg(long)]
    pub bridge_dir: Option<PathBuf>,
}
