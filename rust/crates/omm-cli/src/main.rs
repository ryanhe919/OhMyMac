//! OhMyMac 命令行工具入口，复用核心引擎执行软件资产管理与深度清理子命令。

mod args;
mod args_daemon;
mod args_mail;
mod args_protect;
#[cfg(test)]
mod cli_core_tests;
#[cfg(test)]
mod cli_daemon_protect_tests;
#[cfg(test)]
mod cli_formatters_tests;
#[cfg(test)]
mod cli_modules_tests;
#[cfg(test)]
mod cli_protect_formatters_tests;
mod commands_browser_care;
mod commands_cleanup;
mod commands_cloud;
mod commands_clutter;
mod commands_daemon;
mod commands_extensions;
mod commands_launch_items;
mod commands_mail;
mod commands_metrics;
mod commands_perf;
mod commands_privacy;
mod commands_protect;
mod commands_protect_realtime;
mod commands_remote_cloud;
mod commands_shredder;
mod commands_similar_images;
mod commands_smart_care;
mod commands_software;
mod commands_space_lens;
mod commands_storage;
mod output;

use std::process::ExitCode;

use clap::Parser;
use omm_engine::OhMyMacEngine;

use crate::args::{BrowserCareHostArgs, Cli, Command};
use crate::commands_browser_care::{run_browser_care, run_host};
use crate::commands_cleanup::run_cleanup;
use crate::commands_cloud::run_cloud;
use crate::commands_clutter::run_clutter;
use crate::commands_daemon::run_daemon;
use crate::commands_extensions::run_extensions;
use crate::commands_launch_items::{run_launch_items, run_processes};
use crate::commands_mail::run_mail;
use crate::commands_metrics::run_metrics;
use crate::commands_perf::run_perf;
use crate::commands_privacy::run_privacy;
use crate::commands_protect::{run_protect, run_quarantine};
use crate::commands_shredder::run_shred;
use crate::commands_similar_images::run_similar_images;
use crate::commands_smart_care::run_smart_care;
use crate::commands_software::{
    run_adopt_cask, run_brew_outdated, run_check_safety, run_inspect, run_ping, run_scan, run_space,
};
use crate::commands_space_lens::run_space_lens;
use crate::commands_storage::{run_history, run_ignore};

/// 初始化命令行工具的日志输出环境。
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
}

/// 根据解析后的命令行参数路由至对应子命令处理器。
async fn dispatch_command(engine: &OhMyMacEngine, cli: Cli) -> ExitCode {
    match cli.command {
        Command::Ping => run_ping(engine, cli.json),
        Command::Scan { limit } => run_scan(engine, limit, cli.json).await,
        Command::Inspect { query } => run_inspect(engine, query, cli.json).await,
        Command::Space => run_space(engine, cli.json).await,
        Command::BrewOutdated { greedy } => run_brew_outdated(engine, greedy, cli.json).await,
        Command::AdoptCask(args) => run_adopt_cask(engine, args).await,
        Command::CheckSafety { path } => run_check_safety(engine, &path, cli.json),
        Command::Cleanup { action } => run_cleanup(engine, action, cli.json).await,
        Command::Clutter(args) => run_clutter(engine, args, cli.json).await,
        Command::History(args) => run_history(engine, args, cli.json),
        Command::Ignore { action } => run_ignore(engine, action, cli.json),
        Command::SmartCare(args) => run_smart_care(engine, args, cli.json).await,
        Command::Perf { action } => run_perf(engine, action, cli.json).await,
        Command::Extensions { action } => run_extensions(engine, action, cli.json).await,
        Command::LaunchItems => run_launch_items(engine, cli.json).await,
        Command::Processes { limit } => run_processes(engine, limit, cli.json).await,
        Command::SpaceLens(args) => run_space_lens(engine, args, cli.json).await,
        Command::Shred(args) => run_shred(engine, args, cli.json).await,
        Command::SimilarImages(args) => run_similar_images(engine, args, cli.json).await,
        Command::Metrics(args) => run_metrics(engine, args, cli.json).await,
        Command::Privacy { action } => run_privacy(engine, action, cli.json).await,
        Command::Protect { action } => run_protect(engine, action, cli.json).await,
        Command::Quarantine { action } => run_quarantine(engine, action, cli.json),
        Command::Cloud { action } => run_cloud(engine, action, cli.json).await,
        Command::Mail { action } => run_mail(engine, action, cli.json).await,
        Command::BrowserCare { action } => run_browser_care(engine, action, cli.json).await,
        Command::Daemon { action } => run_daemon(engine, action, cli.json).await,
    }
}

/// 判断命令行参数是否为合法的 Chromium Native Messaging 扩展来源标识（`chrome-extension://<32-char a-p>/`）。
fn is_valid_chrome_extension_origin(arg: &str) -> bool {
    let Some(id_part) = arg
        .strip_prefix("chrome-extension://")
        .and_then(|rest| rest.strip_suffix('/'))
    else {
        return false;
    };
    omm_engine::validate_chromium_extension_id(id_part).is_ok()
}

/// 命令行工具异步主入口，完成参数解析、Chromium Native Messaging 宿主直启识别与子命令执行。
#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    if std::env::args()
        .skip(1)
        .any(|arg| is_valid_chrome_extension_origin(&arg))
    {
        return run_host(BrowserCareHostArgs {
            browser: None,
            bridge_dir: None,
        })
        .await;
    }
    let cli = Cli::parse();
    let engine = OhMyMacEngine::new_default();
    dispatch_command(&engine, cli).await
}
