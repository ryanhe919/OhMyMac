use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use omm_domain::{CleanupCategory, CleanupRiskLevel, InstallSource};
use omm_engine::OhMyMacEngine;

#[derive(Debug, Parser)]
#[command(
    name = "omm",
    version,
    about = "OhMyMac CLI — shares the same Rust core engine as the OhMyMac macOS app"
)]
struct Cli {
    /// Emit machine-readable JSON to stdout
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print Rust core engine health and registered providers
    Ping,
    /// Scan installed macOS applications and Homebrew packages
    Scan {
        /// Optional maximum rows printed in table mode
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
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
}

#[derive(Debug, Subcommand)]
enum CleanupCommand {
    /// Run a read-only deep cleanup scan (never deletes anything automatically)
    Scan {
        /// Override stale project inactivity threshold in days
        #[arg(long)]
        stale_days: Option<u32>,
        /// Filter to one or more category IDs (e.g. stale_project_artifacts, duplicate_files, docker_slimming)
        #[arg(long = "category")]
        categories: Vec<String>,
        /// Additional scan directory for duplicates / installers / large files
        #[arg(long = "dir")]
        scan_dirs: Vec<String>,
        /// Additional project root for stale project scanning
        #[arg(long = "project-root")]
        project_roots: Vec<String>,
        /// Maximum items printed in table mode
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    /// Show persisted Deep Cleanup configuration
    Config,
    /// Add a path or Docker/Ollama resource ID to the permanent ignore list
    Ignore { path_or_id: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let engine = OhMyMacEngine::new_default();

    match cli.command {
        Command::Ping => {
            let health = engine.health();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&health).expect("serialize health")
                );
            } else {
                println!("OhMyMac Core v{}", health.engine_version);
                println!("Target    : {}", health.rust_target);
                println!("Providers : {}", health.registered_providers.join(", "));
            }
            ExitCode::SUCCESS
        }
        Command::Scan { limit } => {
            let result = engine
                .scan_all(|event| {
                    if !cli.json {
                        eprintln!(
                            "[{}/{}] {} (discovered: {})",
                            event.completed_steps,
                            event.total_steps,
                            event.message,
                            event.discovered_count
                        );
                    }
                })
                .await;

            match result {
                Ok(items) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&items).expect("serialize items")
                        );
                    } else {
                        let app_count = items
                            .iter()
                            .filter(|i| {
                                matches!(i.source, InstallSource::AppBundle | InstallSource::AppStore)
                            })
                            .count();
                        let formula_count = items
                            .iter()
                            .filter(|i| i.source == InstallSource::HomebrewFormula)
                            .count();
                        let cask_count = items
                            .iter()
                            .filter(|i| i.source == InstallSource::HomebrewCask)
                            .count();

                        println!(
                            "\nSummary: {} total ({} apps, {} brew formulae, {} brew casks)",
                            items.len(),
                            app_count,
                            formula_count,
                            cask_count
                        );
                        println!("{:<32} {:<18} {:<16} {}", "NAME", "SOURCE", "VERSION", "PATH");
                        println!("{}", "-".repeat(96));
                        for item in items.iter().take(limit) {
                            println!(
                                "{:<32} {:<18} {:<16} {}",
                                truncate(&item.name, 30),
                                format!("{:?}", item.source),
                                item.version.as_deref().unwrap_or("-"),
                                item.install_path
                            );
                        }
                        if items.len() > limit {
                            println!(
                                "... and {} more (pass --limit or --json to view all)",
                                items.len() - limit
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::CheckSafety { path } => match engine.validate_removable_path(&path) {
            Ok(()) => {
                if cli.json {
                    println!(r#"{{"path":"{}","removable":true}}"#, path.display());
                } else {
                    println!("ALLOWED: {} passed safety checks", path.display());
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "path": path.display().to_string(),
                            "removable": false,
                            "reason": err.to_string(),
                        })
                    );
                } else {
                    eprintln!("BLOCKED: {err}");
                }
                ExitCode::from(2)
            }
        },
        Command::Cleanup { action } => handle_cleanup(&engine, action, cli.json).await,
    }
}

async fn handle_cleanup(engine: &OhMyMacEngine, action: CleanupCommand, json: bool) -> ExitCode {
    match action {
        CleanupCommand::Config => {
            let cfg = engine.cleanup_config();
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg).expect("serialize cleanup config")
            );
            ExitCode::SUCCESS
        }
        CleanupCommand::Ignore { path_or_id } => match engine.add_cleanup_ignored_path(path_or_id) {
            Ok(cfg) => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&cfg).expect("serialize"));
                } else {
                    println!(
                        "Updated ignore list ({} entries).",
                        cfg.ignored_paths.len()
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        CleanupCommand::Scan {
            stale_days,
            categories,
            scan_dirs,
            project_roots,
            limit,
        } => {
            let mut cfg = engine.cleanup_config();
            if let Some(days) = stale_days {
                cfg.stale_project_days = days;
            }
            if !scan_dirs.is_empty() {
                cfg.scan_directories = scan_dirs;
            }
            if !project_roots.is_empty() {
                cfg.project_roots = project_roots;
                cfg.auto_detect_project_roots = false;
            }
            if !categories.is_empty() {
                let mut parsed = Vec::new();
                for raw in &categories {
                    match parse_category(raw) {
                        Some(cat) => parsed.push(cat),
                        None => {
                            eprintln!("Unknown category '{raw}'. Valid IDs: {}", valid_category_ids());
                            return ExitCode::from(2);
                        }
                    }
                }
                cfg.enabled_categories = parsed;
            }

            let res = engine
                .scan_deep_cleanup(Some(cfg), |event| {
                    if !json {
                        eprintln!(
                            "[{}/{}] {} (items: {})",
                            event.completed_steps,
                            event.total_steps,
                            event.message,
                            event.discovered_count
                        );
                    }
                })
                .await;

            match res {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).expect("serialize report")
                        );
                    } else {
                        println!(
                            "\nDeep Cleanup Scan completed in {} ms — {} items found",
                            report.duration_ms,
                            report.items.len()
                        );
                        println!(
                            "Reclaimable total: {} (Safe recommended: {})",
                            format_bytes(report.total_reclaimable_bytes),
                            format_bytes(report.safe_reclaimable_bytes)
                        );
                        if let Some(ref rt) = report.docker_runtime {
                            println!("Docker runtime   : {rt} (connected)");
                        }
                        println!("\nCategory Breakdown:");
                        for summary in &report.category_summaries {
                            if summary.item_count == 0 && summary.status_note.is_none() {
                                continue;
                            }
                            let note = summary
                                .status_note
                                .as_deref()
                                .map(|n| format!(" [{n}]"))
                                .unwrap_or_default();
                            println!(
                                "  - {:<24} {:>4} items  {:>10}{note}",
                                summary.category.display_name(),
                                summary.item_count,
                                format_bytes(summary.reclaimable_bytes)
                            );
                        }
                        println!(
                            "\n{:<12} {:<10} {:<26} {:<30} {}",
                            "SIZE", "RISK", "CATEGORY", "TITLE", "TARGET"
                        );
                        println!("{}", "-".repeat(118));
                        for item in report.items.iter().take(limit) {
                            let risk_label = match item.risk {
                                CleanupRiskLevel::Safe => "SAFE",
                                CleanupRiskLevel::ReviewRequired => "REVIEW",
                                CleanupRiskLevel::Protected => "PROTECTED",
                            };
                            println!(
                                "{:<12} {:<10} {:<26} {:<30} {}",
                                format_bytes(item.size_bytes),
                                risk_label,
                                truncate(item.category.id(), 24),
                                truncate(&item.title, 28),
                                truncate(&item.target_path, 48)
                            );
                        }
                        if report.items.len() > limit {
                            println!(
                                "... and {} more (pass --limit or --json to view all)",
                                report.items.len() - limit
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn parse_category(raw: &str) -> Option<CleanupCategory> {
    let lower = raw.trim().to_lowercase();
    CleanupCategory::all()
        .into_iter()
        .find(|c| c.id() == lower)
}

fn valid_category_ids() -> String {
    CleanupCategory::all()
        .into_iter()
        .map(|c| c.id())
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}
