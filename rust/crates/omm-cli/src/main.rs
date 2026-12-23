use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use omm_domain::InstallSource;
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
