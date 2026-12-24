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
    AdoptCask {
        /// Homebrew Cask token (e.g. blender, stats)
        token: String,
        /// Optional custom Applications directory (defaults to /Applications)
        #[arg(long)]
        appdir: Option<PathBuf>,
        /// Overwrite an outdated local `.app` via `--force` instead of non-destructive `--adopt`
        #[arg(long)]
        force: bool,
        /// Skip interactive confirmation prompt for `--force` overwrite
        #[arg(long)]
        yes: bool,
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
                        let independent = items
                            .iter()
                            .filter(|i| i.source == InstallSource::AppBundle)
                            .count();
                        let mas = items
                            .iter()
                            .filter(|i| i.source == InstallSource::AppStore)
                            .count();
                        let sys = items
                            .iter()
                            .filter(|i| i.source == InstallSource::System)
                            .count();
                        let formula = items
                            .iter()
                            .filter(|i| i.source == InstallSource::HomebrewFormula)
                            .count();
                        let formula_req = items
                            .iter()
                            .filter(|i| {
                                i.source == InstallSource::HomebrewFormula
                                    && i.installed_on_request == Some(true)
                            })
                            .count();
                        let cask = items
                            .iter()
                            .filter(|i| i.source == InstallSource::HomebrewCask)
                            .count();

                        println!(
                            "\nSummary: {} total (independent: {}, App Store: {}, System: {}, Brew Cask: {}, Formula: {} [{} explicit])",
                            items.len(),
                            independent,
                            mas,
                            sys,
                            cask,
                            formula,
                            formula_req
                        );
                        println!(
                            "{:<28} {:<16} {:<14} {:<10} PATH",
                            "NAME", "SOURCE", "VERSION", "SIZE"
                        );
                        println!("{}", "-".repeat(104));
                        for item in items.iter().take(limit) {
                            println!(
                                "{:<28} {:<16} {:<14} {:<10} {}",
                                truncate(&item.name, 26),
                                format!("{:?}", item.source),
                                truncate(item.version.as_deref().unwrap_or("-"), 12),
                                format_bytes(item.disk_bytes.unwrap_or(0)),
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
        Command::Inspect { query } => {
            let Ok(items) = engine.scan_all(|_| {}).await else {
                eprintln!("Error: failed to scan installed software");
                return ExitCode::FAILURE;
            };
            let q = query.to_ascii_lowercase();
            let Some(target) = items.into_iter().find(|i| {
                i.id.to_ascii_lowercase() == q
                    || i.name.to_ascii_lowercase().contains(&q)
                    || i.bundle_id
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&q))
            }) else {
                eprintln!("No software matched '{query}'");
                return ExitCode::from(2);
            };

            match engine.inspect_app_storage(&target.id).await {
                Ok(breakdown) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&breakdown).expect("serialize breakdown")
                        );
                    } else {
                        println!(
                            "{} ({:?}, v{})",
                            target.name,
                            target.source,
                            target.version.as_deref().unwrap_or("-")
                        );
                        println!(
                            "Binary: {} | Caches: {} | UserData: {} | Other: {} | Restricted skipped: {}",
                            format_bytes(breakdown.binary_bytes),
                            format_bytes(breakdown.cache_bytes),
                            format_bytes(breakdown.user_data_bytes),
                            format_bytes(breakdown.other_bytes),
                            breakdown.restricted_dir_count
                        );
                        for art in &breakdown.artifacts {
                            println!(
                                "  [{:?}/{:?}] {:<10} {} ({})",
                                art.confidence,
                                art.category,
                                format_bytes(art.size_bytes.unwrap_or(0)),
                                art.path,
                                art.reason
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
        Command::Space => match engine.scan_global_space().await {
            Ok(report) => {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).expect("serialize space report")
                    );
                } else {
                    println!(
                        "Reclaimable Summary: App Caches {} ({} apps) | Quick Clean (ShipIt/Brew) {} ({} items) | Orphan Leftovers {} ({} groups) | Restricted skipped: {}",
                        format_bytes(report.total_cache_bytes),
                        report.app_cache_summaries.len(),
                        format_bytes(report.total_quick_clean_bytes),
                        report.quick_clean_items.len(),
                        format_bytes(report.total_orphan_bytes),
                        report.orphan_groups.len(),
                        report.restricted_dir_count
                    );
                    println!("\nTop App Caches:");
                    for s in report.app_cache_summaries.iter().take(10) {
                        println!(
                            "  {:<26} {:<10} ({} items · {})",
                            truncate(&s.app_name, 24),
                            format_bytes(s.cache_bytes),
                            s.artifact_count,
                            s.categories_summary
                        );
                    }
                    println!("\nQuick Clean (ShipIt / Homebrew Cache):");
                    for q in report.quick_clean_items.iter().take(10) {
                        println!(
                            "  {:<34} {:<10} {}",
                            truncate(&q.display_name, 32),
                            format_bytes(q.size_bytes.unwrap_or(0)),
                            q.path
                        );
                    }
                    println!("\nOrphan Leftovers:");
                    for g in report.orphan_groups.iter().take(10) {
                        println!(
                            "  [{:?}] {:<24} {:<10} ({} items)",
                            g.confidence,
                            truncate(&g.inferred_name, 22),
                            format_bytes(g.total_bytes),
                            g.artifacts.len()
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::BrewOutdated { greedy } => {
            let _ = engine.scan_all(|_| {}).await;
            match engine.check_brew_outdated(greedy).await {
                Ok(entries) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&entries).expect("serialize outdated")
                        );
                    } else {
                        println!("Found {} outdated Homebrew entries:", entries.len());
                        for e in &entries {
                            let kind = if e.is_cask {
                                "Cask"
                            } else if e.installed_on_request {
                                "Formula (explicit)"
                            } else {
                                "Formula (dep)"
                            };
                            println!(
                                "  {:<26} {:<20} {} -> {}",
                                e.token,
                                kind,
                                e.installed_versions.join(","),
                                e.current_version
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
        Command::AdoptCask {
            token,
            appdir,
            force,
            yes,
        } => {
            if force && !yes {
                eprint!(
                    "高危操作确认：将执行 `brew install --cask --force {token}` 覆盖现有 .app 本体，确认继续？[y/N] "
                );
                let mut answer = String::new();
                if std::io::stdin().read_line(&mut answer).is_err()
                    || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                {
                    eprintln!("已取消。");
                    return ExitCode::SUCCESS;
                }
            }
            let op_id = format!("cli-adopt-{token}");
            match engine
                .run_brew_adopt_cask_with_askpass(
                    op_id,
                    token,
                    appdir,
                    force,
                    |evt| {
                        if evt.stream == "stderr" {
                            eprintln!("{}", evt.line);
                        } else {
                            println!("{}", evt.line);
                        }
                    },
                    None,
                )
                .await
            {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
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
        CleanupCommand::Ignore { path_or_id } => {
            match engine.add_cleanup_ignored_path(path_or_id) {
                Ok(cfg) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&cfg).expect("serialize"));
                    } else {
                        println!("Updated ignore list ({} entries).", cfg.ignored_paths.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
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
                            eprintln!(
                                "Unknown category '{raw}'. Valid IDs: {}",
                                valid_category_ids()
                            );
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
                            "\n{:<12} {:<10} {:<26} {:<30} TARGET",
                            "SIZE", "RISK", "CATEGORY", "TITLE"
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
    CleanupCategory::all().into_iter().find(|c| c.id() == lower)
}

fn valid_category_ids() -> String {
    CleanupCategory::all()
        .into_iter()
        .map(|c| c.id())
        .collect::<Vec<_>>()
        .join(", ")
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

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
