//! The `oversight` binary: runs the agent (`oversight agent`) and queries it (`events`, `show`).

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use oversight_client::{DEFAULT_SOCKET, LocalClient};
use oversight_core::AgentConfig;
use oversight_core::api::EventQuery;
use oversight_core::event::Severity;
use tokio_util::sync::CancellationToken;

mod output;
mod time;

#[derive(Parser)]
#[command(name = "oversight", version, about = "Fleet health and security monitoring")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the agent
    Agent {
        /// Config file (JSON)
        #[arg(long, short)]
        config: PathBuf,
    },

    /// List events, newest first
    Events(EventsArgs),

    /// Show one event in full, including the payload it was parsed from
    Show {
        /// Event ID, or a unique prefix of it (at least 4 characters)
        id: String,

        /// Print only the raw payload
        #[arg(long, conflicts_with = "json")]
        raw: bool,

        /// Print JSON instead of text
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        conn: Connection,
    },

    /// Work with the agent's config file
    #[command(subcommand)]
    Config(ConfigCommand),
}

#[derive(Args)]
struct Connection {
    /// The local agent's API socket
    #[arg(long, env = "OVERSIGHT_SOCKET", default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
}

#[derive(Args)]
struct EventsArgs {
    /// Only events since this long ago (`30m`, `24h`, `7d`) or this time (RFC 3339 or a date)
    #[arg(long, value_parser = time::parse_since)]
    since: Option<DateTime<Utc>>,

    /// Only events before this long ago or this time
    #[arg(long, value_parser = time::parse_since)]
    until: Option<DateTime<Utc>>,

    #[arg(long)]
    host: Option<String>,

    #[arg(long)]
    source: Option<String>,

    /// e.g. auth, network, security, service, backup, system, config
    #[arg(long)]
    category: Option<String>,

    /// e.g. access, connection, client.connect
    #[arg(long)]
    action: Option<String>,

    /// Only events at or above this severity: debug, info, notice, warn, crit
    #[arg(long, value_parser = parse_severity)]
    severity: Option<Severity>,

    /// Maximum number of events (at most 1000)
    #[arg(long, short = 'n', default_value_t = EventQuery::DEFAULT_LIMIT)]
    limit: u32,

    /// Print JSON (one event per line) instead of a table
    #[arg(long)]
    json: bool,

    #[command(flatten)]
    conn: Connection,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Check a config file, reporting every problem found (exit status 1 if any)
    Validate {
        /// Config file (JSON)
        file: PathBuf,
    },
    /// Print the config file's JSON schema
    Schema,
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    serde_json::from_value(serde_json::Value::String(s.to_ascii_lowercase()))
        .map_err(|_| "expected debug, info, notice, warn or crit".to_owned())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Command::Agent { config } => {
            init_logging();
            let text = std::fs::read_to_string(&config).with_context(|| format!("reading {}", config.display()))?;
            let config = AgentConfig::from_json(&text)?;
            let shutdown = CancellationToken::new();
            tokio::spawn(stop_on_signal(shutdown.clone()));
            oversight_agent::run(config, shutdown).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Events(args) => {
            let query = EventQuery {
                since: args.since,
                until: args.until,
                host: args.host,
                source: args.source,
                category: args.category,
                action: args.action,
                severity: args.severity,
                limit: Some(args.limit),
            };
            let events = LocalClient::new(&args.conn.socket).events(&query).await?;
            if args.json {
                for e in &events {
                    println!("{}", serde_json::to_string(e)?);
                }
            } else {
                print!("{}", output::events_table(&events));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Show { id, raw, json, conn } => {
            let detail = LocalClient::new(&conn.socket).event(&id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&detail)?);
            } else if raw {
                let raw = detail.raw.context("this event has no stored payload")?;
                println!("{}", output::pretty_body(&raw.body));
            } else {
                print!("{}", output::event_detail(&detail));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Config(ConfigCommand::Validate { file }) => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            match AgentConfig::from_json(&text) {
                Ok(_) => {
                    println!("{}: ok", file.display());
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("{}: {e}", file.display());
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::Config(ConfigCommand::Schema) => {
            println!("{}", serde_json::to_string_pretty(&oversight_core::config::json_schema())?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Log to stderr (the journal under systemd); `RUST_LOG` overrides the default `info`
fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // The journal adds its own timestamps
    let under_systemd = std::env::var_os("INVOCATION_ID").is_some();
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if under_systemd { builder.without_time().init() } else { builder.init() }
}

/// Cancel `shutdown` on SIGINT or SIGTERM
async fn stop_on_signal(shutdown: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
    shutdown.cancel();
}
