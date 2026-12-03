//! The `oversight` binary: runs the agent (`oversight agent`) and queries it (`status`, `events`,
//! `show`, `stats`, `checks`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use oversight_client::{ClientError, DEFAULT_SOCKET, LocalClient};
use oversight_core::AgentConfig;
use oversight_core::api::{Bucket, CheckStatus, Dimension, EventFilter, EventQuery, StatsQuery, StreamQuery};
use oversight_core::event::{Event, Outcome, Severity};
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

    /// Overview: checks, the last day's events by severity and recent warnings
    Status {
        #[command(flatten)]
        out: Output,
    },

    /// List events, newest first, or follow new ones as they arrive
    Events(EventsArgs),

    /// Show one event in full, including the payload it was parsed from
    Show {
        /// Event ID, or a unique prefix of it (at least 4 characters)
        id: String,

        /// Print only the raw payload
        #[arg(long, conflicts_with = "json")]
        raw: bool,

        #[command(flatten)]
        out: Output,
    },

    /// Event counts over time, grouped and bucketed
    Stats(StatsArgs),

    /// The current state of every check
    Checks {
        /// Only checks that aren't ok
        #[arg(long)]
        failing: bool,

        #[command(flatten)]
        out: Output,
    },

    /// Work with the agent's config file
    #[command(subcommand)]
    Config(ConfigCommand),
}

/// Where to connect and how to print
#[derive(Args)]
struct Output {
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,

    /// The local agent's API socket
    #[arg(long, env = "OVERSIGHT_SOCKET", default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
}

impl Output {
    fn client(&self) -> LocalClient {
        LocalClient::new(&self.socket)
    }
}

/// Filters shared by `events` and `stats`
#[derive(Args)]
struct Filters {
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

    /// e.g. access, connection, client.connect, request.denied
    #[arg(long)]
    action: Option<String>,

    /// success, failure or unknown
    #[arg(long, value_parser = parse_outcome)]
    outcome: Option<Outcome>,

    /// Only events at or above this severity: debug, info, notice, warn, crit
    #[arg(long, value_parser = parse_severity)]
    severity: Option<Severity>,
}

impl Filters {
    fn filter(self) -> EventFilter {
        EventFilter {
            since: self.since,
            until: self.until,
            host: self.host,
            source: self.source,
            category: self.category,
            action: self.action,
            outcome: self.outcome,
            severity: self.severity,
            ..Default::default()
        }
    }
}

#[derive(Args)]
struct EventsArgs {
    #[command(flatten)]
    filters: Filters,

    /// Only events from this origin IP
    #[arg(long)]
    ip: Option<String>,

    /// Only events by this actor (name, or ID if it has no name)
    #[arg(long)]
    actor: Option<String>,

    /// Only events on this target (name, or ID if it has no name)
    #[arg(long)]
    target: Option<String>,

    /// Search for text anywhere in the event: every word (3 characters or more) must appear
    #[arg(long, short)]
    query: Option<String>,

    /// Continue a listing where the previous page ended (the cursor it printed)
    #[arg(long, conflicts_with = "follow")]
    page: Option<String>,

    /// Keep printing new events as they arrive (after the latest few)
    #[arg(long, short, conflicts_with_all = ["until", "query"])]
    follow: bool,

    /// Maximum number of events (at most 1000; default 50, or 10 with --follow)
    #[arg(long, short = 'n')]
    limit: Option<u32>,

    #[command(flatten)]
    out: Output,
}

#[derive(Args)]
struct StatsArgs {
    #[command(flatten)]
    filters: Filters,

    /// Group by these, comma-separated: host, source, category, action, outcome, severity
    #[arg(long, value_parser = parse_group_by)]
    by: Option<GroupBy>,

    /// Bucket width: 1m, 5m, 15m, 1h, 6h or 1d (default: picked from the time range)
    #[arg(long)]
    bucket: Option<Bucket>,

    #[command(flatten)]
    out: Output,
}

#[derive(Clone)]
struct GroupBy(Vec<Dimension>);

fn parse_group_by(s: &str) -> Result<GroupBy, String> {
    Dimension::parse_list(s).map(GroupBy)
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

fn parse_outcome(s: &str) -> Result<Outcome, String> {
    serde_json::from_value(serde_json::Value::String(s.to_ascii_lowercase()))
        .map_err(|_| "expected success, failure or unknown".to_owned())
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
        }
        Command::Status { out } => {
            let status = out.client().status().await?;
            if out.json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print!("{}", output::status(&status));
            }
        }
        Command::Events(args) if args.follow => follow(args).await?,
        Command::Events(args) => {
            let query = EventQuery {
                filter: EventFilter { ip: args.ip, actor: args.actor, target: args.target, ..args.filters.filter() },
                q: args.query,
                cursor: args.page,
                limit: Some(args.limit.unwrap_or(EventQuery::DEFAULT_LIMIT)),
            };
            let page = args.out.client().events(&query).await?;
            if args.out.json {
                print_json_lines(&page.events)?;
            } else {
                print!("{}", output::events_table(&page.events));
            }
            if let Some(cursor) = page.next_cursor {
                eprintln!("more events: add --page {cursor}");
            }
        }
        Command::Show { id, raw, out } => {
            let detail = out.client().event(&id).await?;
            if out.json {
                println!("{}", serde_json::to_string_pretty(&detail)?);
            } else if raw {
                let raw = detail.raw.context("this event has no stored payload")?;
                println!("{}", output::pretty_body(&raw.body));
            } else {
                print!("{}", output::event_detail(&detail));
            }
        }
        Command::Stats(args) => {
            let group_by = args.by.map(|b| b.0).unwrap_or_default();
            let mut filter = args.filters.filter();
            filter.since = filter.since.or_else(|| Some(Utc::now() - chrono::Duration::hours(24)));
            let query = StatsQuery {
                filter,
                group_by: Some(group_by.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(",")),
                bucket: args.bucket,
            };
            let stats = args.out.client().stats(&query).await?;
            if args.out.json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                print!("{}", output::stats(&stats));
            }
        }
        Command::Checks { failing, out } => {
            let mut hosts = out.client().checks().await?;
            if failing {
                for host in &mut hosts {
                    host.checks.retain(|c| c.status != CheckStatus::Ok);
                }
            }
            if out.json {
                println!("{}", serde_json::to_string_pretty(&hosts)?);
            } else {
                print!("{}", output::checks(&hosts));
            }
        }
        Command::Config(ConfigCommand::Validate { file }) => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            return Ok(match AgentConfig::from_json(&text) {
                Ok(_) => {
                    println!("{}: ok", file.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}: {e}", file.display());
                    ExitCode::FAILURE
                }
            });
        }
        Command::Config(ConfigCommand::Schema) => {
            println!("{}", serde_json::to_string_pretty(&oversight_core::config::json_schema())?);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `events -f`: the latest few events, oldest first, then new ones as they're committed. Reconnects
/// after the agent restarts, resuming after the last event seen, so nothing is skipped.
async fn follow(args: EventsArgs) -> anyhow::Result<()> {
    const MAX_RETRY: Duration = Duration::from_secs(30);
    let client = args.out.client();
    let filter = EventFilter { ip: args.ip, actor: args.actor, target: args.target, ..args.filters.filter() };
    let print = |e: &Event| -> anyhow::Result<()> {
        if args.out.json {
            println!("{}", serde_json::to_string(e)?);
        } else {
            println!("{}", output::event_line(e));
        }
        Ok(())
    };

    let query = EventQuery { filter: filter.clone(), limit: Some(args.limit.unwrap_or(10)), ..Default::default() };
    let page = client.events(&query).await?;
    for e in page.events.iter().rev() {
        print(e)?;
    }

    let mut after = page.head_seq;
    let mut retry = Duration::from_secs(1);
    loop {
        match client.stream(&StreamQuery { filter: filter.clone(), after: Some(after) }).await {
            Ok(mut stream) => {
                retry = Duration::from_secs(1);
                while let Some(next) = stream.next().await {
                    match next {
                        Ok(e) => {
                            after = e.seq;
                            print(&e.event)?;
                        }
                        Err(e) => {
                            eprintln!("stream interrupted: {e}");
                            break;
                        }
                    }
                }
                eprintln!("lost the connection to the agent, reconnecting");
            }
            Err(e @ ClientError::Rejected(_)) => return Err(e.into()),
            Err(e) => eprintln!("{e}; retrying in {}s", retry.as_secs()),
        }
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(MAX_RETRY);
    }
}

fn print_json_lines(events: &[Event]) -> anyhow::Result<()> {
    for e in events {
        println!("{}", serde_json::to_string(e)?);
    }
    Ok(())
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
