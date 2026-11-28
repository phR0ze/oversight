//! The `oversight` binary. It will run the agent (`oversight agent`) and query it (`events`,
//! `show`, `stats`, ...); for now it only handles its config.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand};
use oversight_core::AgentConfig;

#[derive(Parser)]
#[command(name = "oversight", version, about = "Fleet health and security monitoring")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Work with the agent's config file
    #[command(subcommand)]
    Config(ConfigCommand),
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

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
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
