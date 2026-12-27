//! Pangolin: its audit logs, status changes, client connections and sign-ins, all polled from
//! Pangolin's own SQLite database read-only (see [`db`]), and its event streaming webhook, which
//! `logs` replaces.
//! How Pangolin behaves and how its rows become events is in this integration's `README.md`.
//!
//! That database is Pangolin's internal schema: names degrade to IDs only if it changes, and a
//! table that can't be read is reported and retried.

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use oversight_integration::{Helper, Integration, SourceType};

pub mod audit;
pub mod clients;
pub mod config;
pub mod db;
pub mod logs;
pub mod sessions;
pub mod status;
pub mod webhook;

/// The integration, for `oversight-registry`
pub struct Pangolin;

impl Integration for Pangolin {
    fn name(&self) -> &'static str {
        "pangolin"
    }

    fn source_types(&self) -> &'static [SourceType] {
        &config::SOURCE_TYPES
    }

    fn helpers(&self) -> &'static [Helper] {
        &HELPERS
    }
}

static HELPERS: [Helper; 1] = [Helper {
    name: "pangolin-db",
    about: "Answer the agent's lookups in Pangolin's database, so the agent needs no access to it",
    run: pangolin_db,
}];

/// `oversight helper pangolin-db`
#[derive(Parser)]
#[command(name = "pangolin-db", about = "Answer the agent's lookups in Pangolin's database")]
struct DbArgs {
    /// Pangolin's SQLite database, opened read-only
    #[arg(long)]
    db: PathBuf,

    /// Socket to create and listen on. Without it, standard input must be a listening socket, as
    /// systemd passes with `StandardInput=socket`.
    #[arg(long)]
    socket: Option<PathBuf>,
}

fn pangolin_db(args: Vec<OsString>) -> anyhow::Result<()> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let args = DbArgs::parse_from(std::iter::once(OsString::from("pangolin-db")).chain(args));
    let listener = match &args.socket {
        Some(path) => {
            let listener = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            listener
        }
        None => UnixListener::from(std::io::stdin().as_fd().try_clone_to_owned()?),
    };
    db::serve(listener, &args.db, db::MIN_UPTIME).context("serving Pangolin database lookups")?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod testdb {
    //! A tiny stand-in for Pangolin's database, from `tests/fixtures/pangolin-schema.sql`, which
    //! `just run` and the VM test use too

    use std::path::Path;

    use rusqlite::Connection;

    const SCHEMA: &str = include_str!("../tests/fixtures/pangolin-schema.sql");

    pub fn create(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn
    }
}
