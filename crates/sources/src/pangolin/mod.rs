//! Pangolin: its audit logs, status changes and client connections, all polled from Pangolin's own
//! SQLite database read-only (see [`db`]), and its event streaming webhook, which `logs` replaces.
//!
//! That database is Pangolin's internal schema: names degrade to IDs only if it changes, and a
//! table that can't be read is reported and retried.

pub mod audit;
pub mod clients;
pub mod db;
pub mod logs;
pub mod status;
pub mod webhook;

#[cfg(test)]
pub(crate) mod testdb {
    //! A tiny stand-in for Pangolin's database, from `tests/fixtures/pangolin-schema.sql`, which
    //! `just run` and the VM test use too

    use std::path::Path;

    use rusqlite::Connection;

    const SCHEMA: &str = include_str!("../../tests/fixtures/pangolin-schema.sql");

    pub fn create(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn
    }
}
