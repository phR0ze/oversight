//! Pangolin: its event streaming webhook and its client connections.
//!
//! Both read Pangolin's own SQLite database read-only: Pangolin's audit rows only carry IDs, so
//! names are looked up there, and client online state has no event at all. That database is
//! Pangolin's internal schema, so lookups degrade to IDs only if it changes.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension};

pub mod clients;
pub mod webhook;

/// Opens Pangolin's database read-only. Pangolin runs it in WAL mode, where even a read-only
/// reader needs the `-shm` file, so the agent needs write access to the database's directory.
pub(crate) fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// Names for the IDs in Pangolin's rows
pub trait Names {
    /// A public resource's name and full domain
    fn resource(&self, id: i64) -> Option<(String, Option<String>)>;
    /// A private (site) resource's name
    fn site_resource(&self, id: i64) -> Option<String>;
    fn client(&self, id: i64) -> Option<String>;
    fn user(&self, id: &str) -> Option<String>;
}

/// No database: every lookup misses, so events carry IDs only
pub struct NoNames;

impl Names for NoNames {
    fn resource(&self, _: i64) -> Option<(String, Option<String>)> {
        None
    }
    fn site_resource(&self, _: i64) -> Option<String> {
        None
    }
    fn client(&self, _: i64) -> Option<String> {
        None
    }
    fn user(&self, _: &str) -> Option<String> {
        None
    }
}

/// Lookups in Pangolin's database. A failed query is logged and treated as a miss.
pub struct DbNames(pub Connection);

impl DbNames {
    fn one<T, P: rusqlite::Params>(
        &self,
        sql: &str,
        params: P,
        f: impl FnOnce(&rusqlite::Row) -> rusqlite::Result<T>,
    ) -> Option<T> {
        match self.0.query_row(sql, params, f).optional() {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Pangolin name lookup failed: {e}");
                None
            }
        }
    }
}

impl Names for DbNames {
    fn resource(&self, id: i64) -> Option<(String, Option<String>)> {
        self.one("SELECT name, fullDomain FROM resources WHERE resourceId = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
    }
    fn site_resource(&self, id: i64) -> Option<String> {
        self.one("SELECT name FROM siteResources WHERE siteResourceId = ?1", [id], |r| r.get(0))
    }
    fn client(&self, id: i64) -> Option<String> {
        self.one("SELECT name FROM clients WHERE clientId = ?1", [id], |r| r.get(0))
    }
    fn user(&self, id: &str) -> Option<String> {
        self.one(r#"SELECT username FROM "user" WHERE userId = ?1"#, [id], |r| r.get(0))
    }
}

#[cfg(test)]
pub(crate) mod testdb {
    //! A tiny stand-in for Pangolin's database with just the tables and columns the sources read

    use std::path::Path;

    use rusqlite::Connection;

    pub fn create(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE resources (resourceId INTEGER PRIMARY KEY, name TEXT, fullDomain TEXT);
            CREATE TABLE siteResources (siteResourceId INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE "user" (userId TEXT PRIMARY KEY, username TEXT);
            CREATE TABLE clients (clientId INTEGER PRIMARY KEY, name TEXT, userId TEXT, online INTEGER);
            INSERT INTO resources VALUES (7, 'Cloud', 'cloud.example.com');
            INSERT INTO siteResources VALUES (3, 'NAS share');
            INSERT INTO "user" VALUES ('u1x9k2p8q7', 'alice');
            INSERT INTO clients VALUES (11, 'alice-laptop', 'u1x9k2p8q7', 0);
            INSERT INTO clients VALUES (12, 'backup-runner', NULL, 0);
            "#,
        )
        .unwrap();
        conn
    }
}
