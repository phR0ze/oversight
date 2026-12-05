//! Pangolin: its event streaming webhook and its client connections.
//!
//! Both read Pangolin's own SQLite database read-only (see [`db`]): Pangolin's audit rows only carry
//! IDs, so names are looked up there, and client online state has no event at all. That database is
//! Pangolin's internal schema, so lookups degrade to IDs only if it changes.

pub mod clients;
pub mod db;
pub mod webhook;

#[cfg(test)]
pub(crate) mod testdb {
    //! A tiny stand-in for Pangolin's database with just the tables and columns the sources read.
    //! Use the SQLite column names (`PRAGMA table_info`), not Pangolin's Drizzle field names: its
    //! `user` table keys on `id`, which Drizzle calls `userId`.

    use std::path::Path;

    use rusqlite::Connection;

    pub fn create(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE resources (resourceId INTEGER PRIMARY KEY, name TEXT, fullDomain TEXT);
            CREATE TABLE siteResources (siteResourceId INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE "user" (id TEXT PRIMARY KEY, username TEXT);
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
