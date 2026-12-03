//! The database schema and its migrations. The version is kept in `PRAGMA user_version`.

use std::path::Path;

use rusqlite::Connection;

use crate::writer::{Rollups, fts_text, insert_fts};
use crate::{Result, StoreError, parse_event};

/// Schema version this code writes and reads
pub const SCHEMA_VERSION: i64 = 2;

/// Payloads and checkpoints: unchanged since version 1
const BASE: &str = "
CREATE TABLE raw (
    id           TEXT PRIMARY KEY,
    recv         INTEGER NOT NULL,
    source       TEXT NOT NULL,
    content_type TEXT NOT NULL,
    body         BLOB NOT NULL      -- zstd compressed
) WITHOUT ROWID;

CREATE TABLE checkpoints (
    source  TEXT PRIMARY KEY,
    value   TEXT NOT NULL,
    updated INTEGER NOT NULL
) WITHOUT ROWID;
";

const EVENTS: &str = "
CREATE TABLE events (
    id          TEXT PRIMARY KEY,   -- UUIDv7, lowercase hyphenated: sorts by time
    seq         INTEGER NOT NULL,   -- commit order, assigned by the writer, never reused
    ts          INTEGER NOT NULL,   -- when it happened, Unix milliseconds
    recv        INTEGER NOT NULL,   -- when it was received, Unix milliseconds
    host        TEXT NOT NULL,
    source      TEXT NOT NULL,
    category    TEXT NOT NULL,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    severity    INTEGER NOT NULL,   -- 0 debug .. 4 crit
    fingerprint TEXT UNIQUE,
    raw_id      TEXT,
    data        TEXT NOT NULL,      -- the complete event as JSON
    -- Frequently filtered fields of the JSON, indexed below
    origin_ip   TEXT AS (data ->> '$.origin.ip'),
    actor       TEXT AS (coalesce(data ->> '$.actor.name', data ->> '$.actor.id')),
    target      TEXT AS (coalesce(data ->> '$.target.name', data ->> '$.target.id'))
) WITHOUT ROWID;
CREATE UNIQUE INDEX events_seq ON events (seq);
CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_host_ts ON events (host, ts);
CREATE INDEX events_category_action_ts ON events (category, action, ts);
CREATE INDEX events_origin_ip_ts ON events (origin_ip, ts);
CREATE INDEX events_actor_ts ON events (actor, ts);
CREATE INDEX events_target_ts ON events (target, ts);
";

/// Everything added in version 2 next to the new `events` table
const DERIVED: &str = "
CREATE INDEX raw_recv ON raw (recv);

-- The last sequence number handed out, kept here so it survives retention deleting every event
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO meta (key, value) VALUES ('seq', 0);

-- Event counts per bucket, updated with every insert. Also counts things kept only as counters,
-- e.g. Pangolin's allowed requests.
CREATE TABLE rollup_1m (
    bucket   INTEGER NOT NULL,      -- start, Unix seconds, UTC
    host     TEXT NOT NULL,
    source   TEXT NOT NULL,
    category TEXT NOT NULL,
    action   TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    severity INTEGER NOT NULL,
    n        INTEGER NOT NULL,
    PRIMARY KEY (bucket, host, source, category, action, outcome, severity)
) WITHOUT ROWID;
CREATE TABLE rollup_1h (
    bucket   INTEGER NOT NULL,
    host     TEXT NOT NULL,
    source   TEXT NOT NULL,
    category TEXT NOT NULL,
    action   TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    severity INTEGER NOT NULL,
    n        INTEGER NOT NULL,
    PRIMARY KEY (bucket, host, source, category, action, outcome, severity)
) WITHOUT ROWID;

-- Full-text search: substring matching on a text built from each event, keyed by `seq`.
-- Contentless, so the text isn't stored twice.
CREATE VIRTUAL TABLE events_fts USING fts5 (text, tokenize = 'trigram', content = '', contentless_delete = 1);
";

/// Version 1, kept to test the migration from it
#[cfg(test)]
pub const V1: &str = "
CREATE TABLE events (
    id          TEXT PRIMARY KEY,
    ts          INTEGER NOT NULL,
    recv        INTEGER NOT NULL,
    host        TEXT NOT NULL,
    source      TEXT NOT NULL,
    category    TEXT NOT NULL,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    severity    INTEGER NOT NULL,
    fingerprint TEXT UNIQUE,
    raw_id      TEXT,
    data        TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_host_ts ON events (host, ts);
CREATE INDEX events_category_action_ts ON events (category, action, ts);
";

/// Bring the database at `path` to [`SCHEMA_VERSION`], creating it if empty
pub fn migrate(conn: &mut Connection, path: &Path) -> Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    match version {
        0 => {
            conn.execute_batch(&format!(
                "BEGIN; {BASE} {EVENTS} {DERIVED} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))?;
            Ok(())
        }
        1 => {
            tracing::info!("migrating {} from schema version 1 to {SCHEMA_VERSION}", path.display());
            from_v1(conn)?;
            // Switching auto_vacuum on for an existing database takes a VACUUM
            conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            conn.execute_batch("VACUUM")?;
            Ok(())
        }
        SCHEMA_VERSION => Ok(()),
        found => Err(StoreError::SchemaVersion { path: path.to_path_buf(), found }),
    }
}

/// Version 1 to 2: give events a sequence number (in ID order) and the generated columns, add the
/// rollups and the search index, and fill both from the stored events. One transaction.
fn from_v1(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(&format!(
        "DROP INDEX events_ts;
         DROP INDEX events_host_ts;
         DROP INDEX events_category_action_ts;
         ALTER TABLE events RENAME TO events_v1;
         {EVENTS}
         {DERIVED}
         INSERT INTO events (id, seq, ts, recv, host, source, category, action, outcome, severity, fingerprint, raw_id, data)
             SELECT id, row_number() OVER (ORDER BY id), ts, recv, host, source, category, action, outcome, severity,
                    fingerprint, raw_id, data
             FROM events_v1;
         DROP TABLE events_v1;
         UPDATE meta SET value = (SELECT coalesce(max(seq), 0) FROM events) WHERE key = 'seq';"
    ))?;

    let mut rollups = Rollups::default();
    {
        let mut rows = tx.prepare("SELECT seq, data FROM events ORDER BY seq")?;
        let mut fts = tx.prepare_cached(crate::writer::INSERT_FTS)?;
        let mut rows = rows.query([])?;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let event = parse_event(&row.get::<_, String>(1)?)?;
            rollups.add_event(&event);
            insert_fts(&mut fts, seq, &fts_text(&event))?;
        }
    }
    rollups.flush(&tx)?;
    tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
    tx.commit()?;
    Ok(())
}
