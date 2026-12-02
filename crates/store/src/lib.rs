//! Event storage: SQLite in WAL mode with a single writer thread. See "Storage" in
//! `docs/design.md`.
//!
//! - **One writer.** All writes go through a dedicated thread that takes every request queued at
//!   that moment and commits them in one transaction (group commit), then answers each request.
//!   A caller's `write` only returns once its data is durable, which is what lets a webhook
//!   acknowledge a delivery safely.
//! - **Atomic batches.** A [`WriteBatch`] holds a raw payload, the events parsed from it and the
//!   source's new checkpoint, so a source never records progress without the events behind it.
//! - **Deduplication.** An event whose fingerprint is already stored is skipped.
//! - **Readers** open their own read-only connections, so queries never wait for the writer.
//!
//! Rollups, monthly files and retention come in milestone M2.

use std::path::{Path, PathBuf};
use std::thread;

use chrono::{DateTime, Utc};
use oversight_core::api::{EventDetail, EventQuery, RawPayload};
use oversight_core::event::{Event, RawRef, Severity};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, params_from_iter, types::Value};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Schema version stored in `PRAGMA user_version`
const SCHEMA_VERSION: i64 = 1;

/// Most write requests committed in one transaction
const MAX_GROUP: usize = 256;

/// zstd level for raw payloads: fast, still a large saving on JSON
const ZSTD_LEVEL: i32 = 3;

const SCHEMA: &str = "
CREATE TABLE events (
    id          TEXT PRIMARY KEY,   -- UUIDv7, lowercase hyphenated: sorts by time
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
    data        TEXT NOT NULL       -- the complete event as JSON
) WITHOUT ROWID;
CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_host_ts ON events (host, ts);
CREATE INDEX events_category_action_ts ON events (category, action, ts);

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

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("stored event is unreadable: {0}")]
    Corrupt(String),

    #[error("database {path} has schema version {found}, this agent supports {SCHEMA_VERSION}")]
    SchemaVersion { path: PathBuf, found: i64 },

    #[error("the store's writer has stopped")]
    WriterGone,

    #[error("background task failed: {0}")]
    Task(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// A payload as received, to be stored alongside the events parsed from it
#[derive(Debug, Clone)]
pub struct NewRaw {
    pub id: RawRef,
    pub recv: DateTime<Utc>,
    pub source: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl NewRaw {
    pub fn new(source: impl Into<String>, content_type: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            id: RawRef(Uuid::now_v7()),
            recv: Utc::now(),
            source: source.into(),
            content_type: content_type.into(),
            body,
        }
    }
}

/// Everything one source wants committed together
#[derive(Debug, Clone, Default)]
pub struct WriteBatch {
    /// Stored only if at least one of `events` is new
    pub raw: Option<NewRaw>,
    pub events: Vec<Event>,
    /// `(source id, value)`: the source's position after these events
    pub checkpoint: Option<(String, String)>,
}

/// What a write did
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteResult {
    pub inserted: usize,
    /// Events skipped because their fingerprint was already stored
    pub duplicates: usize,
}

/// Result of looking an event up by ID or ID prefix
#[derive(Debug, Clone, PartialEq)]
pub enum Lookup {
    Found(Box<EventDetail>),
    NotFound,
    /// The prefix matches more than one event
    Ambiguous,
}

struct WriteJob {
    batch: WriteBatch,
    reply: oneshot::Sender<Result<WriteResult>>,
}

/// Handle to an open store. Cheap to clone; the writer thread stops when every clone is dropped.
#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    writer: mpsc::Sender<WriteJob>,
}

impl Store {
    /// Open (creating if needed) the database at `path` and start its writer thread
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // FULL: a commit survives power loss, not just a crash, since webhooks are acknowledged
        // after it and never resent
        conn.pragma_update(None, "synchronous", "FULL")?;
        migrate(&conn, &path)?;

        let (tx, rx) = mpsc::channel(1024);
        thread::Builder::new()
            .name("store-writer".into())
            .spawn(move || writer(conn, rx))
            .map_err(|e| StoreError::Task(e.to_string()))?;
        Ok(Self { path, writer: tx })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Commit a batch, returning once it is durable
    pub async fn write(&self, batch: WriteBatch) -> Result<WriteResult> {
        let (reply, rx) = oneshot::channel();
        self.writer.send(WriteJob { batch, reply }).await.map_err(|_| StoreError::WriterGone)?;
        rx.await.map_err(|_| StoreError::WriterGone)?
    }

    /// A source's last committed checkpoint
    pub async fn checkpoint(&self, source: &str) -> Result<Option<String>> {
        let source = source.to_owned();
        self.read(move |conn| {
            Ok(conn.query_row("SELECT value FROM checkpoints WHERE source = ?1", [source], |r| r.get(0)).optional()?)
        })
        .await
    }

    /// Events matching `query`, newest first
    pub async fn events(&self, query: EventQuery) -> Result<Vec<Event>> {
        self.read(move |conn| query_events(conn, &query)).await
    }

    /// One event by full ID or unique ID prefix, with its raw payload
    pub async fn event(&self, id: &str) -> Result<Lookup> {
        let id = id.trim().to_ascii_lowercase();
        self.read(move |conn| lookup_event(conn, &id)).await
    }

    async fn read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI,
            )?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            f(&conn)
        })
        .await
        .map_err(|e| StoreError::Task(e.to_string()))?
    }
}

fn migrate(conn: &Connection, path: &Path) -> Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    match version {
        0 => {
            conn.execute_batch(&format!("BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"))?;
            Ok(())
        }
        SCHEMA_VERSION => Ok(()),
        found => Err(StoreError::SchemaVersion { path: path.to_path_buf(), found }),
    }
}

/// The writer thread: group commit of everything queued, until every [`Store`] is dropped
fn writer(mut conn: Connection, mut rx: mpsc::Receiver<WriteJob>) {
    while let Some(first) = rx.blocking_recv() {
        let mut jobs = vec![first];
        while jobs.len() < MAX_GROUP {
            match rx.try_recv() {
                Ok(job) => jobs.push(job),
                Err(_) => break,
            }
        }

        let outcome = commit(&mut conn, &jobs);
        match outcome {
            Ok(results) => {
                for (job, result) in jobs.into_iter().zip(results) {
                    let _ = job.reply.send(Ok(result));
                }
            }
            Err(e) => {
                tracing::error!("store commit failed: {e}");
                let msg = e.to_string();
                for job in jobs {
                    let _ = job.reply.send(Err(StoreError::Task(msg.clone())));
                }
            }
        }
    }
    tracing::debug!("store writer stopped");
}

fn commit(conn: &mut Connection, jobs: &[WriteJob]) -> Result<Vec<WriteResult>> {
    let tx = conn.transaction()?;
    let mut results = Vec::with_capacity(jobs.len());
    {
        let mut insert_event = tx.prepare_cached(
            "INSERT OR IGNORE INTO events
             (id, ts, recv, host, source, category, action, outcome, severity, fingerprint, raw_id, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        let mut insert_raw = tx.prepare_cached(
            "INSERT OR IGNORE INTO raw (id, recv, source, content_type, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut upsert_checkpoint = tx.prepare_cached(
            "INSERT INTO checkpoints (source, value, updated) VALUES (?1, ?2, ?3)
             ON CONFLICT (source) DO UPDATE SET value = excluded.value, updated = excluded.updated",
        )?;

        for job in jobs {
            let mut result = WriteResult::default();
            for event in &job.batch.events {
                let data = serde_json::to_string(event).map_err(|e| StoreError::Corrupt(e.to_string()))?;
                let changed = insert_event.execute(params![
                    event.id.to_string(),
                    event.ts.timestamp_millis(),
                    event.recv.timestamp_millis(),
                    event.host,
                    event.source,
                    event.category.as_str(),
                    event.action,
                    outcome_str(event),
                    severity_level(event.severity),
                    event.fingerprint,
                    event.raw_ref.map(|r| r.0.to_string()),
                    data,
                ])?;
                if changed == 1 {
                    result.inserted += 1;
                } else {
                    result.duplicates += 1;
                }
            }
            if let Some(raw) = &job.batch.raw
                && result.inserted > 0
            {
                let body = zstd::encode_all(raw.body.as_slice(), ZSTD_LEVEL)
                    .map_err(|e| StoreError::Task(format!("compressing raw payload: {e}")))?;
                insert_raw.execute(params![
                    raw.id.0.to_string(),
                    raw.recv.timestamp_millis(),
                    raw.source,
                    raw.content_type,
                    body
                ])?;
            }
            if let Some((source, value)) = &job.batch.checkpoint {
                upsert_checkpoint.execute(params![source, value, Utc::now().timestamp_millis()])?;
            }
            results.push(result);
        }
    }
    tx.commit()?;
    Ok(results)
}

fn outcome_str(event: &Event) -> &'static str {
    match event.outcome {
        oversight_core::event::Outcome::Success => "success",
        oversight_core::event::Outcome::Failure => "failure",
        oversight_core::event::Outcome::Unknown => "unknown",
    }
}

fn severity_level(s: Severity) -> i64 {
    match s {
        Severity::Debug => 0,
        Severity::Info => 1,
        Severity::Notice => 2,
        Severity::Warn => 3,
        Severity::Crit => 4,
    }
}

fn query_events(conn: &Connection, q: &EventQuery) -> Result<Vec<Event>> {
    let mut sql = String::from("SELECT data FROM events WHERE 1 = 1");
    let mut args: Vec<Value> = Vec::new();
    let mut filter = |clause: &str, value: Value| {
        args.push(value);
        sql.push_str(&format!(" AND {clause} ?{}", args.len()));
    };
    if let Some(t) = q.since {
        filter("ts >=", Value::Integer(t.timestamp_millis()));
    }
    if let Some(t) = q.until {
        filter("ts <", Value::Integer(t.timestamp_millis()));
    }
    if let Some(v) = &q.host {
        filter("host =", Value::Text(v.clone()));
    }
    if let Some(v) = &q.source {
        filter("source =", Value::Text(v.clone()));
    }
    if let Some(v) = &q.category {
        filter("category =", Value::Text(v.clone()));
    }
    if let Some(v) = &q.action {
        filter("action =", Value::Text(v.clone()));
    }
    if let Some(s) = q.severity {
        filter("severity >=", Value::Integer(severity_level(s)));
    }
    args.push(Value::Integer(q.effective_limit().into()));
    sql.push_str(&format!(" ORDER BY ts DESC, id DESC LIMIT ?{}", args.len()));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| r.get::<_, String>(0))?;
    rows.map(|row| parse_event(&row?)).collect()
}

fn lookup_event(conn: &Connection, id: &str) -> Result<Lookup> {
    if id.is_empty() {
        return Ok(Lookup::NotFound);
    }
    // IDs only contain hex digits and '-', all below '~', so this range is exactly the prefix
    let mut stmt = conn.prepare("SELECT data FROM events WHERE id >= ?1 AND id < ?2 ORDER BY id LIMIT 2")?;
    let found: Vec<String> =
        stmt.query_map(params![id, format!("{id}~")], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    let data = match found.as_slice() {
        [] => return Ok(Lookup::NotFound),
        [one] => one,
        _ => return Ok(Lookup::Ambiguous),
    };
    let event = parse_event(data)?;
    let raw = match event.raw_ref {
        Some(r) => load_raw(conn, r)?,
        None => None,
    };
    Ok(Lookup::Found(Box::new(EventDetail { event, raw })))
}

fn load_raw(conn: &Connection, id: RawRef) -> Result<Option<RawPayload>> {
    let row = conn
        .query_row("SELECT recv, source, content_type, body FROM raw WHERE id = ?1", [id.0.to_string()], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Vec<u8>>(3)?))
        })
        .optional()?;
    let Some((recv, source, content_type, body)) = row else { return Ok(None) };
    let body = zstd::decode_all(body.as_slice()).map_err(|e| StoreError::Corrupt(format!("raw payload: {e}")))?;
    Ok(Some(RawPayload {
        id,
        recv: DateTime::from_timestamp_millis(recv).unwrap_or_default(),
        source,
        content_type,
        body: String::from_utf8_lossy(&body).into_owned(),
    }))
}

fn parse_event(data: &str) -> Result<Event> {
    serde_json::from_str(data).map_err(|e| StoreError::Corrupt(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oversight_core::event::Category;

    fn event(action: &str, fingerprint: Option<&str>) -> Event {
        let mut e = Event::new("vps-a", "test", Category::Auth, action);
        e.fingerprint = fingerprint.map(str::to_owned);
        e
    }

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("events.db")).unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn writes_and_reads_back_newest_first() {
        let (_dir, store) = open();
        let mut older = event("login", None);
        older.ts -= chrono::Duration::minutes(5);
        let newer = event("logout", None);
        let r = store.write(WriteBatch { events: vec![older.clone(), newer.clone()], ..Default::default() }).await;
        assert_eq!(r.unwrap(), WriteResult { inserted: 2, duplicates: 0 });

        let got = store.events(EventQuery::default()).await.unwrap();
        assert_eq!(got, vec![newer, older]);
    }

    #[tokio::test]
    async fn skips_duplicate_fingerprints() {
        let (_dir, store) = open();
        let a = event("access", Some("vps-a/pangolin/access/1"));
        let b = event("access", Some("vps-a/pangolin/access/1"));
        store.write(WriteBatch { events: vec![a], ..Default::default() }).await.unwrap();
        let r = store.write(WriteBatch { events: vec![b], ..Default::default() }).await.unwrap();
        assert_eq!(r, WriteResult { inserted: 0, duplicates: 1 });
        assert_eq!(store.events(EventQuery::default()).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn filters() {
        let (_dir, store) = open();
        let mut warn = event("access", None);
        warn.severity = Severity::Warn;
        let mut other_host = event("access", None);
        other_host.host = "homelab".into();
        let info = event("login", None);
        store.write(WriteBatch { events: vec![warn, other_host, info], ..Default::default() }).await.unwrap();

        let q = |q: EventQuery| {
            let store = store.clone();
            async move { store.events(q).await.unwrap().len() }
        };
        assert_eq!(q(EventQuery { severity: Some(Severity::Warn), ..Default::default() }).await, 1);
        assert_eq!(q(EventQuery { host: Some("homelab".into()), ..Default::default() }).await, 1);
        assert_eq!(q(EventQuery { action: Some("access".into()), ..Default::default() }).await, 2);
        assert_eq!(q(EventQuery { category: Some("auth".into()), ..Default::default() }).await, 3);
        assert_eq!(q(EventQuery { limit: Some(2), ..Default::default() }).await, 2);
        let future = Utc::now() + chrono::Duration::hours(1);
        assert_eq!(q(EventQuery { since: Some(future), ..Default::default() }).await, 0);
    }

    #[tokio::test]
    async fn raw_payload_is_stored_only_with_new_events() {
        let (_dir, store) = open();
        let raw = NewRaw::new("pangolin", "application/json", br#"[{"event":"access"}]"#.to_vec());
        let mut e = event("access", Some("fp-1"));
        e.raw_ref = Some(raw.id);
        store
            .write(WriteBatch { raw: Some(raw.clone()), events: vec![e.clone()], ..Default::default() })
            .await
            .unwrap();

        let Lookup::Found(detail) = store.event(&e.id.to_string()).await.unwrap() else { panic!("not found") };
        let got = detail.raw.expect("raw stored");
        assert_eq!(got.body, r#"[{"event":"access"}]"#);
        assert_eq!(got.id, raw.id);

        // A redelivery of the same payload: all duplicates, so its raw copy isn't kept
        let again = NewRaw::new("pangolin", "application/json", b"again".to_vec());
        let mut dup = event("access", Some("fp-1"));
        dup.raw_ref = Some(again.id);
        store.write(WriteBatch { raw: Some(again.clone()), events: vec![dup], ..Default::default() }).await.unwrap();
        let count: i64 =
            Connection::open(store.path()).unwrap().query_row("SELECT count(*) FROM raw", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn lookup_by_prefix() {
        let (_dir, store) = open();
        let e = event("login", None);
        store.write(WriteBatch { events: vec![e.clone()], ..Default::default() }).await.unwrap();
        let id = e.id.to_string();
        assert!(matches!(store.event(&id[..13].to_uppercase()).await.unwrap(), Lookup::Found(_)));
        assert_eq!(store.event("ffffffff").await.unwrap(), Lookup::NotFound);
        assert_eq!(store.event("").await.unwrap(), Lookup::NotFound);

        // Two events created back to back share their leading (timestamp) digits
        let e2 = event("login", None);
        store.write(WriteBatch { events: vec![e2], ..Default::default() }).await.unwrap();
        assert_eq!(store.event(&id[..4]).await.unwrap(), Lookup::Ambiguous);
    }

    #[tokio::test]
    async fn checkpoints_commit_with_events() {
        let (_dir, store) = open();
        assert_eq!(store.checkpoint("src").await.unwrap(), None);
        let batch = WriteBatch {
            events: vec![event("x", None)],
            checkpoint: Some(("src".into(), "42".into())),
            ..Default::default()
        };
        store.write(batch).await.unwrap();
        assert_eq!(store.checkpoint("src").await.unwrap().as_deref(), Some("42"));
        store.write(WriteBatch { checkpoint: Some(("src".into(), "43".into())), ..Default::default() }).await.unwrap();
        assert_eq!(store.checkpoint("src").await.unwrap().as_deref(), Some("43"));
    }

    #[tokio::test]
    async fn concurrent_writers_are_grouped_safely() {
        let (_dir, store) = open();
        let mut tasks = Vec::new();
        for i in 0..50 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store.write(WriteBatch { events: vec![event(&format!("a{i}"), None)], ..Default::default() }).await
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap().inserted, 1);
        }
        assert_eq!(store.events(EventQuery { limit: Some(100), ..Default::default() }).await.unwrap().len(), 50);
    }

    #[test]
    fn reopening_keeps_data_and_rejects_newer_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.db");
        drop(Store::open(&path).unwrap());
        drop(Store::open(&path).unwrap());
        Connection::open(&path).unwrap().pragma_update(None, "user_version", 99).unwrap();
        assert!(matches!(Store::open(&path), Err(StoreError::SchemaVersion { found: 99, .. })));
    }
}
