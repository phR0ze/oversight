//! Event storage: SQLite in WAL mode with a single writer thread. See "Storage" in
//! `docs/design.md`.
//!
//! - **One writer.** All writes go through a dedicated thread that takes every request queued at
//!   that moment and commits them in one transaction (group commit), then answers each request.
//!   A caller's `write` only returns once its data is durable, which is what lets a source move
//!   its checkpoint past what it read, or a receiver acknowledge a delivery, safely.
//! - **Atomic batches.** A [`WriteBatch`] holds a raw payload, the events parsed from it, counters
//!   and the source's new checkpoint, so a source never records progress without the data behind
//!   it.
//! - **Deduplication.** An event whose fingerprint is already stored is skipped.
//! - **Sequence numbers.** Each new event gets the next `seq`, in commit order. Live subscribers
//!   receive events in that order, and `seq` is where a reconnecting stream resumes.
//! - **Rollups.** Per-minute and per-hour counts, updated in the same transaction as the events.
//! - **Full-text search** through a trigram FTS5 index.
//! - **Readers** open their own read-only connections, so queries never wait for the writer.
//! - **Retention** deletes in chunks through the writer, see [`Store::prune`], and
//!   [`Store::trim`] keeps the database under a size limit.
//! - **Private files.** The database and its WAL are only accessible to their owner.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use chrono::{DateTime, Utc};
use oversight_core::api::{EventDetail, EventFilter, EventPage, EventQuery, Stats, StatsQuery, StreamedEvent};
use oversight_core::event::{Category, Event, Outcome, RawRef, Severity};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use tokio::sync::{broadcast, mpsc, oneshot};
use uuid::Uuid;

mod read;
mod schema;
mod writer;

pub use schema::SCHEMA_VERSION;

/// Newly committed events queued for each live subscriber before it counts as lagging
const LIVE_CAPACITY: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("stored event is unreadable: {0}")]
    Corrupt(String),

    #[error("database {path} has schema version {found}, this agent supports up to {SCHEMA_VERSION}")]
    SchemaVersion { path: PathBuf, found: i64 },

    /// The query asked for something that can't be answered, e.g. a malformed cursor
    #[error("{0}")]
    BadQuery(String),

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

/// Occurrences counted in the rollups without storing an event for each, e.g. allowed HTTP
/// requests. Counts aren't deduplicated: the source must not hand the same occurrence over twice.
#[derive(Debug, Clone, PartialEq)]
pub struct Count {
    pub ts: DateTime<Utc>,
    pub host: String,
    pub source: String,
    pub category: Category,
    pub action: String,
    pub outcome: Outcome,
    pub severity: Severity,
    pub n: u64,
}

/// Everything one source wants committed together
#[derive(Debug, Clone, Default)]
pub struct WriteBatch {
    /// Stored only if at least one of `events` is new
    pub raw: Option<NewRaw>,
    pub events: Vec<Event>,
    /// Added to the rollups
    pub counts: Vec<Count>,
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

/// Data older than these times is deleted by [`Store::prune`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cutoffs {
    /// Events, by when they happened
    pub events: DateTime<Utc>,
    /// Raw payloads, by when they were received
    pub raw: DateTime<Utc>,
    pub minute_rollups: DateTime<Utc>,
    pub hour_rollups: DateTime<Utc>,
}

/// Rows deleted by [`Store::prune`]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    pub events: usize,
    pub raw: usize,
    pub rollups: usize,
}

/// Rows deleted by [`Store::trim`]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trimmed {
    pub raw: usize,
    pub events: usize,
}

/// Result of looking an event up by ID or ID prefix
#[derive(Debug, Clone, PartialEq)]
pub enum Lookup {
    Found(Box<EventDetail>),
    NotFound,
    /// The prefix matches more than one event
    Ambiguous,
}

/// Handle to an open store. Cheap to clone; the writer thread stops when every clone is dropped.
#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    writer: mpsc::Sender<writer::Job>,
    live: broadcast::Sender<Arc<StreamedEvent>>,
}

impl Store {
    /// Open (creating or migrating if needed) the database at `path` and start its writer thread
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        make_private(&path).map_err(|e| StoreError::Task(format!("setting permissions of {}: {e}", path.display())))?;
        let mut conn = Connection::open(&path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Takes effect only on a new, empty database (and before WAL mode writes its header); an
        // existing one is switched over by a VACUUM in its migration
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // FULL: a commit survives power loss, not just a crash, since checkpoints move and
        // deliveries are acknowledged after it, and what they cover is never read or sent again
        conn.pragma_update(None, "synchronous", "FULL")?;
        schema::migrate(&mut conn, &path)?;

        let (tx, rx) = mpsc::channel(1024);
        let (live, _) = broadcast::channel(LIVE_CAPACITY);
        let publish = live.clone();
        thread::Builder::new()
            .name("store-writer".into())
            .spawn(move || writer::run(conn, rx, publish))
            .map_err(|e| StoreError::Task(e.to_string()))?;
        Ok(Self { path, writer: tx, live })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Commit a batch, returning once it is durable
    pub async fn write(&self, batch: WriteBatch) -> Result<WriteResult> {
        let (reply, rx) = oneshot::channel();
        self.send(writer::Job::Write { batch, reply }).await?;
        rx.await.map_err(|_| StoreError::WriterGone)?
    }

    /// Newly committed events, in commit order. A receiver that falls more than a thousand
    /// events behind gets `Lagged` and should catch up with [`Store::events_after`].
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<StreamedEvent>> {
        self.live.subscribe()
    }

    /// Delete everything older than `cutoffs`, a chunk at a time so other writes get their turn
    /// in between, then hand the freed pages back to the file system
    pub async fn prune(&self, cutoffs: Cutoffs) -> Result<Pruned> {
        let mut total = Pruned::default();
        loop {
            let (reply, rx) = oneshot::channel();
            self.send(writer::Job::Prune { cutoffs, reply }).await?;
            let step = rx.await.map_err(|_| StoreError::WriterGone)??;
            total.events += step.events;
            total.raw += step.raw;
            total.rollups += step.rollups;
            if step.events < writer::PRUNE_CHUNK && step.raw < writer::PRUNE_CHUNK {
                break;
            }
        }
        self.vacuum().await?;
        Ok(total)
    }

    /// Bytes of data in the database, not counting free pages
    pub async fn size(&self) -> Result<u64> {
        self.read(writer::used_bytes).await
    }

    /// If the database holds more than `max` bytes, delete the oldest data until it's 10% below
    /// that: raw payloads first, then events up to `info`, then any. Counts in the rollups stay.
    pub async fn trim(&self, max: u64) -> Result<Trimmed> {
        let mut total = Trimmed::default();
        if self.size().await? <= max {
            return Ok(total);
        }
        let target = max / 10 * 9;
        loop {
            let (reply, rx) = oneshot::channel();
            self.send(writer::Job::Trim { reply }).await?;
            let step = rx.await.map_err(|_| StoreError::WriterGone)??;
            total.raw += step.raw;
            total.events += step.events;
            if step == Trimmed::default() || self.size().await? <= target {
                break;
            }
        }
        self.vacuum().await?;
        Ok(total)
    }

    async fn vacuum(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.send(writer::Job::Vacuum { reply }).await?;
        rx.await.map_err(|_| StoreError::WriterGone)?
    }

    async fn send(&self, job: writer::Job) -> Result<()> {
        self.writer.send(job).await.map_err(|_| StoreError::WriterGone)
    }

    /// A source's last committed checkpoint
    pub async fn checkpoint(&self, source: &str) -> Result<Option<String>> {
        let source = source.to_owned();
        self.read(move |conn| {
            Ok(conn.query_row("SELECT value FROM checkpoints WHERE source = ?1", [source], |r| r.get(0)).optional()?)
        })
        .await
    }

    /// A page of events matching `query`, newest first
    pub async fn events(&self, query: EventQuery) -> Result<EventPage> {
        self.read(move |conn| read::events(conn, &query)).await
    }

    /// Up to `limit` events committed after sequence number `after` that match `filter`, oldest
    /// first
    pub async fn events_after(&self, after: u64, filter: EventFilter, limit: usize) -> Result<Vec<StreamedEvent>> {
        self.read(move |conn| read::events_after(conn, after, &filter, limit)).await
    }

    /// The sequence number of the latest committed event
    pub async fn head_seq(&self) -> Result<u64> {
        self.read(read::head_seq).await
    }

    /// Event counts over time, from the rollups
    pub async fn stats(&self, query: StatsQuery) -> Result<Stats> {
        self.read(move |conn| read::stats(conn, &query, Utc::now())).await
    }

    /// One event by full ID or unique ID prefix, with its raw payload
    pub async fn event(&self, id: &str) -> Result<Lookup> {
        let id = id.trim().to_ascii_lowercase();
        self.read(move |conn| read::lookup_event(conn, &id)).await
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

/// Create the database file if needed and make it, with any WAL files left by an earlier run,
/// accessible to its owner only. SQLite gives WAL files it creates the database's own mode.
fn make_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path)?;
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        match std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn parse_event(data: &str) -> Result<Event> {
    serde_json::from_str(data).map_err(|e| StoreError::Corrupt(e.to_string()))
}

#[cfg(test)]
mod tests;
