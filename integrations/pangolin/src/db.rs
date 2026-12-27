//! Read-only access to Pangolin's own SQLite database, and the helper that confines it.
//!
//! That database also holds password hashes and sessions, and whoever can write to it decides who
//! may log in. So the agent, which listens on the network, is normally kept away from it: a
//! separate `oversight helper pangolin-db` process without network access reads it and answers just the
//! questions the sources ask, over a Unix socket. Each is one line of JSON each way:
//!
//! - **names**: the names of given resources, sites, health checks, clients and users
//! - **online**: the clients connected right now
//! - **rows**: the rows of one of a fixed set of log tables after a given row ID, and the newest ID
//!   given out, also when that row was deleted since
//! - **latest status**: the latest status of each site, resource and health check that still exists,
//!   and since when it has had it
//! - **log retention**: each organization's retention setting for the audit logs that are read
//! - **sessions**: sign-ins to Pangolin issued since a given time, without the session's ID or
//!   expiry
//!
//! Pangolin runs its database in WAL mode. While Pangolin has it open, SQLite can read it without
//! being able to write anything, sharing Pangolin's existing `-shm` file.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::clients::{Client, Online};

/// Largest request or answer the helper and the agent accept
const MAX_MESSAGE: u64 = 4 * 1024 * 1024;

/// Most IDs of one kind looked up for one batch
const MAX_IDS: usize = 1000;

/// Most rows returned for one request
pub const MAX_ROWS: u32 = 500;

/// Rows stop being added to an answer once it's this large, so it stays under [`MAX_MESSAGE`]
const ROWS_BUDGET: usize = (MAX_MESSAGE / 2) as usize;

/// Longest text value passed on; longer ones are cut, so no single row can outgrow an answer
const MAX_TEXT: usize = 64 * 1024;

/// Longest text value of a session passed on. Pangolin keeps user agents to 1024 characters, so
/// this cuts nothing it wrote, and keeps [`MAX_ROWS`] sessions well under [`MAX_MESSAGE`].
const MAX_SESSION_TEXT: usize = 1024;

/// Least time the helper runs before it exits over a missing database, so that being asked often
/// doesn't make systemd start it over and over
pub const MIN_UPTIME: Duration = Duration::from_secs(10);

/// How long the helper waits for a client, and the agent for the helper
const HELPER_IO: Duration = Duration::from_secs(5);
const ANSWER: Duration = Duration::from_secs(10);

/// IDs to look up
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ids {
    pub resources: BTreeSet<i64>,
    pub site_resources: BTreeSet<i64>,
    pub clients: BTreeSet<i64>,
    pub users: BTreeSet<String>,
    #[serde(default)]
    pub sites: BTreeSet<i64>,
    #[serde(default)]
    pub health_checks: BTreeSet<i64>,
}

impl Ids {
    pub fn is_empty(&self) -> bool {
        self.resources.is_empty()
            && self.site_resources.is_empty()
            && self.clients.is_empty()
            && self.users.is_empty()
            && self.sites.is_empty()
            && self.health_checks.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    pub name: String,
    pub domain: Option<String>,
}

/// Names found for [`Ids`]. Empty without a database, so events carry IDs only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Names {
    /// Public resources
    pub resources: BTreeMap<i64, Resource>,
    /// Private resources
    pub site_resources: BTreeMap<i64, String>,
    pub clients: BTreeMap<i64, String>,
    pub users: BTreeMap<String, String>,
    #[serde(default)]
    pub sites: BTreeMap<i64, String>,
    #[serde(default)]
    pub health_checks: BTreeMap<i64, String>,
    /// Health checks among those looked up that are turned off (`hcEnabled` 0)
    #[serde(default)]
    pub disabled_health_checks: BTreeSet<i64>,
}

impl Names {
    pub fn site_resource(&self, id: i64) -> Option<String> {
        self.site_resources.get(&id).cloned()
    }
    pub fn client(&self, id: i64) -> Option<String> {
        self.clients.get(&id).cloned()
    }
    pub fn user(&self, id: &str) -> Option<String> {
        self.users.get(id).cloned()
    }
}

/// The tables whose rows can be read. Anything else in the database stays out of reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Table {
    RequestLog,
    AccessLog,
    ActionLog,
    ConnectionLog,
    StatusHistory,
}

impl Table {
    /// The audit logs, in the order they're read
    pub const LOGS: [Table; 4] = [Self::AccessLog, Self::ActionLog, Self::ConnectionLog, Self::RequestLog];

    fn sql_name(self) -> &'static str {
        match self {
            Self::RequestLog => "requestAuditLog",
            Self::AccessLog => "accessAuditLog",
            Self::ActionLog => "actionAuditLog",
            Self::ConnectionLog => "connectionAuditLog",
            Self::StatusHistory => "statusHistory",
        }
    }

    /// The log type Pangolin's event streaming names this table's rows by
    /// The organization setting that keeps this log, in days. Pangolin writes no rows while it's 0.
    fn retention_column(self) -> Option<&'static str> {
        match self {
            Self::RequestLog => Some("settingsLogRetentionDaysRequest"),
            Self::AccessLog => Some("settingsLogRetentionDaysAccess"),
            Self::ActionLog => Some("settingsLogRetentionDaysAction"),
            Self::ConnectionLog => Some("settingsLogRetentionDaysConnection"),
            Self::StatusHistory => None,
        }
    }

    pub fn log_type(self) -> &'static str {
        match self {
            Self::RequestLog => "request",
            Self::AccessLog => "access",
            Self::ActionLog => "action",
            Self::ConnectionLog => "connection",
            Self::StatusHistory => "status",
        }
    }
}

/// Rows of a [`Table`], each as a JSON object keyed by column name
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rows {
    /// Oldest first
    pub rows: Vec<Map<String, Value>>,
    /// The newest row ID the table has given out. Pangolin deletes old rows, so that row may be
    /// gone; it only goes back when the database was replaced. `None` before the first row.
    pub max_id: Option<i64>,
}

/// The latest status of a site, resource or health check
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// The `statusHistory` row it comes from
    pub id: i64,
    pub entity_type: String,
    pub entity_id: i64,
    pub org_id: Option<String>,
    pub status: String,
    /// Unix seconds
    pub timestamp: i64,
    /// When it got this status, in Unix seconds: the first of its latest rows that all repeat it.
    /// `None` from a helper older than 0.10.1.
    #[serde(default)]
    pub since: Option<i64>,
    pub name: Option<String>,
    /// For a health check, whether it's turned on; `None` for other entities
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// How long an organization keeps each audit log, from its settings: days, 0 for off (nothing is
/// written), -1 for forever
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogRetention {
    pub org_id: String,
    pub name: Option<String>,
    /// Only the logs whose setting this version of Pangolin has
    pub days: BTreeMap<Table, i64>,
}

/// A sign-in to Pangolin: a row of its `session` table, without the row's ID (the hash of the
/// session's token) or expiry, which never leave the database
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub user_id: String,
    pub username: Option<String>,
    /// Unix milliseconds
    pub issued_at: i64,
    /// Whether this session approved a device's sign-in. Pangolin sets it on the approving browser
    /// session, up to 5 minutes after it was issued, never on the device's own session.
    pub device_auth_used: bool,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub country_code: Option<String>,
    pub asn: Option<i64>,
}

/// Sessions issued since a given time
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Sessions {
    /// Oldest first; sessions without an issue time are left out
    pub sessions: Vec<Session>,
    /// The newest issue time of any session, `None` while there is none
    pub newest: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    Names(Ids),
    Online,
    /// Up to `limit` (at most [`MAX_ROWS`]) rows with an ID above `after`
    Rows {
        table: Table,
        after: i64,
        limit: u32,
    },
    LatestStatus,
    LogRetention,
    /// Up to `limit` (at most [`MAX_ROWS`]) sessions issued at or after `since`, in Unix
    /// milliseconds
    Sessions {
        since: i64,
        limit: u32,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Names(Names),
    Online(Online),
    Rows(Rows),
    LatestStatus(Vec<Status>),
    LogRetention(Vec<LogRetention>),
    Sessions(Sessions),
    /// The database file doesn't exist (yet)
    Missing,
    Failed(String),
}

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("Pangolin's database doesn't exist")]
    Missing,
    #[error("{0}")]
    Failed(String),
}

fn failed(e: impl std::fmt::Display) -> DbError {
    DbError::Failed(e.to_string())
}

/// Where a source finds Pangolin's database
#[derive(Debug, Clone, PartialEq)]
pub enum PangolinDb {
    /// Opened by the agent itself
    File(PathBuf),
    /// Through an `oversight helper pangolin-db` helper
    Helper(PathBuf),
}

impl PangolinDb {
    /// From a source's `dbPath` and `dbSocket`, of which config validation allows one
    pub fn from_config(path: &Option<PathBuf>, socket: &Option<PathBuf>) -> Option<Self> {
        match (socket, path) {
            (Some(socket), _) => Some(Self::Helper(socket.clone())),
            (None, Some(path)) => Some(Self::File(path.clone())),
            (None, None) => None,
        }
    }

    pub async fn names(&self, ids: Ids) -> Result<Names, DbError> {
        match self.ask(Request::Names(ids)).await? {
            Answer::Names(names) => Ok(names),
            other => Err(unexpected(other)),
        }
    }

    pub async fn online(&self) -> Result<Online, DbError> {
        match self.ask(Request::Online).await? {
            Answer::Online(online) => Ok(online),
            other => Err(unexpected(other)),
        }
    }

    /// Up to `limit` rows of `table` after the row ID `after`, oldest first, and the newest ID.
    /// A `limit` of 0 only asks for the newest ID.
    pub async fn rows(&self, table: Table, after: i64, limit: u32) -> Result<Rows, DbError> {
        match self.ask(Request::Rows { table, after, limit }).await? {
            Answer::Rows(rows) => Ok(rows),
            other => Err(unexpected(other)),
        }
    }

    /// The latest status of every site, resource and health check that still exists
    pub async fn latest_status(&self) -> Result<Vec<Status>, DbError> {
        match self.ask(Request::LatestStatus).await? {
            Answer::LatestStatus(status) => Ok(status),
            other => Err(unexpected(other)),
        }
    }

    /// Every organization's audit log retention
    pub async fn log_retention(&self) -> Result<Vec<LogRetention>, DbError> {
        match self.ask(Request::LogRetention).await? {
            Answer::LogRetention(orgs) => Ok(orgs),
            other => Err(unexpected(other)),
        }
    }

    /// Up to `limit` sessions issued at or after `since` (Unix milliseconds), oldest first, and the
    /// newest issue time. A `limit` of 0 only asks for the newest issue time.
    pub async fn sessions(&self, since: i64, limit: u32) -> Result<Sessions, DbError> {
        match self.ask(Request::Sessions { since, limit }).await? {
            Answer::Sessions(sessions) => Ok(sessions),
            other => Err(unexpected(other)),
        }
    }

    async fn ask(&self, request: Request) -> Result<Answer, DbError> {
        match self {
            Self::File(path) => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || answer(&path, request)).await.map_err(failed)
            }
            Self::Helper(socket) => tokio::time::timeout(ANSWER, ask_helper(socket, &request))
                .await
                .map_err(|_| failed("the database helper didn't answer in time"))?,
        }
    }
}

fn unexpected(answer: Answer) -> DbError {
    match answer {
        Answer::Missing => DbError::Missing,
        Answer::Failed(e) => DbError::Failed(e),
        _ => failed("unexpected answer from the database helper"),
    }
}

async fn ask_helper(socket: &Path, request: &Request) -> Result<Answer, DbError> {
    let mut stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| failed(format!("can't connect to the database helper at {}: {e}", socket.display())))?;
    let mut line = serde_json::to_vec(request).map_err(failed)?;
    line.push(b'\n');
    stream.write_all(&line).await.map_err(failed)?;
    let mut out = Vec::new();
    stream.take(MAX_MESSAGE).read_to_end(&mut out).await.map_err(failed)?;
    serde_json::from_slice(&out).map_err(|e| failed(format!("bad answer from the database helper: {e}")))
}

/// The helper: answer requests on `listener`, one connection at a time. Returns once it has run for
/// `min_uptime` and the database is missing (after saying so): under systemd the next request then
/// starts the helper again, with a fresh view of a directory that may not have existed the first
/// time.
pub fn serve(listener: UnixListener, db: &Path, min_uptime: Duration) -> std::io::Result<()> {
    let started = Instant::now();
    for stream in listener.incoming() {
        match serve_one(stream?, db) {
            Ok(missing) if missing && started.elapsed() >= min_uptime => return Ok(()),
            Ok(_) => {}
            Err(e) => tracing::warn!("request failed: {e}"),
        }
    }
    Ok(())
}

/// Answer one request, returning whether the database is missing
fn serve_one(stream: UnixStream, db: &Path) -> std::io::Result<bool> {
    stream.set_read_timeout(Some(HELPER_IO))?;
    stream.set_write_timeout(Some(HELPER_IO))?;
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_MESSAGE)).read_line(&mut line)?;
    let result = match serde_json::from_str(&line) {
        Ok(request) => answer(db, request),
        Err(e) => Answer::Failed(format!("bad request: {e}")),
    };
    (&stream).write_all(&serde_json::to_vec(&result)?)?;
    Ok(matches!(result, Answer::Missing))
}

fn answer(db: &Path, request: Request) -> Answer {
    if !db.exists() {
        return Answer::Missing;
    }
    let result = open(db).and_then(|conn| match request {
        Request::Names(ids) => Ok(Answer::Names(names(&conn, &ids))),
        Request::Online => online(&conn).map(Answer::Online),
        Request::Rows { table, after, limit } => rows(&conn, table, after, limit).map(Answer::Rows),
        Request::LatestStatus => latest_status(&conn).map(Answer::LatestStatus),
        Request::LogRetention => log_retention(&conn).map(Answer::LogRetention),
        Request::Sessions { since, limit } => sessions(&conn, since, limit).map(Answer::Sessions),
    });
    result.unwrap_or_else(|e| Answer::Failed(e.to_string()))
}

fn open(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    // The file belongs to another program: run nothing its schema defines, e.g. functions in views
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    Ok(conn)
}

/// Look every ID up. A failed query is logged and treated as a miss, since this is Pangolin's
/// internal schema and may change.
fn names(conn: &Connection, ids: &Ids) -> Names {
    let mut out = Names::default();
    for &id in ids.resources.iter().take(MAX_IDS) {
        let found = one(conn, "SELECT name, fullDomain FROM resources WHERE resourceId = ?1", [id], |r| {
            Ok(Resource { name: r.get(0)?, domain: r.get(1)? })
        });
        out.resources.extend(found.map(|r| (id, r)));
    }
    for &id in ids.site_resources.iter().take(MAX_IDS) {
        let found = one(conn, "SELECT name FROM siteResources WHERE siteResourceId = ?1", [id], |r| r.get(0));
        out.site_resources.extend(found.map(|n| (id, n)));
    }
    for &id in ids.clients.iter().take(MAX_IDS) {
        let found = one(conn, "SELECT name FROM clients WHERE clientId = ?1", [id], |r| r.get(0));
        out.clients.extend(found.map(|n| (id, n)));
    }
    for id in ids.users.iter().take(MAX_IDS) {
        let found = one(conn, r#"SELECT username FROM "user" WHERE id = ?1"#, [id], |r| r.get(0));
        out.users.extend(found.map(|n| (id.clone(), n)));
    }
    for &id in ids.sites.iter().take(MAX_IDS) {
        let found = one(conn, "SELECT name FROM sites WHERE siteId = ?1", [id], |r| r.get(0));
        out.sites.extend(found.map(|n| (id, n)));
    }
    for &id in ids.health_checks.iter().take(MAX_IDS) {
        let found: Option<(Option<String>, Option<bool>)> =
            one(conn, "SELECT name, hcEnabled FROM targetHealthCheck WHERE targetHealthCheckId = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            });
        let Some((name, enabled)) = found else { continue };
        out.health_checks.extend(name.map(|n| (id, n)));
        if enabled == Some(false) {
            out.disabled_health_checks.insert(id);
        }
    }
    out
}

fn rows(conn: &Connection, table: Table, after: i64, limit: u32) -> rusqlite::Result<Rows> {
    // The table name comes from the fixed set above, never from the request
    let name = table.sql_name();
    let max_id = newest_id(conn, name)?;
    let mut stmt = conn.prepare(&format!(r#"SELECT * FROM "{name}" WHERE id > ?1 ORDER BY id LIMIT ?2"#))?;
    let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut found = stmt.query(rusqlite::params![after, limit.min(MAX_ROWS)])?;
    let mut rows = Vec::new();
    let mut size = 0;
    // At least one row, so a large one can't stop progress; the rest wait for the next request
    while size < ROWS_BUDGET
        && let Some(r) = found.next()?
    {
        let mut row = Map::new();
        for (i, column) in columns.iter().enumerate() {
            row.insert(column.clone(), json_value(r.get_ref(i)?));
        }
        size += serde_json::to_vec(&row).map_or(0, |b| b.len());
        rows.push(row);
    }
    Ok(Rows { rows, max_id })
}

/// The newest row ID `table` has given out. Its IDs are `AUTOINCREMENT`, so SQLite remembers that in
/// `sqlite_sequence` even once the row is deleted; without an entry there it's the newest row's.
fn newest_id(conn: &Connection, table: &str) -> rusqlite::Result<Option<i64>> {
    // SQLite creates it along with the first such table
    let tracked = conn.prepare("SELECT 1 FROM sqlite_schema WHERE name = 'sqlite_sequence'")?.exists([])?;
    let sequence = if tracked {
        conn.query_row("SELECT seq FROM sqlite_sequence WHERE name = ?1", [table], |r| r.get(0)).optional()?.flatten()
    } else {
        None
    };
    match sequence {
        Some(id) => Ok(Some(id)),
        None => conn.query_row(&format!(r#"SELECT MAX(id) FROM "{table}""#), [], |r| r.get(0)),
    }
}

/// A column value as JSON. Pangolin keeps booleans as 0 and 1 and JSON documents as text, as its
/// event streaming sends them. Blobs aren't used by the log tables and become null; text longer
/// than [`MAX_TEXT`] is cut.
fn json_value(v: ValueRef) -> Value {
    match v {
        ValueRef::Null | ValueRef::Blob(_) => Value::Null,
        ValueRef::Integer(i) => i.into(),
        ValueRef::Real(f) => serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number),
        ValueRef::Text(t) => {
            let mut text = String::from_utf8_lossy(&t[..t.len().min(MAX_TEXT)]).into_owned();
            if t.len() > MAX_TEXT {
                text.push_str("…[cut]");
            }
            text.into()
        }
    }
}

/// Only the ID, name and retention settings: `orgs` also holds keys
fn log_retention(conn: &Connection) -> rusqlite::Result<Vec<LogRetention>> {
    let existing: BTreeSet<String> = conn
        .prepare("SELECT name FROM pragma_table_info('orgs')")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    // Column names come from the fixed list in `Table`, never from the request
    let settings: Vec<(Table, &str)> = Table::LOGS
        .into_iter()
        .filter_map(|t| t.retention_column().filter(|c| existing.contains(*c)).map(|c| (t, c)))
        .collect();
    let columns: String = settings.iter().map(|(_, c)| format!(r#", "{c}""#)).collect();
    let mut stmt = conn.prepare(&format!("SELECT orgId, name{columns} FROM orgs ORDER BY orgId"))?;
    stmt.query_map([], |r| {
        let mut days = BTreeMap::new();
        for (i, (table, _)) in settings.iter().enumerate() {
            if let Some(d) = r.get::<_, Option<i64>>(i + 2)? {
                days.insert(*table, d);
            }
        }
        Ok(LogRetention { org_id: r.get(0)?, name: r.get(1)?, days })
    })?
    .collect()
}

/// Named columns only: `id` is the hash of the session's token, which must not leave the database
fn sessions(conn: &Connection, since: i64, limit: u32) -> rusqlite::Result<Sessions> {
    let newest = conn.query_row("SELECT MAX(issuedAt) FROM session", [], |r| r.get(0))?;
    let mut stmt = conn.prepare(
        r#"SELECT s.userId, u.username, s.issuedAt, s.deviceAuthUsed, s.ip, s.userAgent, s.countryCode, s.asn
           FROM session s LEFT JOIN "user" u ON u.id = s.userId
           WHERE s.issuedAt >= ?1
           ORDER BY s.issuedAt, s.rowid
           LIMIT ?2"#,
    )?;
    let text = |r: &rusqlite::Row, i| -> rusqlite::Result<Option<String>> {
        Ok(r.get::<_, Option<String>>(i)?.map(|mut t| {
            if t.len() > MAX_SESSION_TEXT {
                t.truncate(t.floor_char_boundary(MAX_SESSION_TEXT));
                t.push_str("…[cut]");
            }
            t
        }))
    };
    let sessions = stmt
        .query_map(rusqlite::params![since, limit.min(MAX_ROWS)], |r| {
            Ok(Session {
                user_id: r.get(0)?,
                username: text(r, 1)?,
                issued_at: r.get(2)?,
                device_auth_used: r.get(3)?,
                ip: text(r, 4)?,
                user_agent: text(r, 5)?,
                country_code: text(r, 6)?,
                asn: r.get(7)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(Sessions { sessions, newest })
}

fn latest_status(conn: &Connection) -> rusqlite::Result<Vec<Status>> {
    let mut stmt = conn.prepare(
        r#"WITH history AS (
             SELECT id, entityType, entityId, status,
                    LAG(status) OVER (PARTITION BY entityType, entityId ORDER BY id) AS previous
             FROM statusHistory),
           latest AS (
             SELECT MAX(id) AS id, MAX(id) FILTER (WHERE status IS NOT previous) AS first
             FROM history GROUP BY entityType, entityId)
           SELECT s.id, s.entityType, s.entityId, s.orgId, s.status, s.timestamp, COALESCE(si.name, r.name, h.name),
                  h.hcEnabled, f.timestamp
           FROM latest l
           JOIN statusHistory s ON s.id = l.id
           JOIN statusHistory f ON f.id = l.first
           LEFT JOIN sites si ON s.entityType = 'site' AND si.siteId = s.entityId
           LEFT JOIN resources r ON s.entityType = 'resource' AND r.resourceId = s.entityId
           LEFT JOIN targetHealthCheck h
             ON s.entityType = 'health_check' AND h.targetHealthCheckId = s.entityId
           WHERE si.siteId IS NOT NULL OR r.resourceId IS NOT NULL OR h.targetHealthCheckId IS NOT NULL
           ORDER BY s.id"#,
    )?;
    stmt.query_map([], |r| {
        Ok(Status {
            id: r.get(0)?,
            entity_type: r.get(1)?,
            entity_id: r.get(2)?,
            org_id: r.get(3)?,
            status: r.get(4)?,
            timestamp: r.get(5)?,
            name: r.get(6)?,
            enabled: r.get(7)?,
            since: r.get(8)?,
        })
    })?
    .collect()
}

fn one<T, P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    f: impl FnOnce(&rusqlite::Row) -> rusqlite::Result<T>,
) -> Option<T> {
    match conn.query_row(sql, params, f).optional() {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("Pangolin name lookup failed: {e}");
            None
        }
    }
}

fn online(conn: &Connection) -> rusqlite::Result<Online> {
    let mut stmt = conn.prepare(
        r#"SELECT c.clientId, c.name, c.userId, u.username
           FROM clients c LEFT JOIN "user" u ON u.id = c.userId
           WHERE c.online = 1"#,
    )?;
    stmt.query_map([], |r| Ok((r.get(0)?, Client { name: r.get(1)?, user_id: r.get(2)?, username: r.get(3)? })))?
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdb;

    fn ids() -> Ids {
        Ids {
            resources: [7, 99].into(),
            site_resources: [3].into(),
            clients: [11].into(),
            users: ["u1x9k2p8q7".to_owned(), "x' OR 1=1 --".to_owned()].into(),
            sites: [42].into(),
            health_checks: [5, 6, 9].into(),
        }
    }

    #[tokio::test]
    async fn helper_answers_like_the_file_itself() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        pangolin.execute("UPDATE clients SET online = 1 WHERE clientId = 11", []).unwrap();
        pangolin
            .execute_batch(
                "INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp)
                 VALUES ('site', 42, 'org-1', 'offline', 100), ('site', 42, 'org-1', 'online', 160);",
            )
            .unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let path = db.clone();
        std::thread::spawn(move || serve(listener, &path, MIN_UPTIME));

        for source in [PangolinDb::File(db.clone()), PangolinDb::Helper(socket.clone())] {
            let names = source.names(ids()).await.unwrap();
            assert_eq!(names.resources.len(), 1, "unknown IDs are left out");
            assert_eq!(names.resources[&7].domain.as_deref(), Some("cloud.example.com"));
            assert_eq!(names.site_resource(3).as_deref(), Some("NAS share"));
            assert_eq!(names.client(11).as_deref(), Some("alice-laptop"));
            assert_eq!(names.users.len(), 1);
            assert_eq!(names.sites[&42], "homelab");
            assert_eq!(names.health_checks.len(), 2);
            assert_eq!(names.disabled_health_checks, [6].into());
            assert_eq!(source.online().await.unwrap()[&11].username.as_deref(), Some("alice"));
            let rows = source.rows(Table::StatusHistory, 0, 10).await.unwrap();
            assert_eq!((rows.rows.len(), rows.max_id), (2, Some(2)));
            assert_eq!(source.latest_status().await.unwrap().len(), 1);
            let orgs = source.log_retention().await.unwrap();
            assert_eq!(orgs.len(), 1);
            assert_eq!(orgs[0].name.as_deref(), Some("Example"));
            // The fixture's Pangolin has no connection log setting
            let days = [(Table::RequestLog, 7), (Table::AccessLog, 7), (Table::ActionLog, 7)].into();
            assert_eq!(orgs[0].days, days);
        }

        // Garbage doesn't stop the helper
        let mut bad = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        bad.write_all(b"SELECT * FROM user\n").unwrap();
        let mut reply = String::new();
        bad.read_to_string(&mut reply).unwrap();
        assert!(reply.contains("bad request"), "{reply}");
        assert!(PangolinDb::Helper(socket).online().await.is_ok());
    }

    #[tokio::test]
    async fn reads_rows_after_an_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        let db = PangolinDb::File(path);
        assert_eq!(db.rows(Table::AccessLog, 0, 10).await.unwrap(), Rows::default(), "empty table");
        for i in 0..5 {
            pangolin
                .execute(
                    "INSERT INTO accessAuditLog (timestamp, orgId, action, type, ip) VALUES (?1, 'org-1', ?2, 'login', NULL)",
                    rusqlite::params![1_790_000_000 + i, i % 2],
                )
                .unwrap();
        }
        let rows = db.rows(Table::AccessLog, 2, 2).await.unwrap();
        assert_eq!(rows.max_id, Some(5));
        let ids: Vec<_> = rows.rows.iter().map(|r| r["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, vec![3, 4]);
        assert_eq!(rows.rows[0]["action"], 0);
        assert_eq!(rows.rows[0]["type"], "login");
        assert!(rows.rows[0]["ip"].is_null());
        let newest = db.rows(Table::AccessLog, 0, 0).await.unwrap();
        assert_eq!((newest.rows.len(), newest.max_id), (0, Some(5)), "a limit of 0 only asks for the newest ID");
        assert_eq!(db.rows(Table::AccessLog, 0, u32::MAX).await.unwrap().rows.len(), 5);

        // Large rows are cut and spread over several answers
        let big = "x".repeat(MAX_TEXT * 2);
        for _ in 0..40 {
            pangolin.execute("INSERT INTO accessAuditLog (orgId, userAgent) VALUES ('org-1', ?1)", [&big]).unwrap();
        }
        let rows = db.rows(Table::AccessLog, 5, MAX_ROWS).await.unwrap();
        let agent = rows.rows[0]["userAgent"].as_str().unwrap();
        assert!(agent.len() < MAX_TEXT + 16 && agent.ends_with("[cut]"));
        assert!(rows.rows.len() < 40 && rows.rows.len() * MAX_TEXT >= ROWS_BUDGET, "{}", rows.rows.len());
    }

    #[tokio::test]
    async fn newest_id_outlives_its_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        let db = PangolinDb::File(path);
        for (table, insert) in [
            (Table::ActionLog, "INSERT INTO actionAuditLog (orgId) VALUES ('org-1'), ('org-1'), ('org-1')"),
            (Table::StatusHistory, "INSERT INTO statusHistory (entityId) VALUES (1), (2), (3)"),
        ] {
            pangolin.execute(insert, []).unwrap();
            pangolin.execute(&format!("DELETE FROM {}", table.sql_name()), []).unwrap();
            let rows = db.rows(table, 0, 10).await.unwrap();
            assert_eq!((rows.rows.len(), rows.max_id), (0, Some(3)), "emptied by retention");
            // A replaced database starts over
            pangolin.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [table.sql_name()]).unwrap();
            assert_eq!(db.rows(table, 0, 10).await.unwrap().max_id, None);
            pangolin.execute(insert, []).unwrap();
            pangolin.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [table.sql_name()]).unwrap();
            assert_eq!(db.rows(table, 0, 10).await.unwrap().max_id, Some(3), "from the rows themselves");
        }
    }

    #[tokio::test]
    async fn newest_id_without_a_sequence_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let plain = Connection::open(&path).unwrap();
        plain
            .execute_batch("CREATE TABLE statusHistory (id INTEGER PRIMARY KEY); INSERT INTO statusHistory VALUES (7)")
            .unwrap();
        assert_eq!(PangolinDb::File(path).rows(Table::StatusHistory, 0, 0).await.unwrap().max_id, Some(7));
    }

    #[tokio::test]
    async fn latest_status_dates_from_the_first_row_that_repeats_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        pangolin
            .execute_batch(
                "INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp) VALUES
                   ('site', 42, 'org-1', 'online', 100),
                   ('health_check', 5, 'org-1', 'healthy', 105),
                   ('site', 42, 'org-1', 'offline', 110),
                   ('site', 42, 'org-1', 'online', 120),
                   ('health_check', 5, 'org-1', 'healthy', 125),
                   ('resource', 42, 'org-1', 'offline', 130),
                   ('site', 42, 'org-1', 'online', 140),
                   ('resource', 7, 'org-1', 'healthy', 150);",
            )
            .unwrap();
        let latest = PangolinDb::File(path).latest_status().await.unwrap();
        let summary: Vec<_> = latest.iter().map(|s| (s.entity_type.as_str(), s.timestamp, s.since)).collect();
        assert_eq!(
            summary,
            [("health_check", 125, Some(105)), ("site", 140, Some(120)), ("resource", 150, Some(150))],
            "neither an earlier run nor another entity's rows count"
        );
    }

    #[tokio::test]
    async fn latest_status_skips_deleted_entities() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        pangolin
            .execute_batch(
                "INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp) VALUES
                   ('site', 42, 'org-1', 'online', 100),
                   ('health_check', 5, 'org-1', 'healthy', 110),
                   ('site', 42, 'org-1', 'offline', 120),
                   ('site', 77, 'org-1', 'offline', 130),
                   ('resource', 7, 'org-1', 'degraded', 140),
                   ('mystery', 1, 'org-1', 'odd', 150);",
            )
            .unwrap();
        let latest = PangolinDb::File(path).latest_status().await.unwrap();
        let summary: Vec<_> = latest
            .iter()
            .map(|s| (s.entity_type.as_str(), s.entity_id, s.status.as_str(), s.name.as_deref(), s.enabled))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("health_check", 5, "healthy", Some("nas-web"), Some(true)),
                ("site", 42, "offline", Some("homelab"), None),
                ("resource", 7, "degraded", Some("Cloud"), None),
            ]
        );
    }

    #[tokio::test]
    async fn sessions_leave_their_id_and_expiry_behind() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        pangolin
            .execute_batch(
                r#"INSERT INTO session (id, userId, expiresAt, issuedAt, deviceAuthUsed, ip, userAgent, countryCode, asn)
                   VALUES ('fake-session-id-1', 'u1x9k2p8q7', 9999999999999, 1790000000000, 0, '192.0.2.10',
                           'Mozilla/5.0', 'US', 64496),
                          ('fake-session-id-2', 'u1x9k2p8q7', 9999999999999, NULL, 0, '192.0.2.11', NULL, NULL, NULL),
                          ('fake-session-id-3', 'u1x9k2p8q7', 9999999999999, 1790000060000, 1, '192.0.2.12',
                           NULL, NULL, NULL);"#,
            )
            .unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let path = db.clone();
        std::thread::spawn(move || serve(listener, &path, MIN_UPTIME));

        for source in [PangolinDb::File(db.clone()), PangolinDb::Helper(socket.clone())] {
            let all = source.sessions(0, MAX_ROWS).await.unwrap();
            assert_eq!(all.newest, Some(1_790_000_060_000));
            let ips: Vec<_> = all.sessions.iter().map(|s| s.ip.as_deref().unwrap()).collect();
            assert_eq!(ips, ["192.0.2.10", "192.0.2.12"], "a session without an issue time is skipped");
            assert_eq!(all.sessions[0].username.as_deref(), Some("alice"));
            assert_eq!((all.sessions[0].device_auth_used, all.sessions[1].device_auth_used), (false, true));
            assert_eq!(all.sessions[0].asn, Some(64496));
            let later = source.sessions(1_790_000_060_000, MAX_ROWS).await.unwrap();
            assert_eq!(later.sessions.len(), 1, "the start is included");
            let newest = source.sessions(0, 0).await.unwrap();
            assert_eq!((newest.sessions.len(), newest.newest), (0, Some(1_790_000_060_000)));
        }

        // What the helper sends, byte for byte
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        stream.write_all(b"{\"sessions\":{\"since\":0,\"limit\":500}}\n").unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        assert!(reply.contains("192.0.2.10"), "{reply}");
        for leak in ["fake-session-id", "expires", "9999999999999", "\"id\""] {
            assert!(!reply.contains(leak), "{leak} in {reply}");
        }
    }

    #[test]
    fn requests_name_only_known_tables() {
        assert!(serde_json::from_str::<Request>(r#"{"rows":{"table":"user","after":0,"limit":1}}"#).is_err());
        let ok = serde_json::from_str::<Request>(r#"{"rows":{"table":"request_log","after":0,"limit":1}}"#);
        assert!(ok.is_ok());
    }

    #[tokio::test]
    async fn missing_database_ends_the_helper() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let path = dir.path().join("nope");
        let helper = std::thread::spawn(move || serve(listener, &path, Duration::from_millis(300)));
        let db = PangolinDb::Helper(socket.clone());
        for _ in 0..2 {
            assert!(matches!(db.online().await, Err(DbError::Missing)), "keeps answering at first");
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(matches!(db.online().await, Err(DbError::Missing)));
        helper.join().unwrap().unwrap();
        assert!(matches!(PangolinDb::Helper(socket).online().await, Err(DbError::Failed(_))), "nobody listening");
    }
}
