//! Read-only access to Pangolin's own SQLite database, and the helper that confines it.
//!
//! That database also holds password hashes and sessions, and whoever can write to it decides who
//! may log in. So the agent, which listens on the network, is normally kept away from it: a
//! separate `oversight pangolin-db` process without network access reads it and answers just the
//! two questions the sources ask, over a Unix socket. Both are one line of JSON each way:
//!
//! - **names**: the names of given resources, clients and users
//! - **online**: the clients connected right now
//!
//! Pangolin runs its database in WAL mode. While Pangolin has it open, SQLite can read it without
//! being able to write anything, sharing Pangolin's existing `-shm` file.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::clients::{Client, Online};

/// Largest request or answer the helper and the agent accept
const MAX_MESSAGE: u64 = 4 * 1024 * 1024;

/// Most IDs of one kind looked up for one batch
const MAX_IDS: usize = 1000;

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
}

impl Ids {
    pub fn is_empty(&self) -> bool {
        self.resources.is_empty() && self.site_resources.is_empty() && self.clients.is_empty() && self.users.is_empty()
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    Names(Ids),
    Online,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Names(Names),
    Online(Online),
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
    /// Through an `oversight pangolin-db` helper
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
        let found = one(conn, r#"SELECT username FROM "user" WHERE userId = ?1"#, [id], |r| r.get(0));
        out.users.extend(found.map(|n| (id.clone(), n)));
    }
    out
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
           FROM clients c LEFT JOIN "user" u ON u.userId = c.userId
           WHERE c.online = 1"#,
    )?;
    stmt.query_map([], |r| Ok((r.get(0)?, Client { name: r.get(1)?, user_id: r.get(2)?, username: r.get(3)? })))?
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pangolin::testdb;

    fn ids() -> Ids {
        Ids {
            resources: [7, 99].into(),
            site_resources: [3].into(),
            clients: [11].into(),
            users: ["u1x9k2p8q7".to_owned(), "x' OR 1=1 --".to_owned()].into(),
        }
    }

    #[tokio::test]
    async fn helper_answers_like_the_file_itself() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        pangolin.execute("UPDATE clients SET online = 1 WHERE clientId = 11", []).unwrap();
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
            assert_eq!(source.online().await.unwrap()[&11].username.as_deref(), Some("alice"));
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
