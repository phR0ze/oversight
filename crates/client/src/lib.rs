//! Client for the query API, shared by the CLI and the apps. See "Query API" in `docs/design.md`.
//!
//! Connects to the local agent's Unix socket only; remote hubs over mTLS come in M3.

use std::path::{Path, PathBuf};

use chrono::{Duration, Utc};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use oversight_core::api::{
    ApiError, Bucket, EventDetail, EventFilter, EventPage, EventQuery, Health, HostChecks, HostManifest, Stats,
    StatsQuery, StreamQuery, StreamedEvent,
};
use oversight_core::event::{Event, Severity};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Default path of the local agent's socket
pub const DEFAULT_SOCKET: &str = "/run/oversight/oversight.sock";

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    // Not named `source`: the message already includes it, and anyhow would print it twice
    #[error("can't connect to the agent at {path}: {error} (is it running, and may you use its socket?)")]
    Connect { path: PathBuf, error: std::io::Error },

    #[error("request failed: {0}")]
    Http(#[from] hyper::Error),

    #[error("{0:?} is not an event ID: IDs contain only hex digits and dashes")]
    InvalidId(String),

    /// The agent refused the request as malformed, e.g. a bad filter value
    #[error("{0}")]
    Rejected(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Ambiguous(String),

    #[error("agent answered {status}: {message}")]
    Status { status: StatusCode, message: String },

    #[error("unexpected answer from the agent: {0}")]
    Decode(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// An overview of one agent, as `oversight status` shows it
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub health: Health,
    pub checks: Vec<HostChecks>,
    /// Counts by severity over the last 24 hours
    pub last_day: Stats,
    /// The most serious events at `warn` or above in the last 24 hours: crits first, so the
    /// warnings that come with an outage don't push out its cause, newest first within each
    pub recent: Vec<Event>,
}

/// Client for an agent's API on a local Unix socket
#[derive(Debug, Clone)]
pub struct LocalClient {
    socket: PathBuf,
}

impl LocalClient {
    /// Events at or above this severity are listed in [`Status::recent`]
    pub const STATUS_SEVERITY: Severity = Severity::Warn;
    pub const STATUS_RECENT: u32 = 5;

    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self { socket: socket.as_ref().to_path_buf() }
    }

    pub async fn health(&self) -> Result<Health> {
        self.get("/v1/health").await
    }

    /// A page of events matching `query`, newest first
    pub async fn events(&self, query: &EventQuery) -> Result<EventPage> {
        self.get(&format!("/v1/events?{}", query_string(query)?)).await
    }

    /// One event by full ID or unique ID prefix (at least 4 characters)
    pub async fn event(&self, id: &str) -> Result<EventDetail> {
        let id = id.trim();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(ClientError::InvalidId(id.to_owned()));
        }
        self.get(&format!("/v1/events/{id}")).await
    }

    /// Event counts over time
    pub async fn stats(&self, query: &StatsQuery) -> Result<Stats> {
        self.get(&format!("/v1/stats?{}", query_string(query)?)).await
    }

    /// The current state of every check
    pub async fn checks(&self) -> Result<Vec<HostChecks>> {
        self.get("/v1/checks").await
    }

    /// The checks each host runs
    pub async fn manifest(&self) -> Result<Vec<HostManifest>> {
        self.get("/v1/manifest").await
    }

    /// Health, checks, the last day's counts by severity and the most serious events
    pub async fn status(&self) -> Result<Status> {
        let since = Utc::now() - Duration::hours(24);
        let stats = StatsQuery {
            filter: EventFilter { since: Some(since), ..Default::default() },
            group_by: Some("severity".into()),
            bucket: Some(Bucket::Minute),
        };
        let latest = |severity| EventQuery {
            filter: EventFilter { since: Some(since), severity: Some(severity), ..Default::default() },
            limit: Some(Self::STATUS_RECENT),
            ..Default::default()
        };
        let (crits, recent) = (latest(Severity::Crit), latest(Self::STATUS_SEVERITY));
        let (health, checks, last_day, crits, recent) = tokio::try_join!(
            self.health(),
            self.checks(),
            self.stats(&stats),
            self.events(&crits),
            self.events(&recent)
        )?;
        let mut serious = crits.events;
        serious.extend(recent.events.into_iter().filter(|e| e.severity < Severity::Crit));
        serious.truncate(Self::STATUS_RECENT as usize);
        Ok(Status { health, checks, last_day, recent: serious })
    }

    /// Open the live stream. It ends when the agent stops; reconnect with
    /// [`StreamQuery::after`] set to [`EventStream::last_seq`] to continue without losing events.
    pub async fn stream(&self, query: &StreamQuery) -> Result<EventStream> {
        let res = self.request(&format!("/v1/stream?{}", query_string(query)?)).await?;
        Ok(EventStream { body: res.into_body(), parser: SseParser::default(), last_seq: query.after })
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let body = self.request(path).await?.into_body().collect().await?.to_bytes();
        serde_json::from_slice(&body).map_err(|e| ClientError::Decode(e.to_string()))
    }

    /// Send a GET, returning the response if it succeeded and the agent's error otherwise
    async fn request(&self, path: &str) -> Result<Response<Incoming>> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|error| ClientError::Connect { path: self.socket.clone(), error })?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(conn);

        let req = Request::get(path)
            .header(hyper::header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .map_err(|e| ClientError::Decode(e.to_string()))?;
        let res = sender.send_request(req).await?;
        let status = res.status();
        if status.is_success() {
            return Ok(res);
        }
        let body = res.into_body().collect().await?.to_bytes();
        let message = serde_json::from_slice::<ApiError>(&body)
            .map(|e| e.error)
            .unwrap_or_else(|_| String::from_utf8_lossy(&body).trim().to_owned());
        Err(match status {
            StatusCode::BAD_REQUEST => ClientError::Rejected(message),
            StatusCode::NOT_FOUND => ClientError::NotFound(message),
            StatusCode::CONFLICT => ClientError::Ambiguous(message),
            _ => ClientError::Status { status, message },
        })
    }
}

fn query_string<T: Serialize>(query: &T) -> Result<String> {
    serde_urlencoded::to_string(query).map_err(|e| ClientError::Decode(e.to_string()))
}

/// The live stream of events, read from the agent's Server-Sent Events
pub struct EventStream {
    body: Incoming,
    parser: SseParser,
    last_seq: Option<u64>,
}

impl EventStream {
    /// The next event, or `None` once the agent has closed the stream
    pub async fn next(&mut self) -> Option<Result<StreamedEvent>> {
        loop {
            if let Some(event) = self.parser.next() {
                if let Ok(e) = &event {
                    self.last_seq = Some(e.seq);
                }
                return Some(event);
            }
            match self.body.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        self.parser.push(&data);
                    }
                }
                Err(e) => return Some(Err(e.into())),
            }
        }
    }

    /// The sequence number of the last event received, where a reconnect resumes
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }
}

/// Reads `event` messages of the Server-Sent Events format: `id` is the sequence number, `data`
/// the event's JSON. Comments (keepalives) and other message types are skipped.
#[derive(Default)]
struct SseParser {
    buf: Vec<u8>,
    id: Option<u64>,
    event: Option<String>,
    data: String,
}

impl SseParser {
    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next complete event in what was pushed so far
    fn next(&mut self) -> Option<Result<StreamedEvent>> {
        while let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            if let Some(event) = self.line(line.trim_end_matches(['\n', '\r'])) {
                return Some(event);
            }
        }
        None
    }

    fn line(&mut self, line: &str) -> Option<Result<StreamedEvent>> {
        if line.is_empty() {
            let (id, event, data) = (self.id.take(), self.event.take(), std::mem::take(&mut self.data));
            if data.is_empty() || event.as_deref().is_some_and(|e| e != "event") {
                return None;
            }
            let Some(seq) = id else {
                return Some(Err(ClientError::Decode("stream message without an id".into())));
            };
            return Some(
                serde_json::from_str(&data)
                    .map(|event| StreamedEvent { seq, event })
                    .map_err(|e| ClientError::Decode(e.to_string())),
            );
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "id" => self.id = value.parse().ok(),
            "event" => self.event = Some(value.to_owned()),
            "data" => {
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(value);
            }
            _ => {}
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oversight_core::event::Category;

    #[test]
    fn parses_server_sent_events_split_anywhere() {
        let a = Event::new("vps-a", "test", Category::Auth, "login");
        let b = Event::new("vps-a", "test", Category::Auth, "logout");
        let text = format!(
            ": keepalive\n\nid: 7\nevent: event\ndata: {}\n\nevent: other\ndata: x\n\nid:8\r\nevent: event\r\ndata: {}\r\n\r\n",
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
        // Byte by byte, so lines and UTF-8 are split across reads
        let mut parser = SseParser::default();
        let mut got = Vec::new();
        for byte in text.as_bytes() {
            parser.push(std::slice::from_ref(byte));
            while let Some(e) = parser.next() {
                got.push(e.unwrap());
            }
        }
        assert_eq!(got, vec![StreamedEvent { seq: 7, event: a }, StreamedEvent { seq: 8, event: b }]);

        let mut parser = SseParser::default();
        parser.push(b"event: event\ndata: {}\n\n");
        assert!(matches!(parser.next(), Some(Err(ClientError::Decode(_)))), "no id");
    }
}
