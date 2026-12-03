//! Pangolin event streaming, received as an HTTP webhook. See "Pangolin event streaming" in
//! `docs/design.md` for Pangolin's delivery behavior this is built around:
//!
//! - **Commit before acknowledging.** A request gets its 200 only after its events are durable; a
//!   failed commit answers 503 so Pangolin sends the batch again.
//! - **At-least-once.** Each row's fingerprint is (host, source, org, log type, row ID), so a
//!   redelivered row is skipped.
//! - **Positions.** The last row ID seen per organization and log table is the source's
//!   checkpoint, committed with each batch.
//! - **Gap detection.** Pangolin drops a destination's backlog after 24 hours of failures. Row IDs
//!   per log table are sequential, so a jump between batches is reported as a `stream.gap` event.
//! - **Allowed HTTP requests are counted, not stored.** They're high volume and not security
//!   events, so they only go into the rollups (as `network` / `request.allowed`); denied ones are
//!   events. Only rows past the stored position are counted, so a redelivery isn't counted twice.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use chrono::{DateTime, Utc};
use oversight_core::config::PangolinWebhookSource;
use oversight_core::event::{Category, Entity, Event, Origin, Outcome, RawRef, Severity};
use oversight_store::{Count, NewRaw, WriteBatch};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::{DbNames, Names, NoNames, open_db};
use crate::{BoxFuture, Source, SourceContext};

/// Largest request body accepted
const MAX_BODY: usize = 16 * 1024 * 1024;

pub struct PangolinWebhook {
    config: PangolinWebhookSource,
    token: String,
}

impl PangolinWebhook {
    /// Reads the token file now, so a missing or empty token fails agent startup
    pub fn new(config: PangolinWebhookSource) -> anyhow::Result<Self> {
        let token = std::fs::read_to_string(&config.token_file)
            .with_context(|| format!("reading token file {}", config.token_file.display()))?
            .trim()
            .to_owned();
        anyhow::ensure!(!token.is_empty(), "token file {} is empty", config.token_file.display());
        Ok(Self { config, token })
    }
}

impl Source for PangolinWebhook {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn run(self: Arc<Self>, ctx: SourceContext) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(async move {
            let positions = match ctx.store.checkpoint(&self.config.id).await? {
                Some(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                    tracing::warn!(source = %self.config.id, "ignoring unreadable checkpoint: {e}");
                    Positions::new()
                }),
                None => Positions::new(),
            };
            let listener = bind(self.config.listen)?;
            tracing::info!(source = %self.config.id, "listening on {}", self.config.listen);
            let shared = Arc::new(Shared { webhook: self.clone(), ctx: ctx.clone(), positions: Mutex::new(positions) });
            axum::serve(listener, router(shared)).with_graceful_shutdown(ctx.shutdown.cancelled_owned()).await?;
            Ok(())
        })
    }
}

/// Bind with `IP_FREEBIND`, so the address can be bound before it exists, e.g. a container
/// bridge's gateway address before podman creates the bridge
fn bind(addr: SocketAddr) -> anyhow::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    match addr {
        SocketAddr::V4(_) => socket.set_freebind_v4(true)?,
        SocketAddr::V6(_) => socket.set_freebind_v6(true)?,
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into()).with_context(|| format!("binding {addr}"))?;
    socket.listen(128)?;
    Ok(tokio::net::TcpListener::from_std(socket.into())?)
}

/// Last row ID seen per `"<org>/<log type>"`, stored as the source's checkpoint. Always kept, even
/// with gap detection off, since counting allowed requests relies on it.
type Positions = BTreeMap<String, i64>;

struct Shared {
    webhook: Arc<PangolinWebhook>,
    ctx: SourceContext,
    /// Held for a whole request, so batches are processed one at a time in arrival order
    positions: Mutex<Positions>,
}

fn router(shared: Arc<Shared>) -> Router {
    Router::new().route("/", post(receive)).layer(DefaultBodyLimit::max(MAX_BODY)).with_state(shared)
}

async fn receive(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> (StatusCode, &'static str) {
    let source = shared.webhook.config.id.clone();
    let auth = headers.get(header::AUTHORIZATION).map(|v| v.as_bytes()).unwrap_or_default();
    let expected = format!("Bearer {}", shared.webhook.token);
    if !constant_time_eq(auth, expected.as_bytes()) {
        tracing::warn!(%source, "rejected a request with a missing or wrong token");
        return (StatusCode::UNAUTHORIZED, "unauthorized\n");
    }

    let items = match parse_body(&body) {
        Ok(items) => items,
        Err(e) => {
            tracing::warn!(%source, "unparseable payload: {e}");
            return (StatusCode::BAD_REQUEST, "unparseable payload\n");
        }
    };
    let content_type =
        headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_owned();

    let received = items.len();
    let mut positions = shared.positions.lock().await;
    let raw = NewRaw::new(&source, content_type, body.to_vec());
    let host = shared.ctx.host.clone();
    let db_path = shared.webhook.config.db_path.clone();
    let (raw_id, recv) = (raw.id, raw.recv);

    let counts = allowed_requests(&host, &source, &items, &positions, recv);
    let mut next_positions = positions.clone();
    let mut gap_events = track_rows(&host, &source, &items, &mut next_positions, recv);
    if !shared.webhook.config.detect_gaps {
        gap_events.clear();
    }
    let checkpoint = (next_positions != *positions)
        .then(|| (source.clone(), serde_json::to_string(&next_positions).expect("positions serialize")));

    let mapped = tokio::task::spawn_blocking({
        let source = source.clone();
        move || {
            let names: Box<dyn Names> = match db_path.as_deref().map(open_db) {
                Some(Ok(conn)) => Box::new(DbNames(conn)),
                Some(Err(e)) => {
                    tracing::warn!(%source, "Pangolin database unavailable, events carry IDs only: {e}");
                    Box::new(NoNames)
                }
                None => Box::new(NoNames),
            };
            let mapper = Mapper { host: &host, source: &source, names: names.as_ref(), raw: Some(raw_id), recv };
            items.iter().filter_map(|item| mapper.map(item)).collect::<Vec<_>>()
        }
    })
    .await;
    let mut events = match mapped {
        Ok(events) => events,
        Err(e) => {
            tracing::error!(%source, "mapping events failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n");
        }
    };
    let allowed = received - events.len();
    let counted = counts.len();
    let gap_count = gap_events.len();
    events.extend(gap_events);

    match shared.ctx.store.write(WriteBatch { raw: Some(raw), events, counts, checkpoint }).await {
        Ok(result) => {
            *positions = next_positions;
            tracing::info!(
                %source,
                "received {received} item(s): {} new event(s), {} already stored, {allowed} allowed request(s) ({counted} new, counted only){}",
                result.inserted,
                result.duplicates,
                if gap_count > 0 { format!(" ({gap_count} stream gap event(s) included)") } else { String::new() },
            );
            (StatusCode::OK, "ok\n")
        }
        Err(e) => {
            tracing::error!(%source, "storing batch failed, Pangolin will resend it: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "storage unavailable\n")
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One element of Pangolin's stream: `{event, timestamp, data}`
#[derive(Debug, Clone, Deserialize)]
pub struct StreamItem {
    /// Log type: `access`, `connection`, `action`, `request`, `aiSession`, ...
    pub event: String,
    /// ISO 8601 time of the row
    #[serde(default)]
    pub timestamp: Option<String>,
    /// The raw audit-log row
    #[serde(default)]
    pub data: Map<String, Value>,
}

/// A body is a JSON array of items, a single item, or NDJSON. Elements that aren't items are
/// skipped; a body that isn't JSON at all is an error.
pub fn parse_body(body: &[u8]) -> Result<Vec<StreamItem>, String> {
    let text = std::str::from_utf8(body).map_err(|e| e.to_string())?;
    let values = match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(values)) => values,
        Ok(value @ Value::Object(_)) => vec![value],
        Ok(_) => return Err("expected a JSON object, array or NDJSON".into()),
        Err(_) => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<Value>)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("not JSON or NDJSON: {e}"))?,
    };
    let total = values.len();
    let items: Vec<StreamItem> = values.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect();
    if items.len() < total {
        tracing::warn!("skipped {} malformed stream item(s)", total - items.len());
    }
    Ok(items)
}

/// Turns stream items into events
pub struct Mapper<'a> {
    pub host: &'a str,
    pub source: &'a str,
    pub names: &'a dyn Names,
    pub raw: Option<RawRef>,
    pub recv: DateTime<Utc>,
}

impl Mapper<'_> {
    /// `None` for rows deliberately not kept (allowed HTTP requests)
    pub fn map(&self, item: &StreamItem) -> Option<Event> {
        let d = &item.data;
        let event = match item.event.as_str() {
            "access" => {
                let allowed = truthy(d.get("action"));
                let mut e = self.base(item, Category::Auth, "access");
                e.outcome = if allowed { Outcome::Success } else { Outcome::Failure };
                e.severity = if allowed { Severity::Notice } else { Severity::Warn };
                e.actor = actor(d, self.names);
                e.target = self.resource(d, &mut e.attrs);
                e.origin = origin(d.get("ip"), d.get("location"));
                copy(d, &mut e.attrs, &[("type", "method"), ("userAgent", "user_agent")]);
                e
            }
            "connection" => {
                let mut e = self.base(item, Category::Network, "connection");
                e.outcome = Outcome::Success;
                e.severity = Severity::Info;
                if let Some(id) = int(d, "clientId") {
                    e.actor =
                        Some(Entity { kind: "client".into(), id: Some(id.to_string()), name: self.names.client(id) });
                }
                if let Some(user_id) = str_(d, "userId") {
                    e.attrs.insert("user".into(), json!({ "id": user_id, "name": self.names.user(user_id) }));
                }
                e.target = self.resource(d, &mut e.attrs);
                e.origin = str_(d, "clientEndpoint")
                    .and_then(endpoint_ip)
                    .map(|ip| Origin { ip: Some(ip), ..Default::default() });
                copy(
                    d,
                    &mut e.attrs,
                    &[
                        ("protocol", "protocol"),
                        ("sourceAddr", "source_addr"),
                        ("destAddr", "dest_addr"),
                        ("clientEndpoint", "client_endpoint"),
                        ("sessionId", "session_id"),
                        ("siteId", "site_id"),
                        ("endedAt", "ended_at"),
                        ("bytesTx", "bytes_tx"),
                        ("bytesRx", "bytes_rx"),
                    ],
                );
                e
            }
            "action" => {
                let name = str_(d, "action").unwrap_or("unknown");
                let mut e = self.base(item, Category::Config, format!("admin.{name}"));
                e.outcome = Outcome::Success;
                e.severity = Severity::Notice;
                e.actor = actor(d, self.names);
                e
            }
            "request" => {
                if truthy(d.get("action")) {
                    return None;
                }
                let mut e = self.base(item, Category::Security, "request.denied");
                e.outcome = Outcome::Failure;
                e.severity = Severity::Info;
                e.actor = actor(d, self.names);
                e.target = self.resource(d, &mut e.attrs);
                e.origin = origin(d.get("ip"), d.get("location"));
                copy(
                    d,
                    &mut e.attrs,
                    &[
                        ("reason", "reason"),
                        ("method", "method"),
                        ("scheme", "scheme"),
                        ("host", "host"),
                        ("path", "path"),
                        ("userAgent", "user_agent"),
                        ("tls", "tls"),
                    ],
                );
                e
            }
            other => {
                // A log type this agent doesn't know yet: keep everything so nothing is lost
                let mut e = self.base(item, Category::Other("pangolin".into()), other);
                e.attrs.insert("data".into(), Value::Object(d.clone()));
                e
            }
        };
        Some(event)
    }

    /// An event with the fields every log type shares
    fn base(&self, item: &StreamItem, category: Category, action: impl Into<String>) -> Event {
        let d = &item.data;
        let mut e = Event::new(self.host, self.source, category, action);
        e.recv = self.recv;
        e.ts = row_time(item).unwrap_or(self.recv);
        e.raw_ref = self.raw;
        let org = str_(d, "orgId").unwrap_or("");
        if let Some(id) = int(d, "id") {
            e.fingerprint = Some(format!("{}/{}/{}/{}/{}", self.host, self.source, org, item.event, id));
            e.attrs.insert("log_id".into(), id.into());
        }
        if !org.is_empty() {
            e.attrs.insert("org_id".into(), org.into());
        }
        if let Some(meta) = d.get("metadata").filter(|v| !v.is_null()) {
            // Usually a JSON document stored as text
            let parsed = meta.as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_else(|| meta.clone());
            e.attrs.insert("metadata".into(), parsed);
        }
        e
    }

    /// The row's public or private resource as a target entity
    fn resource(&self, d: &Map<String, Value>, attrs: &mut Map<String, Value>) -> Option<Entity> {
        if let Some(id) = int(d, "resourceId") {
            let found = self.names.resource(id);
            if let Some(domain) = found.as_ref().and_then(|(_, domain)| domain.clone()) {
                attrs.insert("resource_domain".into(), domain.into());
            }
            return Some(Entity {
                kind: "resource".into(),
                id: Some(id.to_string()),
                name: found.map(|(name, _)| name),
            });
        }
        int(d, "siteResourceId").map(|id| Entity {
            kind: "site_resource".into(),
            id: Some(id.to_string()),
            name: self.names.site_resource(id),
        })
    }
}

/// Who did it: an API key, a user, or nobody (anonymous)
fn actor(d: &Map<String, Value>, names: &dyn Names) -> Option<Entity> {
    let id = str_(d, "actorId");
    let name = str_(d, "actor");
    if str_(d, "actorType") == Some("apiKey") {
        return Some(Entity { kind: "apikey".into(), id: id.map(Into::into), name: name.map(Into::into) });
    }
    if id.is_none() && name.is_none() {
        return None;
    }
    let name = name.map(Into::into).or_else(|| id.and_then(|id| names.user(id)));
    Some(Entity { kind: "user".into(), id: id.map(Into::into), name })
}

fn origin(ip: Option<&Value>, location: Option<&Value>) -> Option<Origin> {
    let ip = ip.and_then(Value::as_str).and_then(|s| s.parse::<IpAddr>().ok());
    let country = location.and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
    (ip.is_some() || country.is_some()).then_some(Origin { ip, country, asn: None })
}

/// The IP of an `ip:port` or `[ipv6]:port` endpoint, or of a bare IP
fn endpoint_ip(s: &str) -> Option<IpAddr> {
    s.parse::<SocketAddr>().map(|a| a.ip()).or_else(|_| s.parse::<IpAddr>()).ok()
}

/// When the row happened: its own epoch-seconds column, else the stream's ISO timestamp
fn row_time(item: &StreamItem) -> Option<DateTime<Utc>> {
    let column = if item.event == "connection" { "startedAt" } else { "timestamp" };
    int(&item.data, column)
        .filter(|s| *s > 0)
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .or_else(|| item.timestamp.as_deref().and_then(|t| DateTime::parse_from_rfc3339(t).ok()).map(|t| t.to_utc()))
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(s)) => matches!(s.as_str(), "1" | "true"),
        _ => false,
    }
}

fn int(d: &Map<String, Value>, key: &str) -> Option<i64> {
    match d.get(key)? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn str_<'a>(d: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    d.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Copy the non-null columns `(from, to)` into `attrs`
fn copy(d: &Map<String, Value>, attrs: &mut Map<String, Value>, keys: &[(&str, &str)]) {
    for (from, to) in keys {
        if let Some(v) = d.get(*from).filter(|v| !v.is_null()) {
            attrs.insert((*to).into(), v.clone());
        }
    }
}

/// Rollup counts for the allowed requests in a batch that are past `positions` (the positions
/// before this batch), so rows already counted in an earlier delivery are skipped. Rows without an
/// ID can't be told apart and are always counted.
fn allowed_requests(
    host: &str,
    source: &str,
    rows: &[StreamItem],
    positions: &Positions,
    recv: DateTime<Utc>,
) -> Vec<Count> {
    rows.iter()
        .filter(|item| item.event == "request" && truthy(item.data.get("action")))
        .filter(|item| {
            let key = format!("{}/{}", str_(&item.data, "orgId").unwrap_or(""), item.event);
            match (int(&item.data, "id"), positions.get(&key)) {
                (Some(id), Some(&last)) => id > last,
                _ => true,
            }
        })
        .map(|item| Count {
            ts: row_time(item).unwrap_or(recv),
            host: host.into(),
            source: source.into(),
            category: Category::Network,
            action: "request.allowed".into(),
            outcome: Outcome::Success,
            severity: Severity::Debug,
            n: 1,
        })
        .collect()
}

/// Record the row IDs of a batch in `state`, returning a `stream.gap` event for each log table
/// whose IDs jumped past the last one seen
fn track_rows(host: &str, source: &str, rows: &[StreamItem], state: &mut Positions, recv: DateTime<Utc>) -> Vec<Event> {
    let mut batch: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for item in rows {
        let Some(id) = int(&item.data, "id") else { continue };
        let key = format!("{}/{}", str_(&item.data, "orgId").unwrap_or(""), item.event);
        let range = batch.entry(key).or_insert((id, id));
        range.0 = range.0.min(id);
        range.1 = range.1.max(id);
    }

    let mut events = Vec::new();
    for (key, (min, max)) in batch {
        if let Some(&last) = state.get(&key)
            && min > last + 1
        {
            let (org, log_type) = key.split_once('/').unwrap_or(("", &key));
            let mut e = Event::new(host, source, Category::System, "stream.gap");
            e.ts = recv;
            e.recv = recv;
            e.outcome = Outcome::Failure;
            e.severity = Severity::Warn;
            e.fingerprint = Some(format!("{host}/{source}/gap/{key}/{last}-{min}"));
            e.attrs.insert("log_type".into(), log_type.into());
            if !org.is_empty() {
                e.attrs.insert("org_id".into(), org.into());
            }
            e.attrs.insert("last_id".into(), last.into());
            e.attrs.insert("next_id".into(), min.into());
            e.attrs.insert("missing".into(), (min - last - 1).into());
            events.push(e);
        }
        let last = state.entry(key).or_insert(max);
        *last = (*last).max(max);
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pangolin::testdb;
    use axum::body::Body;
    use axum::http::Request;
    use oversight_core::api::EventQuery;
    use oversight_store::Store;
    use tokio_util::sync::CancellationToken;
    use tower::ServiceExt;

    /// A synthetic batch shaped like Pangolin's default JSON array payload. Not a recording: the
    /// row columns follow Pangolin's audit-log tables, values are placeholders.
    const SAMPLE: &str = include_str!("../../tests/fixtures/pangolin-batch.json");

    fn items() -> Vec<StreamItem> {
        parse_body(SAMPLE.as_bytes()).unwrap()
    }

    fn map_all(names: &dyn Names) -> Vec<Event> {
        let mapper = Mapper { host: "vps-a", source: "pangolin", names, raw: None, recv: Utc::now() };
        items().iter().filter_map(|i| mapper.map(i)).collect()
    }

    #[test]
    fn parses_array_object_and_ndjson() {
        assert_eq!(items().len(), 6);
        let one = r#"{"event":"access","timestamp":"2026-01-01T00:00:00.000Z","data":{"id":1}}"#;
        assert_eq!(parse_body(one.as_bytes()).unwrap().len(), 1);
        let ndjson = format!("{one}\n\n{one}\n");
        assert_eq!(parse_body(ndjson.as_bytes()).unwrap().len(), 2);
        assert!(parse_body(b"not json").is_err());
        assert!(parse_body(b"42").is_err());
        // Elements without an `event` are skipped, not fatal
        assert_eq!(parse_body(br#"[{"nope":1}, {"event":"access"}]"#).unwrap().len(), 1);
    }

    #[test]
    fn maps_each_log_type() {
        let events = map_all(&NoNames);
        // The allowed request is dropped
        assert_eq!(events.len(), 5);
        let by_action = |a: &str| events.iter().find(|e| e.action == a).unwrap_or_else(|| panic!("no {a}"));

        let allowed = events.iter().find(|e| e.action == "access" && e.outcome == Outcome::Success).unwrap();
        assert_eq!(allowed.category, Category::Auth);
        assert_eq!(allowed.severity, Severity::Notice);
        assert_eq!(allowed.actor.as_ref().unwrap().name.as_deref(), Some("alice"));
        assert_eq!(allowed.origin.as_ref().unwrap().ip, Some("198.51.100.7".parse().unwrap()));
        assert_eq!(allowed.origin.as_ref().unwrap().country.as_deref(), Some("US"));
        assert_eq!(allowed.attrs["method"], "login");
        assert_eq!(allowed.fingerprint.as_deref(), Some("vps-a/pangolin/org-1/access/101"));
        assert_eq!(allowed.ts, DateTime::from_timestamp(1_790_000_000, 0).unwrap());

        let denied = events.iter().find(|e| e.action == "access" && e.outcome == Outcome::Failure).unwrap();
        assert_eq!(denied.severity, Severity::Warn);
        assert!(denied.actor.is_none(), "anonymous");

        let conn = by_action("connection");
        assert_eq!(conn.category, Category::Network);
        assert_eq!(conn.actor.as_ref().unwrap().kind, "client");
        assert_eq!(conn.target.as_ref().unwrap().kind, "site_resource");
        assert_eq!(conn.origin.as_ref().unwrap().ip, Some("203.0.113.20".parse().unwrap()));
        assert_eq!(conn.attrs["protocol"], "tcp");
        assert_eq!(conn.ts, DateTime::from_timestamp(1_790_000_100, 0).unwrap());

        let admin = by_action("admin.createResource");
        assert_eq!(admin.category, Category::Config);
        assert_eq!(admin.attrs["metadata"]["resourceId"], 7);

        let request = by_action("request.denied");
        assert_eq!(request.category, Category::Security);
        assert_eq!(request.attrs["path"], "/wp-login.php");
    }

    #[test]
    fn looks_up_names() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        drop(testdb::create(&db));
        let names = DbNames(open_db(&db).unwrap());
        let events = map_all(&names);

        let allowed = events.iter().find(|e| e.action == "access" && e.outcome == Outcome::Success).unwrap();
        let target = allowed.target.as_ref().unwrap();
        assert_eq!(target.name.as_deref(), Some("Cloud"));
        assert_eq!(allowed.attrs["resource_domain"], "cloud.example.com");

        let conn = events.iter().find(|e| e.action == "connection").unwrap();
        assert_eq!(conn.actor.as_ref().unwrap().name.as_deref(), Some("alice-laptop"));
        assert_eq!(conn.attrs["user"]["name"], "alice");
        assert_eq!(conn.target.as_ref().unwrap().name.as_deref(), Some("NAS share"));
    }

    #[test]
    fn unknown_log_types_are_kept_whole() {
        let item =
            parse_body(br#"{"event":"aiSession","timestamp":"2026-01-01T00:00:00Z","data":{"id":5,"x":1}}"#).unwrap();
        let mapper = Mapper { host: "vps-a", source: "pangolin", names: &NoNames, raw: None, recv: Utc::now() };
        let e = mapper.map(&item[0]).unwrap();
        assert_eq!(e.category, Category::Other("pangolin".into()));
        assert_eq!(e.action, "aiSession");
        assert_eq!(e.attrs["data"]["x"], 1);
        assert_eq!(e.ts, DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap());
    }

    #[test]
    fn detects_gaps_between_batches() {
        let mut state = Positions::new();
        let batch = |ids: &[i64]| -> Vec<StreamItem> {
            ids.iter()
                .map(|id| {
                    serde_json::from_value(json!({"event": "access", "data": {"id": id, "orgId": "org-1"}})).unwrap()
                })
                .collect()
        };
        let now = Utc::now();
        assert!(track_rows("vps-a", "p", &batch(&[1, 2, 3]), &mut state, now).is_empty(), "first batch");
        assert!(track_rows("vps-a", "p", &batch(&[4, 5]), &mut state, now).is_empty(), "contiguous");
        assert!(track_rows("vps-a", "p", &batch(&[3, 4]), &mut state, now).is_empty(), "redelivery");
        let gaps = track_rows("vps-a", "p", &batch(&[9]), &mut state, now);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].action, "stream.gap");
        assert_eq!(gaps[0].attrs["missing"], 3);
        assert_eq!(gaps[0].attrs["log_type"], "access");
        assert_eq!(state["org-1/access"], 9);
    }

    async fn server(dir: &std::path::Path, detect_gaps: bool) -> (Router, Store) {
        let token = dir.join("token");
        std::fs::write(&token, "s3cret\n").unwrap();
        let config = PangolinWebhookSource {
            id: "pangolin".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            token_file: token,
            db_path: None,
            detect_gaps,
        };
        let store = Store::open(dir.join("events.db")).unwrap();
        let ctx = SourceContext { host: "vps-a".into(), store: store.clone(), shutdown: CancellationToken::new() };
        let webhook = Arc::new(PangolinWebhook::new(config).unwrap());
        let shared = Arc::new(Shared { webhook, ctx, positions: Mutex::new(Positions::new()) });
        (router(shared), store)
    }

    fn post(token: &str, body: &str) -> Request<Body> {
        Request::post("/")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    #[tokio::test]
    async fn stores_a_batch_once() {
        let dir = tempfile::tempdir().unwrap();
        let (app, store) = server(dir.path(), true).await;

        let res = app.clone().oneshot(post("s3cret", SAMPLE)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let stored = store.events(EventQuery::default()).await.unwrap().events;
        assert_eq!(stored.len(), 5);
        assert!(stored.iter().all(|e| e.raw_ref.is_some()));

        // Pangolin resends after a lost response: nothing new
        let res = app.oneshot(post("s3cret", SAMPLE)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(store.events(EventQuery::default()).await.unwrap().events.len(), 5);
        assert!(store.checkpoint("pangolin").await.unwrap().unwrap().contains("org-1/access"));
    }

    #[tokio::test]
    async fn rejects_bad_tokens_and_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let (app, store) = server(dir.path(), true).await;
        assert_eq!(app.clone().oneshot(post("wrong", SAMPLE)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let no_auth = Request::post("/").body(Body::from(SAMPLE)).unwrap();
        assert_eq!(app.clone().oneshot(no_auth).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(app.oneshot(post("s3cret", "{oops")).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert!(store.events(EventQuery::default()).await.unwrap().events.is_empty());
    }

    #[tokio::test]
    async fn reports_a_gap_after_missing_rows() {
        let dir = tempfile::tempdir().unwrap();
        let (app, store) = server(dir.path(), true).await;
        let row =
            |id: i64| json!([{"event": "action", "data": {"id": id, "orgId": "org-1", "action": "x"}}]).to_string();
        app.clone().oneshot(post("s3cret", &row(1))).await.unwrap();
        app.oneshot(post("s3cret", &row(50))).await.unwrap();
        let q = EventQuery {
            filter: oversight_core::api::EventFilter { action: Some("stream.gap".into()), ..Default::default() },
            ..Default::default()
        };
        let gaps = store.events(q).await.unwrap().events;
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].attrs["missing"], 48);
    }

    async fn allowed_total(store: &Store) -> u64 {
        let q = oversight_core::api::StatsQuery {
            filter: oversight_core::api::EventFilter {
                action: Some("request.allowed".into()),
                since: Some(DateTime::from_timestamp(1_789_990_000, 0).unwrap()),
                ..Default::default()
            },
            bucket: Some(oversight_core::api::Bucket::Day),
            ..Default::default()
        };
        store.stats(q).await.unwrap().total
    }

    #[tokio::test]
    async fn counts_allowed_requests_once() {
        for detect_gaps in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (app, store) = server(dir.path(), detect_gaps).await;
            assert_eq!(app.clone().oneshot(post("s3cret", SAMPLE)).await.unwrap().status(), StatusCode::OK);
            assert_eq!(allowed_total(&store).await, 1);
            // A redelivery isn't counted again
            assert_eq!(app.clone().oneshot(post("s3cret", SAMPLE)).await.unwrap().status(), StatusCode::OK);
            assert_eq!(allowed_total(&store).await, 1, "detect_gaps {detect_gaps}");

            // Newer rows are, and a jump only raises a gap event with detection on
            let row = |id: i64| json!({"event": "request", "data": {"id": id, "orgId": "org-1", "action": 1, "timestamp": 1_790_000_400}});
            let body = json!([row(2003), row(2010)]).to_string();
            app.oneshot(post("s3cret", &body)).await.unwrap();
            assert_eq!(allowed_total(&store).await, 3);
            let gaps = store
                .events(EventQuery {
                    filter: oversight_core::api::EventFilter {
                        action: Some("stream.gap".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .await
                .unwrap()
                .events;
            assert_eq!(gaps.len(), 0, "rows 2003 and 2010 follow 2002 in one batch: no jump between batches");
            assert!(store.checkpoint("pangolin").await.unwrap().unwrap().contains("\"org-1/request\":2010"));
        }
    }

    #[test]
    fn empty_token_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "  \n").unwrap();
        let config = PangolinWebhookSource {
            id: "p".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            token_file: token,
            db_path: None,
            detect_gaps: true,
        };
        assert!(PangolinWebhook::new(config).is_err());
    }
}
