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
//! - **Denied requests are capped** per hour, since anyone on the internet can cause them. Past the
//!   cap they're only counted, and a `request.flood` event marks the hour.
//! - **Redacted before storing.** Credentials are removed from every row (see [`crate::redact`]),
//!   and the stored payload holds only the rows that became events.
//! - **Authenticated first.** The token is checked before any of the body is read.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as SyncMutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use chrono::{DateTime, Utc};
use oversight_core::config::PangolinWebhookSource;
use oversight_core::event::{Category, Entity, Event, Origin, Outcome, RawRef, Severity};
use oversight_store::{Count, NewRaw, WriteBatch};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::db::{Ids, Names, PangolinDb};
use crate::{BoxFuture, Source, SourceContext, http, redact};

/// Largest request body accepted
const MAX_BODY: usize = 16 * 1024 * 1024;

/// How often rejected tokens are logged at most, so they can't flood the log
const REJECTED_LOG: Duration = Duration::from_secs(60);

/// Hours whose denied requests are remembered as counted, newest first. Longer than the 24 hours
/// Pangolin keeps resending for.
const DENIED_HOURS: usize = 48;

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
            let progress = match ctx.store.checkpoint(&self.config.id).await? {
                Some(text) => Progress::parse(&text).unwrap_or_else(|e| {
                    tracing::warn!(source = %self.config.id, "ignoring unreadable checkpoint: {e}");
                    Progress::default()
                }),
                None => Progress::default(),
            };
            let listener = bind(self.config.listen)?;
            tracing::info!(source = %self.config.id, "listening on {}", self.config.listen);
            let app = router(Arc::new(Shared::new(self.clone(), ctx.clone(), progress)));
            http::serve(listener, app, http::Limits::default(), ctx.shutdown).await;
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

/// Last row ID seen per `"<org>/<log type>"`. Always kept, even with gap detection off, since
/// counting allowed requests relies on it.
type Positions = BTreeMap<String, i64>;

/// The source's checkpoint
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    rows: Positions,
    /// Denied requests stored as events per hour (Unix time / 3600)
    #[serde(default)]
    denied: BTreeMap<i64, u32>,
}

impl Progress {
    /// Before 0.4.0 the checkpoint was just the positions
    fn parse(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text).or_else(|e| match serde_json::from_str(text) {
            Ok(rows) => Ok(Self { rows, ..Default::default() }),
            Err(_) => Err(e),
        })
    }
}

struct Shared {
    webhook: Arc<PangolinWebhook>,
    ctx: SourceContext,
    /// Held for a whole request, so batches are processed one at a time in arrival order
    progress: Mutex<Progress>,
    /// When a rejected token was last logged, and how many were rejected since
    rejected: SyncMutex<(Option<Instant>, u64)>,
}

impl Shared {
    fn new(webhook: Arc<PangolinWebhook>, ctx: SourceContext, progress: Progress) -> Self {
        Self { webhook, ctx, progress: Mutex::new(progress), rejected: SyncMutex::new((None, 0)) }
    }

    fn log_rejected(&self) {
        let mut rejected = self.rejected.lock().expect("rejected lock");
        rejected.1 += 1;
        if rejected.0.is_none_or(|last| last.elapsed() >= REJECTED_LOG) {
            let source = &self.webhook.config.id;
            tracing::warn!(%source, "rejected {} request(s) with a missing or wrong token", rejected.1);
            *rejected = (Some(Instant::now()), 0);
        }
    }
}

fn router(shared: Arc<Shared>) -> Router {
    Router::new().route("/", post(receive)).with_state(shared)
}

async fn receive(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> (StatusCode, &'static str) {
    let source = shared.webhook.config.id.clone();
    let auth = headers.get(header::AUTHORIZATION).map(|v| v.as_bytes()).unwrap_or_default();
    let expected = format!("Bearer {}", shared.webhook.token);
    if !constant_time_eq(auth, expected.as_bytes()) {
        shared.log_rejected();
        return (StatusCode::UNAUTHORIZED, "unauthorized\n");
    }

    let Ok(body) = axum::body::to_bytes(body, MAX_BODY).await else {
        tracing::warn!(%source, "payload incomplete or larger than {MAX_BODY} bytes");
        return (StatusCode::PAYLOAD_TOO_LARGE, "payload incomplete or too large\n");
    };
    let mut items = match parse_body(&body) {
        Ok(items) => items,
        Err(e) => {
            tracing::warn!(%source, "unparseable payload: {e}");
            return (StatusCode::BAD_REQUEST, "unparseable payload\n");
        }
    };
    // Nothing below sees the credentials a row may have carried
    drop(body);
    for item in &mut items {
        redact::object(&mut item.data);
        redact::object(&mut item.rest);
    }

    let received = items.len();
    let mut progress = shared.progress.lock().await;
    let config = &shared.webhook.config;
    let host = &shared.ctx.host;
    let recv = Utc::now();

    let mut next = progress.clone();
    let mut counts = allowed_requests(host, &source, &items, &progress.rows, recv);
    let counted = counts.len();
    // From all rows, including those dropped below
    let mut own_events = track_rows(host, &source, &items, &mut next.rows, recv);
    if !config.detect_gaps {
        own_events.clear();
    }
    let gaps = own_events.len();
    items.retain(|item| !is_allowed_request(item));
    let allowed = received - items.len();
    let capped =
        cap_denied(host, &source, &mut items, &progress.rows, &mut next.denied, config.max_denied_per_hour, recv);
    let over_cap = received - allowed - items.len();
    counts.extend(capped.counts);
    own_events.extend(capped.flood);

    let names = lookup_names(config, &items).await;
    let raw = (!items.is_empty()).then(|| {
        let body = serde_json::to_vec(&items).expect("stream items serialize");
        NewRaw::new(&source, "application/json", body)
    });
    let mapper = Mapper { host, source: &source, names: &names, raw: raw.as_ref().map(|r| r.id), recv };
    let mut events: Vec<Event> = items.iter().filter_map(|item| mapper.map(item)).collect();
    events.extend(own_events);
    let checkpoint =
        (next != *progress).then(|| (source.clone(), serde_json::to_string(&next).expect("progress serializes")));

    match shared.ctx.store.write(WriteBatch { raw, events, counts, checkpoint }).await {
        Ok(result) => {
            *progress = next;
            tracing::info!(
                %source,
                "received {received} item(s): {} new event(s), {} already stored, {allowed} allowed request(s) ({counted} new, counted only){}{}",
                result.inserted,
                result.duplicates,
                if over_cap > 0 { format!(", {over_cap} denied request(s) over the hourly cap") } else { String::new() },
                if gaps > 0 { format!(" ({gaps} stream gap event(s) included)") } else { String::new() },
            );
            (StatusCode::OK, "ok\n")
        }
        Err(e) => {
            tracing::error!(%source, "storing batch failed, Pangolin will resend it: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "storage unavailable\n")
        }
    }
}

/// Names for the IDs in a batch. Without them events carry IDs only.
async fn lookup_names(config: &PangolinWebhookSource, items: &[StreamItem]) -> Names {
    let ids = ids(items);
    let Some(db) = PangolinDb::from_config(&config.db_path, &config.db_socket).filter(|_| !ids.is_empty()) else {
        return Names::default();
    };
    db.names(ids).await.unwrap_or_else(|e| {
        tracing::warn!(source = %config.id, "Pangolin database unavailable, events carry IDs only: {e}");
        Names::default()
    })
}

/// The IDs in a batch that [`Mapper`] may want names for
fn ids(items: &[StreamItem]) -> Ids {
    let mut ids = Ids::default();
    for d in items.iter().map(|item| &item.data) {
        ids.resources.extend(int(d, "resourceId"));
        ids.site_resources.extend(int(d, "siteResourceId"));
        ids.clients.extend(int(d, "clientId"));
        ids.users.extend(str_(d, "userId").map(str::to_owned));
        if str_(d, "actor").is_none() {
            ids.users.extend(str_(d, "actorId").map(str::to_owned));
        }
    }
    ids
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One element of Pangolin's stream: `{event, timestamp, data}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamItem {
    /// Log type: `access`, `connection`, `action`, `request`, `aiSession`, ...
    pub event: String,
    /// ISO 8601 time of the row
    #[serde(default)]
    pub timestamp: Option<String>,
    /// The raw audit-log row
    #[serde(default)]
    pub data: Map<String, Value>,
    /// Anything else in the element
    #[serde(flatten)]
    pub rest: Map<String, Value>,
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
    pub names: &'a Names,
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
                if is_allowed_request(item) {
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
            let found = self.names.resources.get(&id);
            if let Some(domain) = found.and_then(|r| r.domain.clone()) {
                attrs.insert("resource_domain".into(), domain.into());
            }
            return Some(Entity {
                kind: "resource".into(),
                id: Some(id.to_string()),
                name: found.map(|r| r.name.clone()),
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
fn actor(d: &Map<String, Value>, names: &Names) -> Option<Entity> {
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

fn is_allowed_request(item: &StreamItem) -> bool {
    item.event == "request" && truthy(item.data.get("action"))
}

fn is_denied_request(item: &StreamItem) -> bool {
    item.event == "request" && !truthy(item.data.get("action"))
}

/// The row's key in [`Positions`]
fn position_key(item: &StreamItem) -> String {
    format!("{}/{}", str_(&item.data, "orgId").unwrap_or(""), item.event)
}

/// Whether the row was part of an earlier batch. A row without an ID can't be told apart and
/// counts as new.
fn is_known(item: &StreamItem, positions: &Positions) -> bool {
    match (int(&item.data, "id"), positions.get(&position_key(item))) {
        (Some(id), Some(&last)) => id <= last,
        _ => false,
    }
}

/// What [`cap_denied`] did with the rows over the cap
#[derive(Default)]
struct Capped {
    counts: Vec<Count>,
    /// One `request.flood` per hour over the cap. Repeated with every batch, stored once.
    flood: Vec<Event>,
}

/// Keep at most `max` denied requests per hour (by when they happened) in `items`. The rest are
/// removed and counted, unless they're a redelivery. `stored` is how many were kept per hour; an
/// hour that's full has already stored or counted every row seen before.
fn cap_denied(
    host: &str,
    source: &str,
    items: &mut Vec<StreamItem>,
    positions: &Positions,
    stored: &mut BTreeMap<i64, u32>,
    max: u32,
    recv: DateTime<Utc>,
) -> Capped {
    let mut capped = Capped::default();
    items.retain(|item| {
        if !is_denied_request(item) {
            return true;
        }
        let ts = row_time(item).unwrap_or(recv);
        let hour = ts.timestamp().div_euclid(3600);
        let known = is_known(item, positions);
        let n = stored.get(&hour).copied().unwrap_or(0);
        if n < max {
            if !known {
                stored.insert(hour, n + 1);
            }
            return true;
        }
        if !known {
            capped.counts.push(Count {
                ts,
                host: host.into(),
                source: source.into(),
                category: Category::Security,
                action: "request.denied".into(),
                outcome: Outcome::Failure,
                severity: Severity::Info,
                n: 1,
            });
            let fingerprint = format!("{host}/{source}/flood/{hour}");
            if !capped.flood.iter().any(|e| e.fingerprint.as_deref() == Some(&fingerprint)) {
                let mut e = Event::new(host, source, Category::Security, "request.flood");
                e.ts = ts;
                e.recv = recv;
                e.outcome = Outcome::Failure;
                e.severity = Severity::Warn;
                e.fingerprint = Some(fingerprint);
                e.attrs.insert("max_per_hour".into(), max.into());
                capped.flood.push(e);
            }
        }
        false
    });
    while stored.len() > DENIED_HOURS {
        stored.pop_first();
    }
    capped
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
        .filter(|item| is_allowed_request(item) && !is_known(item, positions))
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
        let range = batch.entry(position_key(item)).or_insert((id, id));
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

    fn map_all(names: &Names) -> Vec<Event> {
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
        let events = map_all(&Names::default());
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

    #[tokio::test]
    async fn looks_up_names() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        drop(testdb::create(&db));
        let names = PangolinDb::File(db).names(ids(&items())).await.unwrap();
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
        let mapper =
            Mapper { host: "vps-a", source: "pangolin", names: &Names::default(), raw: None, recv: Utc::now() };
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
        server_with(dir, |c| c.detect_gaps = detect_gaps).await
    }

    /// A server resuming from the checkpoint in `dir`, if any
    async fn server_with(dir: &std::path::Path, edit: impl FnOnce(&mut PangolinWebhookSource)) -> (Router, Store) {
        let token = dir.join("token");
        std::fs::write(&token, "s3cret\n").unwrap();
        let mut config = PangolinWebhookSource {
            id: "pangolin".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            token_file: token,
            db_path: None,
            db_socket: None,
            detect_gaps: true,
            max_denied_per_hour: 1000,
        };
        edit(&mut config);
        let store = Store::open(dir.join("events.db")).unwrap();
        let ctx = SourceContext { host: "vps-a".into(), store: store.clone(), shutdown: CancellationToken::new() };
        let webhook = Arc::new(PangolinWebhook::new(config).unwrap());
        let progress = match store.checkpoint("pangolin").await.unwrap() {
            Some(text) => Progress::parse(&text).unwrap(),
            None => Progress::default(),
        };
        (router(Arc::new(Shared::new(webhook, ctx, progress))), store)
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
    async fn checks_the_token_before_reading_the_body() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _store) = server(dir.path(), true).await;
        // A body that never arrives and fails the test if polled
        let body = || {
            Body::from_stream(futures_util::stream::once(async {
                panic!("body was read") as Result<Vec<u8>, std::io::Error>
            }))
        };
        let req = Request::post("/").header(header::AUTHORIZATION, "Bearer wrong").body(body()).unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let huge = "x".repeat(MAX_BODY + 1);
        assert_eq!(app.oneshot(post("s3cret", &huge)).await.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn stores_no_credentials_and_only_rows_kept_as_events() {
        let dir = tempfile::tempdir().unwrap();
        let (app, store) = server(dir.path(), true).await;
        let row = |event: &str, id: i64, extra: Value| {
            let mut data = json!({"id": id, "orgId": "org-1"});
            data.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            json!({"event": event, "data": data, "token": "s3cr3t-a"})
        };
        let batch = json!([
            row(
                "request",
                1,
                json!({"action": 0, "path": "/x", "query": "t=s3cr3t-b", "headers": "{\"cookie\":\"s3cr3t-c\"}",
                "originalRequestURL": "https://cloud.example.com/x?t=s3cr3t-d", "metadata": "{\"password\":\"s3cr3t-e\"}"})
            ),
            row("request", 2, json!({"action": 1, "path": "/private-page"})),
            row("aiSession", 3, json!({"api_key": "s3cr3t-f", "model": "m"})),
        ]);
        assert_eq!(app.oneshot(post("s3cret", &batch.to_string())).await.unwrap().status(), StatusCode::OK);

        let events = store.events(EventQuery::default()).await.unwrap().events;
        assert_eq!(events.len(), 2);
        for e in events {
            let oversight_store::Lookup::Found(detail) = store.event(&e.id.to_string()).await.unwrap() else {
                panic!("stored")
            };
            let all = serde_json::to_string(&detail).unwrap();
            assert!(!all.contains("s3cr3t"), "{all}");
            assert!(all.contains("[redacted]"));
            assert!(!all.contains("/private-page"), "allowed requests aren't in the stored payload");
        }
        let found = store.events(EventQuery { q: Some("s3cr3t".into()), ..Default::default() }).await.unwrap();
        assert!(found.events.is_empty(), "not searchable either");
    }

    #[tokio::test]
    async fn caps_denied_requests_per_hour() {
        let dir = tempfile::tempdir().unwrap();
        let cap = |c: &mut PangolinWebhookSource| c.max_denied_per_hour = 5;
        let batch = |ids: std::ops::Range<i64>, ts: i64| {
            let rows: Vec<Value> = ids
                .map(|id| json!({"event": "request", "data": {"id": id, "orgId": "org-1", "action": 0, "timestamp": ts}}))
                .collect();
            json!(rows).to_string()
        };
        let hour = 1_790_002_800;
        let check = async |store: &Store, stored: usize, total: u64, floods: usize| {
            let events = store.events(EventQuery { limit: Some(1000), ..Default::default() }).await.unwrap().events;
            let n = |action: &str| events.iter().filter(|e| e.action == action).count();
            assert_eq!((n("request.denied"), n("request.flood")), (stored, floods));
            let q = oversight_core::api::StatsQuery {
                filter: oversight_core::api::EventFilter {
                    action: Some("request.denied".into()),
                    since: DateTime::from_timestamp(hour - 7200, 0),
                    until: DateTime::from_timestamp(hour + 7200, 0),
                    ..Default::default()
                },
                bucket: Some(oversight_core::api::Bucket::Hour),
                ..Default::default()
            };
            assert_eq!(store.stats(q).await.unwrap().total, total, "every request is counted once");
        };

        let (app, store) = server_with(dir.path(), cap).await;
        let send = async |app: &Router, body: String| {
            assert_eq!(app.clone().oneshot(post("s3cret", &body)).await.unwrap().status(), StatusCode::OK);
        };
        send(&app, batch(1..5, hour)).await;
        check(&store, 4, 4, 0).await;
        send(&app, batch(5..11, hour + 60)).await;
        check(&store, 5, 10, 1).await;
        send(&app, batch(11..21, hour + 120)).await;
        check(&store, 5, 20, 1).await;
        // Redelivered: neither stored nor counted again, also after a restart
        send(&app, batch(1..21, hour)).await;
        check(&store, 5, 20, 1).await;
        drop((app, store));
        let (app, store) = server_with(dir.path(), cap).await;
        send(&app, batch(1..21, hour)).await;
        check(&store, 5, 20, 1).await;
        // The next hour starts over
        send(&app, batch(21..24, hour + 3600)).await;
        check(&store, 8, 23, 1).await;
    }

    #[test]
    fn reads_checkpoints_from_before_the_cap() {
        let p = Progress::parse(r#"{"org-1/access":102,"org-1/request":2002}"#).unwrap();
        assert_eq!(p.rows["org-1/request"], 2002);
        assert!(p.denied.is_empty());
        assert_eq!(Progress::parse(&serde_json::to_string(&p).unwrap()).unwrap(), p);
        assert_eq!(Progress::parse("{}").unwrap(), Progress::default());
        assert!(Progress::parse("nope").is_err());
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
            db_socket: None,
            detect_gaps: true,
            max_denied_per_hour: 1000,
        };
        assert!(PangolinWebhook::new(config).is_err());
    }
}
