//! Pangolin's audit-log rows turned into events, shared by the database poll ([`super::logs`]) and
//! the event streaming webhook ([`super::webhook`]):
//!
//! - **Allowed HTTP requests are counted, not stored.** They're high volume and not security
//!   events, so they only go into the rollups (as `network` / `request.allowed`); denied ones are
//!   events.
//! - **Denied requests are capped** per hour, since anyone on the internet can cause them. Past the
//!   cap they're only counted, and a `request.flood` event marks the hour.
//! - **Redacted before storing.** Credentials are removed from every row (see [`oversight_integration::redact`]),
//!   and the stored payload holds only the rows that became events.
//! - **Fingerprints** are (host, source, org, log type, row ID), the same for both inputs, so a row
//!   seen by both is stored once.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};
use oversight_core::event::{Category, Entity, Event, Origin, Outcome, RawRef, Severity};
use oversight_store::{Count, NewRaw};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::db::{Ids, Names, PangolinDb};
use oversight_integration::redact;

/// Hours whose denied requests are remembered as counted, newest first. Longer than the 24 hours
/// Pangolin keeps resending for.
const DENIED_HOURS: usize = 48;

/// Last row ID seen per `"<org>/<log type>"`. Always kept, even with gap detection off, since
/// counting allowed requests relies on it.
pub type Positions = BTreeMap<String, i64>;

/// One audit-log row, as Pangolin's event streaming sends it: `{event, timestamp, data}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogRow {
    /// Log type: `access`, `connection`, `action`, `request`, `aiSession`, ...
    pub event: String,
    /// ISO 8601 time of the row, from the stream. Rows read from the database use their own columns.
    #[serde(default)]
    pub timestamp: Option<String>,
    /// The raw audit-log row
    #[serde(default)]
    pub data: Map<String, Value>,
    /// Anything else in the element
    #[serde(flatten)]
    pub rest: Map<String, Value>,
}

/// Names for the IDs in `rows`. Without a database, or when it can't be read, events carry IDs only.
async fn lookup_names(source: &str, db: Option<&PangolinDb>, rows: &[LogRow]) -> Names {
    let ids = ids(rows);
    let Some(db) = db.filter(|_| !ids.is_empty()) else {
        return Names::default();
    };
    db.names(ids).await.unwrap_or_else(|e| {
        tracing::warn!(%source, "Pangolin database unavailable, events carry IDs only: {e}");
        Names::default()
    })
}

/// The IDs in a batch that [`Mapper`] may want names for
fn ids(items: &[LogRow]) -> Ids {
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

/// Turns log rows into events
pub struct Mapper<'a> {
    pub host: &'a str,
    pub source: &'a str,
    pub names: &'a Names,
    pub raw: Option<RawRef>,
    pub recv: DateTime<Utc>,
}

impl Mapper<'_> {
    /// `None` for rows deliberately not kept (allowed HTTP requests)
    pub fn map(&self, item: &LogRow) -> Option<Event> {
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
    fn base(&self, item: &LogRow, category: Category, action: impl Into<String>) -> Event {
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
pub(crate) fn row_time(item: &LogRow) -> Option<DateTime<Utc>> {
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

pub(crate) fn int(d: &Map<String, Value>, key: &str) -> Option<i64> {
    match d.get(key)? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

pub(crate) fn str_<'a>(d: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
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

pub(crate) fn is_allowed_request(item: &LogRow) -> bool {
    item.event == "request" && truthy(item.data.get("action"))
}

fn is_denied_request(item: &LogRow) -> bool {
    item.event == "request" && !truthy(item.data.get("action"))
}

/// The row's key in [`Positions`]
pub(crate) fn position_key(item: &LogRow) -> String {
    format!("{}/{}", str_(&item.data, "orgId").unwrap_or(""), item.event)
}

/// Whether the row was part of an earlier batch. A row without an ID can't be told apart and
/// counts as new.
fn is_known(item: &LogRow, positions: &Positions) -> bool {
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
    items: &mut Vec<LogRow>,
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
    rows: &[LogRow],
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

/// A batch of rows made ready to store
#[derive(Default)]
pub struct Prepared {
    pub raw: Option<NewRaw>,
    pub events: Vec<Event>,
    pub counts: Vec<Count>,
    /// Allowed requests in the batch, and how many of them were new and counted
    pub allowed: usize,
    pub counted: usize,
    /// Denied requests only counted, over the hourly cap
    pub over_cap: usize,
}

/// Turn a batch of rows into what's stored: events, rollup counts and the redacted payload of the
/// rows that became events.
///
/// `known` holds the last row ID per [`position_key`] already handled, so a redelivered row is
/// neither counted nor capped twice; rows read from the database past a checkpoint pass an empty
/// map. `denied` is how many denied requests were stored per hour, updated here.
#[allow(clippy::too_many_arguments)]
pub async fn prepare(
    host: &str,
    source: &str,
    mut rows: Vec<LogRow>,
    known: &Positions,
    denied: &mut BTreeMap<i64, u32>,
    max_denied_per_hour: u32,
    db: Option<&PangolinDb>,
    recv: DateTime<Utc>,
) -> Prepared {
    for row in &mut rows {
        redact::object(&mut row.data);
        redact::object(&mut row.rest);
    }
    let received = rows.len();
    let mut counts = allowed_requests(host, source, &rows, known, recv);
    let counted = counts.len();
    rows.retain(|row| !is_allowed_request(row));
    let allowed = received - rows.len();
    let capped = cap_denied(host, source, &mut rows, known, denied, max_denied_per_hour, recv);
    let over_cap = received - allowed - rows.len();
    counts.extend(capped.counts);

    let names = lookup_names(source, db, &rows).await;
    let raw = (!rows.is_empty()).then(|| {
        let body = serde_json::to_vec(&rows).expect("log rows serialize");
        NewRaw::new(source, "application/json", body)
    });
    let mapper = Mapper { host, source, names: &names, raw: raw.as_ref().map(|r| r.id), recv };
    let mut events: Vec<Event> = rows.iter().filter_map(|row| mapper.map(row)).collect();
    events.extend(capped.flood);
    Prepared { raw, events, counts, allowed, counted, over_cap }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdb;

    /// A synthetic batch shaped like Pangolin's default JSON array payload. Not a recording: the
    /// row columns follow Pangolin's audit-log tables, values are placeholders.
    const SAMPLE: &str = include_str!("../tests/fixtures/pangolin-batch.json");

    fn items() -> Vec<LogRow> {
        serde_json::from_str(SAMPLE).unwrap()
    }

    fn map_all(names: &Names) -> Vec<Event> {
        let mapper = Mapper { host: "vps-a", source: "pangolin", names, raw: None, recv: Utc::now() };
        items().iter().filter_map(|i| mapper.map(i)).collect()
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
        let item: Vec<LogRow> = vec![
            serde_json::from_str(r#"{"event":"aiSession","timestamp":"2026-01-01T00:00:00Z","data":{"id":5,"x":1}}"#)
                .unwrap(),
        ];
        let mapper =
            Mapper { host: "vps-a", source: "pangolin", names: &Names::default(), raw: None, recv: Utc::now() };
        let e = mapper.map(&item[0]).unwrap();
        assert_eq!(e.category, Category::Other("pangolin".into()));
        assert_eq!(e.action, "aiSession");
        assert_eq!(e.attrs["data"]["x"], 1);
        assert_eq!(e.ts, DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap());
    }
}
