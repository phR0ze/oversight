//! Pangolin event streaming, received as an HTTP webhook. Superseded by reading the same rows from
//! Pangolin's database ([`super::logs`]), and kept until that is verified on a real Pangolin. See
//! "Pangolin event streaming" in `docs/design.md` for Pangolin's delivery behavior this is built
//! around:
//!
//! - **Commit before acknowledging.** A request gets its 200 only after its events are durable; a
//!   failed commit answers 503 so Pangolin sends the batch again.
//! - **At-least-once.** Each row's fingerprint is (host, source, org, log type, row ID), so a
//!   redelivered row is skipped.
//! - **Positions.** The last row ID seen per organization and log table is the source's
//!   checkpoint, committed with each batch.
//! - **Gap detection.** Pangolin drops a destination's backlog after 24 hours of failures. Row IDs
//!   per log table are sequential, so a jump between batches is reported as a `stream.gap` event.
//! - **Rows become events as in [`super::audit`].** Only rows past the stored position are counted,
//!   so a redelivery isn't counted twice.
//! - **Authenticated first.** The token is checked before any of the body is read.
//! - **`stream.<id>` check**, with gap detection on: `warn` for 24 hours after a `stream.gap`
//!   event, `ok` otherwise. Read from the store, so it outlasts a restart.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as SyncMutex};
use std::time::{Duration, Instant};

use crate::config::PangolinWebhookSource;
use anyhow::Context;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use chrono::{DateTime, Utc};
use oversight_core::api::{CheckSpec, CheckStatus, EventFilter, EventQuery};
use oversight_core::event::{Category, Event, Outcome, Severity};
use oversight_store::WriteBatch;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use super::audit::{self, LogRow, Positions, int, position_key};
use super::db::PangolinDb;
use oversight_integration::{BoxFuture, Source, SourceContext, http};

/// Largest request body accepted
const MAX_BODY: usize = 16 * 1024 * 1024;

/// How often rejected tokens are logged at most, so they can't flood the log
const REJECTED_LOG: Duration = Duration::from_secs(60);

/// How long a `stream.gap` event keeps the source's `stream.<id>` check at `warn`
const GAP_WARN: chrono::Duration = chrono::Duration::hours(24);

/// How often the `stream.<id>` check is looked at again, so it turns `ok` on its own
const GAP_CHECK_EVERY: Duration = Duration::from_secs(60);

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
            if self.config.detect_gaps {
                update_gap_check(&ctx, &self.config.id).await;
                let (ctx, id) = (ctx.clone(), self.config.id.clone());
                tokio::spawn(async move {
                    let mut every = tokio::time::interval(GAP_CHECK_EVERY);
                    loop {
                        tokio::select! {
                            _ = ctx.shutdown.cancelled() => return,
                            _ = every.tick() => update_gap_check(&ctx, &id).await,
                        }
                    }
                });
            }
            let listener = bind(self.config.listen)?;
            tracing::info!(source = %self.config.id, "listening on {}", self.config.listen);
            let app = router(Arc::new(Shared::new(self.clone(), ctx.clone(), progress)));
            http::serve(listener, app, http::Limits::default(), ctx.shutdown).await;
            Ok(())
        })
    }
}

/// Set the `stream.<id>` check from the latest `stream.gap` event in the store
async fn update_gap_check(ctx: &SourceContext, id: &str) {
    let query = EventQuery {
        filter: EventFilter { source: Some(id.into()), action: Some("stream.gap".into()), ..Default::default() },
        limit: Some(1),
        ..Default::default()
    };
    let now = Utc::now();
    let (status, since, detail) = match ctx.store.events(query).await.map(|page| page.events.into_iter().next()) {
        Ok(Some(gap)) if gap.ts + GAP_WARN > now => {
            let missing = gap.attrs.get("missing").and_then(|v| v.as_i64()).unwrap_or(0);
            let log_type = gap.attrs.get("log_type").and_then(|v| v.as_str()).unwrap_or("?");
            (CheckStatus::Warn, gap.ts, format!("Pangolin dropped {missing} {log_type} row(s), see event {}", gap.id))
        }
        Ok(Some(gap)) => (CheckStatus::Ok, gap.ts + GAP_WARN, "no gaps in the last 24 hours".into()),
        Ok(None) => (CheckStatus::Ok, now, "no gaps".into()),
        Err(e) => (CheckStatus::Unknown, now, format!("can't read the store: {e}")),
    };
    let spec = CheckSpec {
        id: format!("stream.{id}"),
        kind: "stream".into(),
        description: format!("no events dropped by Pangolin on the way to {id}"),
    };
    ctx.checks.set(spec, status, since, Some(detail));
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

/// The source's checkpoint
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Progress {
    /// Last row ID seen per `"<org>/<log type>"`. Always kept, even with gap detection off, since
    /// counting allowed requests relies on it.
    pub rows: Positions,
    /// Denied requests stored as events per hour (Unix time / 3600)
    #[serde(default)]
    pub denied: BTreeMap<i64, u32>,
}

impl Progress {
    /// Before 0.4.0 the checkpoint was just the positions
    pub fn parse(text: &str) -> serde_json::Result<Self> {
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
    let items = match parse_body(&body) {
        Ok(items) => items,
        Err(e) => {
            tracing::warn!(%source, "unparseable payload: {e}");
            return (StatusCode::BAD_REQUEST, "unparseable payload\n");
        }
    };
    // Nothing below sees the credentials a row may have carried: `prepare` redacts the rows
    drop(body);

    let received = items.len();
    let mut progress = shared.progress.lock().await;
    let config = &shared.webhook.config;
    let host = &shared.ctx.host;
    let recv = Utc::now();

    let mut next = progress.clone();
    // From all rows, including those `prepare` drops
    let mut gap_events = track_rows(host, &source, &items, &mut next.rows, recv);
    if !config.detect_gaps {
        gap_events.clear();
    }
    let gaps = gap_events.len();
    let db = PangolinDb::from_config(&config.db_path, &config.db_socket);
    let audit::Prepared { raw, mut events, counts, allowed, counted, over_cap } = audit::prepare(
        host,
        &source,
        items,
        &progress.rows,
        &mut next.denied,
        config.max_denied_per_hour,
        db.as_ref(),
        recv,
    )
    .await;
    events.extend(gap_events);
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
            if gaps > 0 {
                update_gap_check(&shared.ctx, &source).await;
            }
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

/// A body is a JSON array of items, a single item, or NDJSON. Elements that aren't items are
/// skipped; a body that isn't JSON at all is an error.
pub fn parse_body(body: &[u8]) -> Result<Vec<LogRow>, String> {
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
    let items: Vec<LogRow> = values.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect();
    if items.len() < total {
        tracing::warn!("skipped {} malformed stream item(s)", total - items.len());
    }
    Ok(items)
}

/// Record the row IDs of a batch in `state`, returning a `stream.gap` event for each log table
/// whose IDs jumped past the last one seen
fn track_rows(host: &str, source: &str, rows: &[LogRow], state: &mut Positions, recv: DateTime<Utc>) -> Vec<Event> {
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
    use axum::body::Body;
    use axum::http::Request;
    use oversight_core::api::EventQuery;
    use oversight_store::Store;
    use serde_json::json;
    use tokio_util::sync::CancellationToken;
    use tower::ServiceExt;

    /// A synthetic batch shaped like Pangolin's default JSON array payload. Not a recording: the
    /// row columns follow Pangolin's audit-log tables, values are placeholders.
    const SAMPLE: &str = include_str!("../tests/fixtures/pangolin-batch.json");

    fn items() -> Vec<LogRow> {
        parse_body(SAMPLE.as_bytes()).unwrap()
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
    fn detects_gaps_between_batches() {
        let mut state = Positions::new();
        let batch = |ids: &[i64]| -> Vec<LogRow> {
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
        let ctx = SourceContext::new("vps-a", store.clone(), CancellationToken::new());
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
