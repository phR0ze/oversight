//! The query API, see "Query API" in `docs/design.md`

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use oversight_core::api::{
    ApiError, CheckSpec, EventFilter, EventQuery, Health, HostChecks, HostManifest, StatsQuery, StreamQuery,
    StreamedEvent,
};
use oversight_store::{Lookup, Store, StoreError};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::checks::Checks;

/// How often an idle stream sends a keepalive comment
const KEEPALIVE: Duration = Duration::from_secs(30);

/// Events read from the store per query while a stream catches up
const REPLAY_CHUNK: usize = 500;

#[derive(Clone)]
pub struct ApiState {
    pub host: String,
    /// Pin of the agent's identity key
    pub identity: String,
    pub store: Store,
    pub checks: Checks,
    pub manifest: Vec<CheckSpec>,
    /// Ends open streams, so a graceful shutdown doesn't wait for them forever
    pub shutdown: CancellationToken,
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/events", get(events))
        .route("/v1/events/{id}", get(event))
        .route("/v1/stats", get(stats))
        .route("/v1/checks", get(checks))
        .route("/v1/manifest", get(manifest))
        .route("/v1/stream", get(stream))
        .with_state(state)
}

async fn health(State(s): State<ApiState>) -> Json<Health> {
    Json(Health { host: s.host, version: env!("CARGO_PKG_VERSION").into(), identity: Some(s.identity) })
}

async fn events(State(s): State<ApiState>, q: Result<Query<EventQuery>, QueryRejection>) -> Response {
    match q {
        Ok(Query(q)) => answer(s.store.events(q).await),
        Err(e) => error(StatusCode::BAD_REQUEST, e.body_text()),
    }
}

async fn event(State(s): State<ApiState>, Path(id): Path<String>) -> Response {
    if id.len() < 4 {
        return error(StatusCode::BAD_REQUEST, "give at least 4 characters of the event ID".into());
    }
    match s.store.event(&id).await {
        Ok(Lookup::Found(detail)) => Json(detail).into_response(),
        Ok(Lookup::NotFound) => error(StatusCode::NOT_FOUND, format!("no event {id}")),
        Ok(Lookup::Ambiguous) => {
            error(StatusCode::CONFLICT, format!("{id} matches more than one event, give more of it"))
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn stats(State(s): State<ApiState>, q: Result<Query<StatsQuery>, QueryRejection>) -> Response {
    match q {
        Ok(Query(q)) => answer(s.store.stats(q).await),
        Err(e) => error(StatusCode::BAD_REQUEST, e.body_text()),
    }
}

async fn checks(State(s): State<ApiState>) -> Json<Vec<HostChecks>> {
    let checks = s.checks.current(&s.store).await;
    Json(vec![HostChecks { host: s.host, checks }])
}

async fn manifest(State(s): State<ApiState>) -> Json<Vec<HostManifest>> {
    let mut checks = s.manifest;
    checks.extend(s.checks.live().specs());
    Json(vec![HostManifest { host: s.host, checks }])
}

/// Server-Sent Events: one `event` message per event, its `id` the event's sequence number, and
/// a keepalive comment when idle
async fn stream(State(s): State<ApiState>, q: Result<Query<StreamQuery>, QueryRejection>) -> Response {
    let q = match q {
        Ok(Query(q)) => q,
        Err(e) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    // Subscribe before reading the head, so nothing committed in between is missed
    let live = s.store.subscribe();
    let after = match q.after {
        Some(after) => after,
        None => match s.store.head_seq().await {
            Ok(head) => head,
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
    };
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(feed(s.store.clone(), q.filter, after, live, tx, s.shutdown.clone()));
    let body = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|event| (Ok::<_, Infallible>(event), rx))
    });
    Sse::new(body).keep_alive(KeepAlive::new().interval(KEEPALIVE)).into_response()
}

/// Send stored events after `last`, then live ones, until the client goes away or the agent stops.
/// A subscriber that falls behind the live channel catches up from the store, so nothing is lost.
async fn feed(
    store: Store,
    filter: EventFilter,
    mut last: u64,
    mut live: broadcast::Receiver<std::sync::Arc<StreamedEvent>>,
    tx: mpsc::Sender<SseEvent>,
    shutdown: CancellationToken,
) {
    if replay(&store, &filter, &mut last, &tx).await.is_err() {
        return;
    }
    loop {
        let event = tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tx.closed() => return,
            event = live.recv() => event,
        };
        match event {
            Ok(e) if e.seq <= last => {}
            Ok(e) => {
                last = e.seq;
                if filter.matches(&e.event) && send(&tx, &e).await.is_err() {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                tracing::debug!("stream fell {missed} event(s) behind, catching up from the store");
                if replay(&store, &filter, &mut last, &tx).await.is_err() {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// Send every stored event after `last` that matches, moving `last` along
async fn replay(store: &Store, filter: &EventFilter, last: &mut u64, tx: &mpsc::Sender<SseEvent>) -> Result<(), ()> {
    loop {
        let events = store.events_after(*last, filter.clone(), REPLAY_CHUNK).await.map_err(|e| {
            tracing::error!("stream catch-up failed, closing the stream: {e}");
        })?;
        let n = events.len();
        for e in &events {
            *last = e.seq;
            send(tx, e).await?;
        }
        if n < REPLAY_CHUNK {
            return Ok(());
        }
    }
}

async fn send(tx: &mpsc::Sender<SseEvent>, e: &StreamedEvent) -> Result<(), ()> {
    let msg = SseEvent::default().id(e.seq.to_string()).event("event").json_data(&e.event).map_err(|err| {
        tracing::error!("can't encode event {}: {err}", e.event.id);
    })?;
    tx.send(msg).await.map_err(|_| ())
}

fn answer<T: serde::Serialize>(result: Result<T, StoreError>) -> Response {
    match result {
        Ok(v) => Json(v).into_response(),
        Err(StoreError::BadQuery(msg)) => error(StatusCode::BAD_REQUEST, msg),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn error(status: StatusCode, error: String) -> Response {
    (status, Json(ApiError { error })).into_response()
}
