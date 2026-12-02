//! The query API, see "Query API" in `docs/design.md`. M1 serves events only.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use oversight_core::api::{ApiError, EventQuery, Health};
use oversight_store::{Lookup, Store};

#[derive(Clone)]
pub struct ApiState {
    pub host: String,
    pub store: Store,
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/events", get(events))
        .route("/v1/events/{id}", get(event))
        .with_state(state)
}

async fn health(State(s): State<ApiState>) -> Json<Health> {
    Json(Health { host: s.host, version: env!("CARGO_PKG_VERSION").into() })
}

async fn events(State(s): State<ApiState>, Query(q): Query<EventQuery>) -> Response {
    match s.store.events(q).await {
        Ok(events) => Json(events).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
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

fn error(status: StatusCode, error: String) -> Response {
    (status, Json(ApiError { error })).into_response()
}
