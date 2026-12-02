//! Client for the query API, shared by the CLI and the apps. See "Query API" in `docs/design.md`.
//!
//! M1 connects to the local agent's Unix socket only; remote hubs over mTLS come in M3.

use std::path::{Path, PathBuf};

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use oversight_core::api::{ApiError, EventDetail, EventQuery, Health};
use oversight_core::event::Event;
use serde::de::DeserializeOwned;

/// Default path of the local agent's socket
pub const DEFAULT_SOCKET: &str = "/run/oversight/oversight.sock";

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("can't connect to the agent at {path}: {source} (is it running, and may you use its socket?)")]
    Connect { path: PathBuf, source: std::io::Error },

    #[error("request failed: {0}")]
    Http(#[from] hyper::Error),

    #[error("{0:?} is not an event ID: IDs contain only hex digits and dashes")]
    InvalidId(String),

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

/// Client for an agent's API on a local Unix socket
#[derive(Debug, Clone)]
pub struct LocalClient {
    socket: PathBuf,
}

impl LocalClient {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self { socket: socket.as_ref().to_path_buf() }
    }

    pub async fn health(&self) -> Result<Health> {
        self.get("/v1/health").await
    }

    /// Events matching `query`, newest first
    pub async fn events(&self, query: &EventQuery) -> Result<Vec<Event>> {
        let qs = serde_urlencoded::to_string(query).map_err(|e| ClientError::Decode(e.to_string()))?;
        self.get(&format!("/v1/events?{qs}")).await
    }

    /// One event by full ID or unique ID prefix (at least 4 characters)
    pub async fn event(&self, id: &str) -> Result<EventDetail> {
        let id = id.trim();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(ClientError::InvalidId(id.to_owned()));
        }
        self.get(&format!("/v1/events/{id}")).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|source| ClientError::Connect { path: self.socket.clone(), source })?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(conn);

        let req = Request::get(path)
            .header(hyper::header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .map_err(|e| ClientError::Decode(e.to_string()))?;
        let res = sender.send_request(req).await?;
        let status = res.status();
        let body = res.into_body().collect().await?.to_bytes();

        if status.is_success() {
            return serde_json::from_slice(&body).map_err(|e| ClientError::Decode(e.to_string()));
        }
        let message = serde_json::from_slice::<ApiError>(&body)
            .map(|e| e.error)
            .unwrap_or_else(|_| String::from_utf8_lossy(&body).trim().to_owned());
        Err(match status {
            StatusCode::NOT_FOUND => ClientError::NotFound(message),
            StatusCode::CONFLICT => ClientError::Ambiguous(message),
            _ => ClientError::Status { status, message },
        })
    }
}
