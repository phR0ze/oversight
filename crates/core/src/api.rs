//! Types of the query API, shared by the agent (which serves it) and the client (which calls it).
//! See "Query API" in `docs/design.md`. JSON fields are snake_case.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::event::{Event, RawRef, Severity};

/// Version prefix of every API path
pub const API_PREFIX: &str = "/v1";

/// Filters for listing events. Everything left out matches all events. Results are newest first.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventQuery {
    /// Only events that happened at or after this time
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,

    /// Only events that happened before this time
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,

    /// Only events at or above this severity
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,

    /// Maximum number of events to return, see [`EventQuery::effective_limit`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl EventQuery {
    pub const DEFAULT_LIMIT: u32 = 50;
    pub const MAX_LIMIT: u32 = 1000;

    /// The requested limit, defaulted and capped
    pub fn effective_limit(&self) -> u32 {
        self.limit.unwrap_or(Self::DEFAULT_LIMIT).clamp(1, Self::MAX_LIMIT)
    }
}

/// One event with everything needed to drill into it
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventDetail {
    pub event: Event,

    /// The payload the event was parsed from, if one was stored and is still retained
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawPayload>,
}

/// An original payload as received, e.g. a webhook request body
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawPayload {
    pub id: RawRef,
    pub recv: DateTime<Utc>,
    pub source: String,
    pub content_type: String,

    /// The payload as text (invalid UTF-8 replaced)
    pub body: String,
}

/// Error body returned with any non-2xx response
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

/// Answer to `GET /v1/health`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub host: String,
    pub version: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_is_defaulted_and_capped() {
        assert_eq!(EventQuery::default().effective_limit(), 50);
        assert_eq!(EventQuery { limit: Some(0), ..Default::default() }.effective_limit(), 1);
        assert_eq!(EventQuery { limit: Some(5000), ..Default::default() }.effective_limit(), 1000);
    }
}
