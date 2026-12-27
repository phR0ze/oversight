//! The internal event format every source converts its input to.
//!
//! Field names borrow from the Elastic Common Schema where it has a suitable vocabulary
//! (`category`, `action`, `outcome`). See "Event model" in `docs/design.md`.

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

/// One discrete thing that happened on a host: a login, a ban, a unit failing, a backup finishing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    /// UUIDv7: time-ordered and globally unique. Not a cursor: a store's commit order is its `seq`.
    pub id: Uuid,

    /// When it happened, as reported by the source
    pub ts: DateTime<Utc>,

    /// When the agent received it
    pub recv: DateTime<Utc>,

    /// Originating host
    pub host: String,

    /// ID of the source that produced it, from the config, e.g. `pangolin`
    pub source: String,

    pub category: Category,

    /// What happened within the category, e.g. `login`, `client.connect`, `unit.failed`
    pub action: String,

    #[serde(default)]
    pub outcome: Outcome,

    #[serde(default)]
    pub severity: Severity,

    /// Who or what did it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Entity>,

    /// What it was done to
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Entity>,

    /// Where it came from on the network
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,

    /// Fields specific to this kind of event
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub attrs: Map<String, Value>,

    /// The original payload this event was parsed from, stored separately
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_ref: Option<RawRef>,

    /// Deduplication key: two events with the same fingerprint are the same event, e.g. a
    /// database row read twice, or the same absence reported by both hubs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,

    /// Reserved for a future origin signature. Not produced or checked yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl Event {
    /// A new event with a fresh UUIDv7, both timestamps set to now and everything else empty or
    /// at its default (`outcome: unknown`, `severity: info`)
    pub fn new(
        host: impl Into<String>,
        source: impl Into<String>,
        category: Category,
        action: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::now_v7(),
            ts: now,
            recv: now,
            host: host.into(),
            source: source.into(),
            category,
            action: action.into(),
            outcome: Outcome::default(),
            severity: Severity::default(),
            actor: None,
            target: None,
            origin: None,
            attrs: Map::new(),
            raw_ref: None,
            fingerprint: None,
            sig: None,
        }
    }
}

/// Broad area an event belongs to. Unknown categories, e.g. from a newer agent or an exec plugin,
/// are kept as [`Category::Other`] so they pass through unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(from = "String", into = "String")]
#[schemars(with = "String")]
pub enum Category {
    Auth,
    Network,
    Security,
    Service,
    Backup,
    System,
    Config,
    Other(String),
}

impl Category {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Auth => "auth",
            Self::Network => "network",
            Self::Security => "security",
            Self::Service => "service",
            Self::Backup => "backup",
            Self::System => "system",
            Self::Config => "config",
            Self::Other(s) => s,
        }
    }
}

impl From<String> for Category {
    fn from(s: String) -> Self {
        match s.as_str() {
            "auth" => Self::Auth,
            "network" => Self::Network,
            "security" => Self::Security,
            "service" => Self::Service,
            "backup" => Self::Backup,
            "system" => Self::System,
            "config" => Self::Config,
            _ => Self::Other(s),
        }
    }
}

impl From<Category> for String {
    fn from(c: Category) -> Self {
        match c {
            Category::Other(s) => s,
            c => c.as_str().to_owned(),
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the action succeeded
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Failure,
    #[default]
    Unknown,
}

/// How urgent an event is, lowest first. Ordered, so a threshold is a plain comparison.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Debug,
    #[default]
    Info,
    Notice,
    Warn,
    Crit,
}

/// An actor or target: a user, IP, client, API key, resource, unit, container, backup, ...
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Entity {
    /// Kind of entity, e.g. `user`, `ip`, `client`, `apikey`, `resource`, `unit`, `container`
    #[serde(rename = "type")]
    pub kind: String,

    /// Stable identifier in the source system
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// Human-readable name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Network origin of an event
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Origin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,

    /// ISO 3166-1 alpha-2 country code
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,

    /// Autonomous system number
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
}

/// Reference to a stored raw payload. Several events can share one, e.g. all the rows of one
/// batch read from a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RawRef(pub Uuid);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn new_event_has_time_ordered_ids() {
        let a = Event::new("vps-a", "test", Category::Auth, "login");
        let b = Event::new("vps-a", "test", Category::Auth, "login");
        assert_eq!(a.id.get_version_num(), 7);
        assert!(a.id < b.id);
    }

    #[test]
    fn round_trips_through_json() {
        let mut e = Event::new("vps-a", "pangolin.webhook", Category::Auth, "login");
        e.outcome = Outcome::Success;
        e.severity = Severity::Notice;
        e.actor = Some(Entity { kind: "user".into(), id: Some("u1".into()), name: Some("alice".into()) });
        e.origin = Some(Origin { ip: Some("192.0.2.7".parse().unwrap()), country: Some("US".into()), asn: None });
        e.attrs.insert("resource".into(), json!("app.example.com"));
        e.fingerprint = Some("vps-a/pangolin.access/42".into());

        let text = serde_json::to_string(&e).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), e);
    }

    #[test]
    fn empty_optional_fields_are_omitted() {
        let e = Event::new("vps-a", "test", Category::System, "boot");
        let v = serde_json::to_value(&e).unwrap();
        for field in ["actor", "target", "origin", "attrs", "raw_ref", "fingerprint", "sig"] {
            assert!(v.get(field).is_none(), "{field} should be omitted");
        }
    }

    #[test]
    fn minimal_event_uses_defaults() {
        let e: Event = serde_json::from_value(json!({
            "id": "019a0000-0000-7000-8000-000000000000",
            "ts": "2026-01-01T00:00:00Z",
            "recv": "2026-01-01T00:00:01Z",
            "host": "homelab",
            "source": "exec.custom",
            "category": "backup",
            "action": "backup.completed",
        }))
        .unwrap();
        assert_eq!(e.outcome, Outcome::Unknown);
        assert_eq!(e.severity, Severity::Info);
    }

    #[test]
    fn unknown_category_passes_through() {
        let c: Category = serde_json::from_value(json!("hardware")).unwrap();
        assert_eq!(c, Category::Other("hardware".into()));
        assert_eq!(serde_json::to_value(&c).unwrap(), json!("hardware"));
        assert_eq!(serde_json::from_value::<Category>(json!("auth")).unwrap(), Category::Auth);
    }

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Debug < Severity::Info);
        assert!(Severity::Warn < Severity::Crit);
    }
}
