//! Types of the query API, shared by the agent (which serves it) and the client (which calls it).
//! See "Query API" in `docs/design.md`. JSON fields are snake_case.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::event::{Event, Outcome, RawRef, Severity};

/// Version prefix of every API path
pub const API_PREFIX: &str = "/v1";

/// Filters shared by event lists, statistics and the live stream. Everything left out matches all
/// events.
///
/// Only string-like fields belong here: the query types flatten it, and flattened fields are
/// parsed from a query string as text.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventFilter {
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

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,

    /// Only events at or above this severity
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,

    /// Only events from this origin IP
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,

    /// Only events whose actor has this name, or this ID if it has no name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,

    /// Only events whose target has this name, or this ID if it has no name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl EventFilter {
    /// Whether `e` passes every filter. The live stream uses this; stored events are filtered in
    /// SQL with the same meaning.
    pub fn matches(&self, e: &Event) -> bool {
        let eq = |want: &Option<String>, have: &str| want.as_deref().is_none_or(|w| w == have);
        let entity = |want: &Option<String>, have: Option<&crate::event::Entity>| {
            want.as_deref().is_none_or(|w| have.and_then(|x| x.name.as_deref().or(x.id.as_deref())) == Some(w))
        };
        self.since.is_none_or(|t| e.ts >= t)
            && self.until.is_none_or(|t| e.ts < t)
            && eq(&self.host, &e.host)
            && eq(&self.source, &e.source)
            && eq(&self.category, e.category.as_str())
            && eq(&self.action, &e.action)
            && self.outcome.is_none_or(|o| o == e.outcome)
            && self.severity.is_none_or(|s| e.severity >= s)
            && self
                .ip
                .as_deref()
                .is_none_or(|ip| e.origin.as_ref().and_then(|o| o.ip).is_some_and(|have| have.to_string() == ip))
            && entity(&self.actor, e.actor.as_ref())
            && entity(&self.target, e.target.as_ref())
    }
}

/// `GET /v1/events`: a page of events, newest first
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventQuery {
    #[serde(flatten)]
    pub filter: EventFilter,

    /// Full-text search: every whitespace-separated term (at least 3 characters) must appear
    /// somewhere in the event's action, actor, target, origin or attribute values
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,

    /// Continue after the page that returned this [`EventPage::next_cursor`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,

    /// Maximum number of events to return, see [`EventQuery::effective_limit`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl EventQuery {
    pub const DEFAULT_LIMIT: u32 = 50;
    pub const MAX_LIMIT: u32 = 1000;
    /// Shortest full-text search term, set by the trigram index
    pub const MIN_TERM: usize = 3;

    /// The requested limit, defaulted and capped
    pub fn effective_limit(&self) -> u32 {
        self.limit.unwrap_or(Self::DEFAULT_LIMIT).clamp(1, Self::MAX_LIMIT)
    }
}

/// Answer to `GET /v1/events`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventPage {
    /// Newest first
    pub events: Vec<Event>,

    /// Pass as `cursor` to get the next (older) page; absent on the last page. Opaque.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,

    /// The store's latest sequence number when this page was read. Streaming with `after` set to
    /// it continues exactly where the page left off.
    pub head_seq: u64,
}

/// Position in an event list ordered newest first: the last event of a page. Written as
/// `<ts in Unix milliseconds>_<event id>`, but clients treat it as opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub ts_ms: i64,
    pub id: String,
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}_{}", self.ts_ms, self.id)
    }
}

impl FromStr for Cursor {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not a cursor from this API");
        let (ts, id) = s.split_once('_').ok_or_else(bad)?;
        let ts_ms = ts.parse().map_err(|_| bad())?;
        let id = uuid::Uuid::parse_str(id).map_err(|_| bad())?.to_string();
        Ok(Self { ts_ms, id })
    }
}

/// `GET /v1/stream`: the live tail of new events
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamQuery {
    #[serde(flatten)]
    pub filter: EventFilter,

    /// First replay every stored event with a higher sequence number (e.g. an
    /// [`EventPage::head_seq`] or the last one received before a reconnect), then go live.
    /// Without it, only events committed after the request are sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
}

/// An event as sent on the stream, with its position in the store's commit order
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamedEvent {
    /// Commit order on the agent that serves it, the resume point for [`StreamQuery::after`]
    pub seq: u64,
    pub event: Event,
}

/// A dimension the statistics can be grouped by
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dimension {
    Host,
    Source,
    Category,
    Action,
    Outcome,
    Severity,
}

impl Dimension {
    pub const ALL: [Dimension; 6] =
        [Self::Host, Self::Source, Self::Category, Self::Action, Self::Outcome, Self::Severity];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Source => "source",
            Self::Category => "category",
            Self::Action => "action",
            Self::Outcome => "outcome",
            Self::Severity => "severity",
        }
    }

    /// A comma-separated list such as `action,host`
    pub fn parse_list(s: &str) -> Result<Vec<Dimension>, String> {
        let mut dims = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let dim = Self::ALL.into_iter().find(|d| d.as_str() == part).ok_or_else(|| {
                format!("can't group by {part:?}: expected host, source, category, action, outcome or severity")
            })?;
            if !dims.contains(&dim) {
                dims.push(dim);
            }
        }
        Ok(dims)
    }
}

/// Width of a statistics bucket
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bucket {
    Minute,
    FiveMinutes,
    FifteenMinutes,
    Hour,
    SixHours,
    Day,
}

impl Bucket {
    pub const ALL: [Bucket; 6] =
        [Self::Minute, Self::FiveMinutes, Self::FifteenMinutes, Self::Hour, Self::SixHours, Self::Day];

    pub fn secs(self) -> i64 {
        match self {
            Self::Minute => 60,
            Self::FiveMinutes => 300,
            Self::FifteenMinutes => 900,
            Self::Hour => 3600,
            Self::SixHours => 6 * 3600,
            Self::Day => 86400,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minute => "1m",
            Self::FiveMinutes => "5m",
            Self::FifteenMinutes => "15m",
            Self::Hour => "1h",
            Self::SixHours => "6h",
            Self::Day => "1d",
        }
    }

    /// The finest bucket that splits `secs` into at most [`StatsQuery::AUTO_BUCKETS`] buckets
    pub fn auto(secs: i64) -> Bucket {
        Self::ALL.into_iter().find(|b| secs / b.secs() <= StatsQuery::AUTO_BUCKETS).unwrap_or(Self::Day)
    }
}

impl fmt::Display for Bucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Bucket {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|b| b.as_str() == s)
            .ok_or_else(|| format!("bucket {s:?}: expected 1m, 5m, 15m, 1h, 6h or 1d"))
    }
}

impl Serialize for Bucket {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Bucket {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// `GET /v1/stats`: event counts over time, read from the rollups. `since` defaults to 24 hours
/// ago and `until` to now. The `ip`, `actor` and `target` filters aren't available here, since the
/// rollups don't keep them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatsQuery {
    #[serde(flatten)]
    pub filter: EventFilter,

    /// Comma-separated [`Dimension`]s, e.g. `action,host`. Empty: one series with every count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<String>,

    /// Bucket width; picked from the time range when left out, see [`Bucket::auto`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<Bucket>,
}

impl StatsQuery {
    /// Most series returned; the smaller ones are summed into one `other` series
    pub const MAX_SERIES: usize = 20;
    /// Most buckets a query may span
    pub const MAX_BUCKETS: i64 = 5000;
    /// Buckets aimed for when picking the bucket width automatically
    pub const AUTO_BUCKETS: i64 = 200;
    /// How far back minute rollups reach, so buckets under an hour can go
    pub const MINUTE_DAYS: i64 = 14;
}

/// Answer to `GET /v1/stats`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    /// Start of the first bucket (the query's `since`, rounded down to the bucket width in UTC)
    pub start: DateTime<Utc>,
    pub bucket: Bucket,
    /// Number of buckets in every series
    pub buckets: usize,
    pub group_by: Vec<Dimension>,
    /// Largest total first
    pub series: Vec<StatsSeries>,
    /// Sum of every series
    pub total: u64,
}

/// Counts for one group of values of the `group_by` dimensions
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatsSeries {
    /// The dimensions' values. Empty for the ungrouped series and for `other`.
    pub group: BTreeMap<Dimension, String>,

    /// The sum of the groups left out after [`StatsQuery::MAX_SERIES`]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other: bool,

    pub total: u64,

    /// One count per bucket, starting at [`Stats::start`]
    pub counts: Vec<u64>,
}

/// Status of a check
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Unknown,
    Warn,
    Crit,
}

/// The current state of one check, see "Checks and manifest" in `docs/design.md`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    /// e.g. `source.pangolin`
    pub id: String,
    /// e.g. `source`; clients render kinds they don't know as a generic status row
    pub kind: String,
    pub status: CheckStatus,
    /// When the check entered this status
    pub since: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Answer to `GET /v1/checks`: the checks of each host this agent answers for
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostChecks {
    pub host: String,
    pub checks: Vec<Check>,
}

/// A check an agent runs, as listed in its manifest
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSpec {
    pub id: String,
    pub kind: String,
    pub description: String,
}

/// Answer to `GET /v1/manifest`: the checks each host runs
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostManifest {
    pub host: String,
    pub checks: Vec<CheckSpec>,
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
    /// Pin of the agent's identity key, which other agents and clients allowlist. Absent from
    /// agents before 0.8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Category, Entity, Origin};

    #[test]
    fn limit_is_defaulted_and_capped() {
        assert_eq!(EventQuery::default().effective_limit(), 50);
        assert_eq!(EventQuery { limit: Some(0), ..Default::default() }.effective_limit(), 1);
        assert_eq!(EventQuery { limit: Some(5000), ..Default::default() }.effective_limit(), 1000);
    }

    #[test]
    fn cursor_round_trips_and_rejects_junk() {
        let c = Cursor { ts_ms: 1_790_000_000_000, id: "019a0000-0000-7000-8000-000000000000".into() };
        assert_eq!(c.to_string().parse::<Cursor>().unwrap(), c);
        for bad in ["", "123", "x_019a0000-0000-7000-8000-000000000000", "123_nope"] {
            assert!(bad.parse::<Cursor>().is_err(), "{bad}");
        }
    }

    #[test]
    fn filter_matches_like_the_store() {
        let mut e = Event::new("vps-a", "pangolin", Category::Auth, "access");
        e.severity = Severity::Warn;
        e.outcome = Outcome::Failure;
        e.actor = Some(Entity { kind: "user".into(), id: Some("u1".into()), name: Some("alice".into()) });
        e.target = Some(Entity { kind: "resource".into(), id: Some("7".into()), name: None });
        e.origin = Some(Origin { ip: Some("192.0.2.7".parse().unwrap()), ..Default::default() });

        let f = |f: EventFilter| f.matches(&e);
        assert!(f(EventFilter::default()));
        assert!(f(EventFilter { severity: Some(Severity::Notice), ..Default::default() }));
        assert!(!f(EventFilter { severity: Some(Severity::Crit), ..Default::default() }));
        assert!(f(EventFilter { outcome: Some(Outcome::Failure), ..Default::default() }));
        assert!(f(EventFilter { ip: Some("192.0.2.7".into()), ..Default::default() }));
        assert!(!f(EventFilter { ip: Some("192.0.2.8".into()), ..Default::default() }));
        assert!(f(EventFilter { actor: Some("alice".into()), ..Default::default() }));
        assert!(!f(EventFilter { actor: Some("u1".into()), ..Default::default() }), "name wins over ID");
        assert!(f(EventFilter { target: Some("7".into()), ..Default::default() }), "ID when there's no name");
        assert!(!f(EventFilter { host: Some("homelab".into()), ..Default::default() }));
        assert!(!f(EventFilter { since: Some(e.ts + chrono::Duration::seconds(1)), ..Default::default() }));
        assert!(!f(EventFilter { until: Some(e.ts), ..Default::default() }));
    }

    #[test]
    fn queries_round_trip_through_a_query_string() {
        let q = EventQuery {
            filter: EventFilter {
                since: Some("2026-01-01T00:00:00Z".parse().unwrap()),
                severity: Some(Severity::Warn),
                outcome: Some(Outcome::Failure),
                ip: Some("192.0.2.7".into()),
                ..Default::default()
            },
            q: Some("wp-login".into()),
            cursor: Some("1_019a0000-0000-7000-8000-000000000000".into()),
            limit: Some(20),
        };
        let qs = serde_urlencoded::to_string(&q).unwrap();
        assert_eq!(serde_urlencoded::from_str::<EventQuery>(&qs).unwrap(), q);

        let s = StatsQuery { group_by: Some("action,host".into()), bucket: Some(Bucket::Hour), ..Default::default() };
        let qs = serde_urlencoded::to_string(&s).unwrap();
        assert_eq!(serde_urlencoded::from_str::<StatsQuery>(&qs).unwrap(), s);

        let s =
            StreamQuery { after: Some(42), filter: EventFilter { host: Some("vps-a".into()), ..Default::default() } };
        let qs = serde_urlencoded::to_string(&s).unwrap();
        assert_eq!(serde_urlencoded::from_str::<StreamQuery>(&qs).unwrap(), s);
    }

    #[test]
    fn dimensions_and_buckets_parse() {
        assert_eq!(Dimension::parse_list("action, host,action").unwrap(), vec![Dimension::Action, Dimension::Host]);
        assert!(Dimension::parse_list("ip").is_err());
        assert_eq!(Dimension::parse_list("").unwrap(), vec![]);
        assert_eq!("15m".parse::<Bucket>().unwrap(), Bucket::FifteenMinutes);
        assert!("2h".parse::<Bucket>().is_err());
        assert_eq!(Bucket::auto(3600), Bucket::Minute);
        assert_eq!(Bucket::auto(86400), Bucket::FifteenMinutes);
        assert_eq!(Bucket::auto(7 * 86400), Bucket::Hour);
        assert_eq!(Bucket::auto(400 * 86400), Bucket::Day);
    }
}
