//! Check state, see "Checks and manifest" in `docs/design.md`. Until check sources exist, the
//! checks describe the agent's own sources:
//!
//! - `source.<id>` (kind `source`): `unknown` until the source has run for a moment, then `ok`;
//!   `crit` while it is failing and being restarted.
//! - `stream.<id>` (kind `stream`), for a Pangolin webhook with gap detection: `warn` for 24 hours
//!   after a `stream.gap` event, `ok` otherwise.
//!
//! State is kept in memory: after a restart every source starts over at `unknown`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use oversight_core::AgentConfig;
use oversight_core::api::{Check, CheckSpec, CheckStatus, EventFilter, EventQuery};
use oversight_core::config::SourceConfig;
use oversight_store::Store;

/// How long a `stream.gap` keeps its stream check at `warn`
const GAP_WARN: Duration = Duration::hours(24);

#[derive(Clone)]
pub struct Checks {
    sources: Arc<Mutex<BTreeMap<String, Check>>>,
    /// Webhook sources whose gaps are reported
    gap_sources: Vec<String>,
    started: DateTime<Utc>,
}

impl Checks {
    pub fn new(config: &AgentConfig) -> Self {
        let started = Utc::now();
        let sources = config
            .sources
            .iter()
            .map(|s| {
                let id = source_check(s.id());
                let check = Check {
                    id: id.clone(),
                    kind: "source".into(),
                    status: CheckStatus::Unknown,
                    since: started,
                    detail: Some("starting".into()),
                };
                (id, check)
            })
            .collect();
        Self { sources: Arc::new(Mutex::new(sources)), gap_sources: gap_sources(config), started }
    }

    /// Record a source's state. `since` moves only when the status changes.
    pub fn set_source(&self, source: &str, status: CheckStatus, detail: impl Into<String>) {
        let mut sources = self.sources.lock().expect("checks lock");
        if let Some(check) = sources.get_mut(&source_check(source)) {
            if check.status != status {
                check.status = status;
                check.since = Utc::now();
            }
            check.detail = Some(detail.into());
        }
    }

    /// Every check's current state
    pub async fn current(&self, store: &Store) -> Vec<Check> {
        let mut checks: Vec<Check> = self.sources.lock().expect("checks lock").values().cloned().collect();
        for source in &self.gap_sources {
            checks.push(self.stream_check(store, source).await);
        }
        checks
    }

    async fn stream_check(&self, store: &Store, source: &str) -> Check {
        let now = Utc::now();
        let query = EventQuery {
            filter: EventFilter {
                source: Some(source.into()),
                action: Some("stream.gap".into()),
                ..Default::default()
            },
            limit: Some(1),
            ..Default::default()
        };
        let (status, since, detail) = match store.events(query).await.map(|p| p.events.into_iter().next()) {
            Ok(Some(gap)) if gap.ts + GAP_WARN > now => {
                let missing = gap.attrs.get("missing").and_then(|v| v.as_i64()).unwrap_or(0);
                let log_type = gap.attrs.get("log_type").and_then(|v| v.as_str()).unwrap_or("?");
                let detail = format!("Pangolin dropped {missing} {log_type} row(s), see event {}", gap.id);
                (CheckStatus::Warn, gap.ts, detail)
            }
            Ok(Some(gap)) => (CheckStatus::Ok, gap.ts + GAP_WARN, "no gaps in the last 24 hours".into()),
            Ok(None) => (CheckStatus::Ok, self.started, "no gaps".into()),
            Err(e) => (CheckStatus::Unknown, now, format!("can't read the store: {e}")),
        };
        Check { id: stream_check(source), kind: "stream".into(), status, since, detail: Some(detail) }
    }
}

/// The checks a config produces
pub fn manifest(config: &AgentConfig) -> Vec<CheckSpec> {
    let mut specs: Vec<CheckSpec> = config
        .sources
        .iter()
        .map(|s| CheckSpec {
            id: source_check(s.id()),
            kind: "source".into(),
            description: format!("source {} is running", s.id()),
        })
        .collect();
    specs.extend(gap_sources(config).into_iter().map(|id| CheckSpec {
        id: stream_check(&id),
        kind: "stream".into(),
        description: format!("no events dropped by Pangolin on the way to {id}"),
    }));
    specs
}

fn gap_sources(config: &AgentConfig) -> Vec<String> {
    config
        .sources
        .iter()
        .filter_map(|s| match s {
            SourceConfig::PangolinWebhook(w) if w.detect_gaps => Some(w.id.clone()),
            _ => None,
        })
        .collect()
}

fn source_check(id: &str) -> String {
    format!("source.{id}")
}

fn stream_check(id: &str) -> String {
    format!("stream.{id}")
}
