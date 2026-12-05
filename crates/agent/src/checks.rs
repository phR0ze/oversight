//! Check state, see "Checks and manifest" in `docs/design.md`. Until check sources exist, the
//! checks describe the agent's own sources:
//!
//! - `source.<id>` (kind `source`): `unknown` until the source has run for a moment, then `ok`;
//!   `crit` while it is failing and being restarted.
//! - `stream.<id>` (kind `stream`), for a Pangolin webhook with gap detection: `warn` for 24 hours
//!   after a `stream.gap` event, `ok` otherwise.
//! - `store.size` (kind `store`): `warn` for 24 hours after data was deleted early because the
//!   database reached its size limit (a `store.trimmed` event), `ok` otherwise.
//! - `disk.data` (kind `disk`): free space where the database lives.
//! - Checks sources report on what they watch, e.g. `site.<id>` from a Pangolin status source.
//!
//! State is kept in memory: after a restart every source starts over at `unknown`, and sources
//! restore their own checks. The store and disk are looked at whenever the checks are read.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use oversight_core::AgentConfig;
use oversight_core::api::{Check, CheckSpec, CheckStatus, EventFilter, EventQuery};
use oversight_core::config::{SELF_SOURCE, SourceConfig};
use oversight_core::event::Event;
use oversight_sources::LiveChecks;
use oversight_store::Store;

use crate::retention;

/// How long a `stream.gap` or `store.trimmed` event keeps its check at `warn`
const EVENT_WARN: Duration = Duration::hours(24);

const STORE_CHECK: &str = "store.size";
const DISK_CHECK: &str = "disk.data";

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Clone)]
pub struct Checks {
    sources: Arc<Mutex<BTreeMap<String, Check>>>,
    /// Webhook sources whose gaps are reported
    gap_sources: Vec<String>,
    data_dir: PathBuf,
    /// The database's size limit in bytes
    max_bytes: u64,
    disk: Arc<Mutex<(CheckStatus, DateTime<Utc>)>>,
    /// Reported by the sources
    live: LiveChecks,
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
        Self {
            sources: Arc::new(Mutex::new(sources)),
            gap_sources: gap_sources(config),
            data_dir: config.data_dir.clone(),
            max_bytes: retention::max_bytes(config.retention.effective(config.role)),
            disk: Arc::new(Mutex::new((CheckStatus::Unknown, started))),
            live: LiveChecks::default(),
            started,
        }
    }

    /// Where sources report their own checks
    pub fn live(&self) -> LiveChecks {
        self.live.clone()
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
        checks.push(self.store_check(store).await);
        checks.push(self.disk_check());
        checks.extend(self.live.checks());
        checks
    }

    async fn stream_check(&self, store: &Store, source: &str) -> Check {
        let (status, since, detail) = match latest(store, Some(source), "stream.gap").await {
            Ok(Some(gap)) if warns(&gap) => {
                let missing = gap.attrs.get("missing").and_then(|v| v.as_i64()).unwrap_or(0);
                let log_type = gap.attrs.get("log_type").and_then(|v| v.as_str()).unwrap_or("?");
                let detail = format!("Pangolin dropped {missing} {log_type} row(s), see event {}", gap.id);
                (CheckStatus::Warn, gap.ts, detail)
            }
            Ok(Some(gap)) => (CheckStatus::Ok, gap.ts + EVENT_WARN, "no gaps in the last 24 hours".into()),
            Ok(None) => (CheckStatus::Ok, self.started, "no gaps".into()),
            Err(e) => (CheckStatus::Unknown, Utc::now(), format!("can't read the store: {e}")),
        };
        Check { id: stream_check(source), kind: "stream".into(), status, since, detail: Some(detail) }
    }

    async fn store_check(&self, store: &Store) -> Check {
        let found = async {
            Ok::<_, oversight_store::StoreError>((
                store.size().await?,
                latest(store, Some(SELF_SOURCE), retention::TRIMMED).await?,
            ))
        };
        let (status, since, detail) = match found.await {
            Ok((size, trimmed)) => {
                let used = format!("{} of {} MiB", size / 1024 / 1024, self.max_bytes / 1024 / 1024);
                match trimmed {
                    Some(t) if warns(&t) => {
                        (CheckStatus::Warn, t.ts, format!("{used}; deleted old data early, see event {}", t.id))
                    }
                    Some(t) => (CheckStatus::Ok, t.ts + EVENT_WARN, used),
                    None => (CheckStatus::Ok, self.started, used),
                }
            }
            Err(e) => (CheckStatus::Unknown, Utc::now(), format!("can't read the store: {e}")),
        };
        Check { id: STORE_CHECK.into(), kind: "store".into(), status, since, detail: Some(detail) }
    }

    fn disk_check(&self) -> Check {
        let (status, detail) = match free_space(&self.data_dir) {
            Ok((free, total)) => (
                disk_status(free, total),
                format!("{:.1} of {:.1} GiB free", free as f64 / GIB as f64, total as f64 / GIB as f64),
            ),
            Err(e) => (CheckStatus::Unknown, format!("can't read free space: {e}")),
        };
        let mut state = self.disk.lock().expect("disk check lock");
        if state.0 != status {
            *state = (status, Utc::now());
        }
        Check { id: DISK_CHECK.into(), kind: "disk".into(), status, since: state.1, detail: Some(detail) }
    }
}

/// The latest event with this action
async fn latest(store: &Store, source: Option<&str>, action: &str) -> oversight_store::Result<Option<Event>> {
    let query = EventQuery {
        filter: EventFilter { source: source.map(Into::into), action: Some(action.into()), ..Default::default() },
        limit: Some(1),
        ..Default::default()
    };
    Ok(store.events(query).await?.events.into_iter().next())
}

fn warns(e: &Event) -> bool {
    e.ts + EVENT_WARN > Utc::now()
}

/// Bytes free to this user and in total on the file system holding `path`
fn free_space(path: &Path) -> std::io::Result<(u64, u64)> {
    let s = rustix::fs::statvfs(path)?;
    Ok((s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize))
}

/// Relative to the disk, with a floor so a large disk doesn't warn with plenty of space left
fn disk_status(free: u64, total: u64) -> CheckStatus {
    if free < (total / 50).min(2 * GIB) {
        CheckStatus::Crit
    } else if free < (total / 10).min(10 * GIB) {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    }
}

/// The checks a config produces. Sources add their own as they find what they watch, see
/// [`Checks::live`].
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
    specs.push(CheckSpec {
        id: STORE_CHECK.into(),
        kind: "store".into(),
        description: "the database stays under its size limit".into(),
    });
    specs.push(CheckSpec {
        id: DISK_CHECK.into(),
        kind: "disk".into(),
        description: "free disk space for the database".into(),
    });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_status_scales_with_the_disk() {
        // A 20 GiB disk: warns under 2 GiB, critical under 0.4
        assert_eq!(disk_status(3 * GIB, 20 * GIB), CheckStatus::Ok);
        assert_eq!(disk_status(GIB, 20 * GIB), CheckStatus::Warn);
        assert_eq!(disk_status(GIB / 4, 20 * GIB), CheckStatus::Crit);
        // A 4 TiB disk: 10 and 2 GiB
        assert_eq!(disk_status(11 * GIB, 4096 * GIB), CheckStatus::Ok);
        assert_eq!(disk_status(9 * GIB, 4096 * GIB), CheckStatus::Warn);
        assert_eq!(disk_status(GIB, 4096 * GIB), CheckStatus::Crit);
        let (free, total) = free_space(Path::new("/")).unwrap();
        assert!(free <= total && total > 0);
    }
}
