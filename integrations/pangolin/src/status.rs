//! Pangolin's site, resource and health check status changes. Pangolin writes every change to its
//! `statusHistory` table, in every edition, before it runs any alert rules; this reads that table
//! instead of receiving alert-rule webhooks, which carry no IDs for most events, are dropped after
//! three quick attempts and are skipped during a rule's cooldown.
//!
//! - **Position.** The last row ID handled is the checkpoint, committed with the events. The first
//!   run starts at the newest row; a table whose IDs went backwards (Pangolin's database replaced)
//!   restarts there too.
//! - **Changes only.** Pangolin also writes rows that repeat an entity's status, e.g. each time a
//!   Newt reconnects. A row makes an event only if its status differs from the entity's last one,
//!   known from the rows read and, at start, from each entity's latest row up to the checkpoint.
//! - **Checks.** One per site, resource and health check, seeded from each one's latest status
//!   whenever the source starts, with the time it got that status rather than of the latest row that
//!   repeats it, then kept up to date from the rows read. Health checks that are
//!   turned off get none: their status stays `unknown` and says nothing about the service.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::config::PangolinStatusSource;
use anyhow::Context;
use chrono::{DateTime, Utc};
use oversight_core::api::{CheckSpec, CheckStatus};
use oversight_core::event::{Category, Entity, Event, Outcome, Severity};
use oversight_store::WriteBatch;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::audit::{int, str_};
use super::db::{DbError, Ids, MAX_ROWS, Names, PangolinDb, Status, Table};
use super::reads::Reads;
use oversight_integration::{BoxFuture, LiveChecks, Source, SourceContext};

pub struct PangolinStatus {
    config: PangolinStatusSource,
}

impl PangolinStatus {
    pub fn new(config: PangolinStatusSource) -> Self {
        Self { config }
    }
}

/// Each entity's last status, by entity type and ID
type LastStatus = HashMap<(String, i64), String>;

/// The source's checkpoint
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    /// Last `statusHistory` row handled
    last: i64,
}

impl Source for PangolinStatus {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn run(self: Arc<Self>, ctx: SourceContext) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(async move {
            let id = self.config.id.clone();
            let db = PangolinDb::from_config(&self.config.db_path, &self.config.db_socket)
                .context("no dbPath or dbSocket configured")?;
            let mut progress: Option<Progress> = match ctx.store.checkpoint(&id).await? {
                Some(text) => serde_json::from_str(&text).ok().or_else(|| {
                    tracing::warn!(source = %id, "ignoring unreadable checkpoint");
                    None
                }),
                None => None,
            };
            let mut seeded = false;
            let mut last_status = LastStatus::new();
            let mut reads = Reads::new(&id, ctx.health.clone());
            let mut interval = tokio::time::interval(Duration::from_secs(self.config.interval_secs.into()));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ctx.shutdown.cancelled() => return Ok(()),
                    _ = interval.tick() => {}
                }
                let read = async {
                    if !seeded {
                        let latest = db.latest_status().await?;
                        seed(&ctx.checks, &latest);
                        // A newer row than the checkpoint is still to be read, and compared with
                        // the status before it
                        let upto = progress.map_or(i64::MAX, |p| p.last);
                        last_status = latest
                            .into_iter()
                            .filter(|s| s.id <= upto)
                            .map(|s| ((s.entity_type, s.entity_id), s.status))
                            .collect();
                        seeded = true;
                    }
                    loop {
                        let full = self.poll(&ctx, &db, &mut progress, &mut last_status).await?;
                        if !full {
                            return Ok::<_, PollError>(());
                        }
                    }
                };
                let result = match read.await {
                    Ok(()) => Ok(()),
                    Err(PollError::Db(e)) => Err(e),
                    Err(PollError::Store(e)) => return Err(e),
                };
                reads.note("Pangolin's status history", result);
            }
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum PollError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Store(#[from] anyhow::Error),
}

impl PangolinStatus {
    /// Read and store one batch of new rows, returning whether there may be more
    async fn poll(
        &self,
        ctx: &SourceContext,
        db: &PangolinDb,
        progress: &mut Option<Progress>,
        last_status: &mut LastStatus,
    ) -> Result<bool, PollError> {
        let id = &self.config.id;
        let after = progress.map(|p| p.last);
        let rows =
            db.rows(Table::StatusHistory, after.unwrap_or(0), if after.is_some() { MAX_ROWS } else { 0 }).await?;
        let newest = rows.max_id.unwrap_or(0);
        let Some(after) = after.filter(|&after| after <= newest) else {
            match after {
                None => tracing::info!(source = %id, "starting at status row {newest}"),
                Some(after) => {
                    tracing::warn!(source = %id, "status IDs went back from {after} to {newest}, restarting at the newest row");
                    last_status.clear();
                }
            }
            let next = Progress { last: newest };
            commit(ctx, id, WriteBatch::default(), next).await?;
            *progress = Some(next);
            return Ok(false);
        };
        let Some(last) = rows.rows.last().and_then(|r| int(r, "id")) else {
            return Ok(false);
        };
        debug_assert!(last > after);

        // Answers stop early when rows are large, so compare with the newest row instead of the count
        let full = last < newest;
        let names = names(id, db, &rows.rows).await;
        let recv = Utc::now();
        let changes: Vec<_> = rows.rows.iter().filter(|row| changes(last_status, row)).collect();
        let repeats = rows.rows.len() - changes.len();
        let events: Vec<Event> = changes.into_iter().map(|row| map(&ctx.host, id, &names, row, recv)).collect();
        let next = Progress { last };
        let result = commit(ctx, id, WriteBatch { events, ..Default::default() }, next).await?;
        *progress = Some(next);
        for row in &rows.rows {
            update_check(&ctx.checks, row, &names);
        }
        tracing::info!(
            source = %id,
            "read {} status row(s): {} new event(s), {repeats} unchanged",
            rows.rows.len(),
            result.inserted
        );
        Ok(full)
    }
}

async fn commit(
    ctx: &SourceContext,
    id: &str,
    mut batch: WriteBatch,
    next: Progress,
) -> anyhow::Result<oversight_store::WriteResult> {
    batch.checkpoint = Some((id.to_owned(), serde_json::to_string(&next)?));
    Ok(ctx.store.write(batch).await?)
}

/// Names for the entities in `rows`. Without them events and checks carry IDs only.
async fn names(source: &str, db: &PangolinDb, rows: &[Map<String, Value>]) -> Names {
    let mut ids = Ids::default();
    for row in rows {
        let Some(id) = int(row, "entityId") else { continue };
        match str_(row, "entityType") {
            Some("site") => ids.sites.insert(id),
            Some("resource") => ids.resources.insert(id),
            Some("health_check") => ids.health_checks.insert(id),
            _ => false,
        };
    }
    if ids.is_empty() {
        return Names::default();
    }
    db.names(ids).await.unwrap_or_else(|e| {
        tracing::warn!(%source, "Pangolin database unavailable, events carry IDs only: {e}");
        Names::default()
    })
}

fn name(names: &Names, entity_type: &str, id: i64) -> Option<String> {
    match entity_type {
        "site" => names.sites.get(&id).cloned(),
        "resource" => names.resources.get(&id).map(|r| r.name.clone()),
        "health_check" => names.health_checks.get(&id).cloned(),
        _ => None,
    }
}

/// Whether `row` changes its entity's status, which it then records. A row without an entity or a
/// status counts as a change.
fn changes(last: &mut LastStatus, row: &Map<String, Value>) -> bool {
    let (Some(entity_type), Some(id), Some(status)) =
        (str_(row, "entityType"), int(row, "entityId"), str_(row, "status"))
    else {
        return true;
    };
    last.insert((entity_type.to_owned(), id), status.to_owned()).as_deref() != Some(status)
}

/// A `statusHistory` row as an event
fn map(host: &str, source: &str, names: &Names, row: &Map<String, Value>, recv: DateTime<Utc>) -> Event {
    let entity_type = str_(row, "entityType").unwrap_or("unknown");
    let status = str_(row, "status").unwrap_or("unknown");
    let known = match (entity_type, status) {
        ("site", "offline") => Some((Category::Network, Outcome::Failure, Severity::Crit)),
        ("site", "online") => Some((Category::Network, Outcome::Success, Severity::Notice)),
        ("resource" | "health_check", "unhealthy" | "degraded") => {
            Some((Category::Service, Outcome::Failure, Severity::Warn))
        }
        ("resource" | "health_check", "healthy") => Some((Category::Service, Outcome::Success, Severity::Notice)),
        _ => None,
    };
    let (category, outcome, severity) =
        known.unwrap_or((Category::Other("pangolin".into()), Outcome::Unknown, Severity::Info));
    let mut e = Event::new(host, source, category, format!("{entity_type}.{status}"));
    e.outcome = outcome;
    e.severity = severity;
    e.recv = recv;
    e.ts = int(row, "timestamp").and_then(|s| DateTime::from_timestamp(s, 0)).unwrap_or(recv);
    if let Some(entity_id) = int(row, "entityId") {
        e.target = Some(Entity {
            kind: entity_type.into(),
            id: Some(entity_id.to_string()),
            name: name(names, entity_type, entity_id),
        });
    }
    if let Some(row_id) = int(row, "id") {
        e.fingerprint = Some(format!("{host}/{source}/status/{row_id}"));
        e.attrs.insert("status_id".into(), row_id.into());
    }
    if let Some(org) = str_(row, "orgId") {
        e.attrs.insert("org_id".into(), org.into());
    }
    e
}

/// Checks for the latest status of every entity, as Pangolin has it now
fn seed(checks: &LiveChecks, latest: &[Status]) {
    for s in latest {
        if s.enabled == Some(false) {
            checks.remove(&format!("{}.{}", s.entity_type, s.entity_id));
            continue;
        }
        let since = DateTime::from_timestamp(s.since.unwrap_or(s.timestamp), 0).unwrap_or_else(Utc::now);
        set_check(checks, &s.entity_type, s.entity_id, &s.status, s.name.as_deref(), since);
    }
}

fn update_check(checks: &LiveChecks, row: &Map<String, Value>, names: &Names) {
    let (Some(entity_type), Some(id), Some(status)) =
        (str_(row, "entityType"), int(row, "entityId"), str_(row, "status"))
    else {
        return;
    };
    if entity_type == "health_check" && names.disabled_health_checks.contains(&id) {
        checks.remove(&format!("{entity_type}.{id}"));
        return;
    }
    let since = int(row, "timestamp").and_then(|s| DateTime::from_timestamp(s, 0)).unwrap_or_else(Utc::now);
    set_check(checks, entity_type, id, status, name(names, entity_type, id).as_deref(), since);
}

/// `site.<id>`, `resource.<id>` or `health_check.<id>`; other kinds of entity get no check
fn set_check(checks: &LiveChecks, entity_type: &str, id: i64, status: &str, name: Option<&str>, since: DateTime<Utc>) {
    let (good, noun) = match entity_type {
        "site" => ("online", "Pangolin site"),
        "resource" => ("healthy", "Pangolin resource"),
        "health_check" => ("healthy", "Pangolin health check"),
        _ => return,
    };
    let label = name.map_or_else(|| id.to_string(), str::to_owned);
    let spec = CheckSpec {
        id: format!("{entity_type}.{id}"),
        kind: entity_type.into(),
        description: format!("{noun} {label} is {good}"),
    };
    checks.set(spec, check_status(status), since, Some(format!("{label}: {status}")));
}

fn check_status(status: &str) -> CheckStatus {
    match status {
        "online" | "healthy" => CheckStatus::Ok,
        "degraded" => CheckStatus::Warn,
        "offline" | "unhealthy" => CheckStatus::Crit,
        _ => CheckStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdb;
    use oversight_core::api::{EventFilter, EventQuery};
    use oversight_store::Store;
    use tokio_util::sync::CancellationToken;

    /// Wait up to 5 seconds for `check` to hold
    async fn eventually<F: Future<Output = bool>>(mut check: impl FnMut() -> F) {
        for _ in 0..100 {
            if check().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("condition not reached in time");
    }

    fn change(conn: &rusqlite::Connection, entity_type: &str, id: i64, status: &str, ts: i64) {
        conn.execute(
            "INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp) VALUES (?1, ?2, 'org-1', ?3, ?4)",
            rusqlite::params![entity_type, id, status, ts],
        )
        .unwrap();
    }

    fn check(checks: &LiveChecks, id: &str) -> Option<(CheckStatus, DateTime<Utc>)> {
        checks.checks().into_iter().find(|c| c.id == id).map(|c| (c.status, c.since))
    }

    #[test]
    fn maps_status_rows() {
        let names = Names { sites: [(42, "homelab".to_owned())].into(), ..Default::default() };
        let row = |entity_type: &str, status: &str| -> Map<String, Value> {
            serde_json::from_value(serde_json::json!({"id": 9, "entityType": entity_type, "entityId": 42,
                "orgId": "org-1", "status": status, "timestamp": 1_790_000_000}))
            .unwrap()
        };
        let recv = Utc::now();
        let offline = map("vps-a", "status", &names, &row("site", "offline"), recv);
        assert_eq!((offline.action.as_str(), offline.severity), ("site.offline", Severity::Crit));
        assert_eq!(offline.category, Category::Network);
        assert_eq!(offline.target.as_ref().unwrap().name.as_deref(), Some("homelab"));
        assert_eq!(offline.fingerprint.as_deref(), Some("vps-a/status/status/9"));
        assert_eq!(offline.ts, DateTime::from_timestamp(1_790_000_000, 0).unwrap());
        let degraded = map("vps-a", "status", &names, &row("resource", "degraded"), recv);
        assert_eq!((degraded.category, degraded.severity), (Category::Service, Severity::Warn));
        assert!(degraded.target.unwrap().name.is_none());
        let healthy = map("vps-a", "status", &names, &row("health_check", "healthy"), recv);
        assert_eq!((healthy.outcome, healthy.severity), (Outcome::Success, Severity::Notice));
        let odd = map("vps-a", "status", &names, &row("health_check", "unknown"), recv);
        assert_eq!((odd.category, odd.action.as_str()), (Category::Other("pangolin".into()), "health_check.unknown"));
    }

    #[tokio::test]
    async fn seeds_checks_and_reports_changes() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        change(&pangolin, "site", 42, "online", 1_790_000_000);
        change(&pangolin, "health_check", 5, "unhealthy", 1_790_000_010);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let checks = ctx.checks.clone();
        let config = PangolinStatusSource { id: "status".into(), db_path: Some(db), db_socket: None, interval_secs: 1 };
        let task = tokio::spawn(Arc::new(PangolinStatus::new(config)).run(ctx));

        // Seeded from Pangolin's current state, without events for the past
        eventually(|| async { store.checkpoint("status").await.unwrap().is_some() }).await;
        let online_since = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        assert_eq!(check(&checks, "site.42"), Some((CheckStatus::Ok, online_since)));
        assert_eq!(check(&checks, "health_check.5").unwrap().0, CheckStatus::Crit);
        assert!(checks.specs().iter().any(|s| s.description == "Pangolin site homelab is online"));
        assert!(store.events(EventQuery::default()).await.unwrap().events.is_empty());

        change(&pangolin, "site", 42, "offline", 1_790_000_100);
        let filter = EventFilter { action: Some("site.offline".into()), ..Default::default() };
        let query = EventQuery { filter, ..Default::default() };
        eventually(|| async { store.events(query.clone()).await.unwrap().events.len() == 1 }).await;
        let offline_since = DateTime::from_timestamp(1_790_000_100, 0).unwrap();
        eventually(|| async { check(&checks, "site.42") == Some((CheckStatus::Crit, offline_since)) }).await;
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_restart_keeps_since_despite_repeated_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        change(&pangolin, "site", 42, "offline", 1_790_000_000);
        change(&pangolin, "site", 42, "online", 1_790_000_100);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let config = PangolinStatusSource { id: "status".into(), db_path: Some(db), db_socket: None, interval_secs: 1 };
        let online_since = DateTime::from_timestamp(1_790_000_100, 0).unwrap();
        // Newt reconnects before each start, repeating the status, also while the agent is down
        for reconnect in 1..=2 {
            change(&pangolin, "site", 42, "online", 1_790_000_100 + reconnect * 1000);
            let shutdown = CancellationToken::new();
            let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
            let checks = ctx.checks.clone();
            let task = tokio::spawn(Arc::new(PangolinStatus::new(config.clone())).run(ctx));
            let handled = Some(format!(r#"{{"last":{}}}"#, reconnect + 2));
            eventually(|| async { store.checkpoint("status").await.unwrap() == handled }).await;
            assert_eq!(check(&checks, "site.42"), Some((CheckStatus::Ok, online_since)));
            shutdown.cancel();
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn reports_only_changes_and_skips_disabled_checks() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        change(&pangolin, "site", 42, "online", 1_790_000_000);
        change(&pangolin, "health_check", 6, "unknown", 1_790_000_000); // turned off
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let config = PangolinStatusSource { id: "status".into(), db_path: Some(db), db_socket: None, interval_secs: 1 };
        let start = || {
            let shutdown = CancellationToken::new();
            let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
            let checks = ctx.checks.clone();
            let task = tokio::spawn(Arc::new(PangolinStatus::new(config.clone())).run(ctx));
            (shutdown, checks, task)
        };
        let handled = |last: i64| {
            let store = store.clone();
            async move { store.checkpoint("status").await.unwrap() == Some(format!(r#"{{"last":{last}}}"#)) }
        };
        let actions = || async {
            let events = store.events(EventQuery::default()).await.unwrap().events;
            let mut actions: Vec<_> = events.into_iter().map(|e| e.action).collect();
            actions.sort();
            actions
        };

        let (shutdown, checks, task) = start();
        eventually(|| handled(2)).await;
        assert!(check(&checks, "health_check.6").is_none(), "a disabled health check has no check");
        for (entity_type, id, status) in [
            ("site", 42, "online"),
            ("site", 42, "offline"),
            ("site", 42, "offline"),
            ("health_check", 5, "healthy"),
            ("health_check", 5, "healthy"),
            ("health_check", 6, "unknown"),
        ] {
            change(&pangolin, entity_type, id, status, 1_790_000_100);
        }
        eventually(|| handled(8)).await;
        assert_eq!(actions().await, ["health_check.healthy", "site.offline"]);
        assert_eq!(check(&checks, "health_check.5").unwrap().0, CheckStatus::Ok);
        assert!(check(&checks, "health_check.6").is_none());
        shutdown.cancel();
        task.await.unwrap().unwrap();

        // A change made while the agent was down is compared with the status before it, not after
        change(&pangolin, "site", 42, "online", 1_790_000_200);
        let (shutdown, _, task) = start();
        eventually(|| handled(9)).await;
        assert_eq!(actions().await, ["health_check.healthy", "site.offline", "site.online"]);
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }
}
