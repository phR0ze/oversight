//! The retention job: deletes data older than the configured retention, shortly after startup and
//! then once a day, and keeps the database under its size limit in between. See "Retention
//! defaults" in `docs/design.md`.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use oversight_core::api::StatsQuery;
use oversight_core::config::{EffectiveRetention, SELF_SOURCE};
use oversight_core::event::{Category, Event, Outcome, Severity};
use oversight_store::{Cutoffs, Store, Trimmed, WriteBatch};
use tokio_util::sync::CancellationToken;

/// Delay before the first run, so startup isn't slowed down
const FIRST_RUN: Duration = Duration::from_secs(60);
const PRUNE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const SIZE_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Raised when data was deleted early because the database reached its size limit
pub const TRIMMED: &str = "store.trimmed";

pub async fn run(host: String, store: Store, retention: EffectiveRetention, shutdown: CancellationToken) {
    let mut wait = FIRST_RUN;
    let mut pruned: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        wait = SIZE_INTERVAL;
        if pruned.is_none_or(|t| t.elapsed() >= PRUNE_INTERVAL) {
            pruned = Some(Instant::now());
            match store.prune(cutoffs(retention, Utc::now())).await {
                Ok(p) => tracing::info!(
                    "retention: deleted {} event(s), {} raw payload(s), {} rollup row(s)",
                    p.events,
                    p.raw,
                    p.rollups
                ),
                Err(e) => tracing::error!("retention failed, retrying in a day: {e}"),
            }
        }
        if let Err(e) = enforce_size(&host, &store, max_bytes(retention)).await {
            tracing::error!("enforcing the database size limit failed: {e}");
        }
    }
}

pub fn max_bytes(r: EffectiveRetention) -> u64 {
    u64::from(r.max_database_mb) * 1024 * 1024
}

/// Delete the oldest data if the database is too large, and say so in an event
pub async fn enforce_size(host: &str, store: &Store, max: u64) -> oversight_store::Result<Trimmed> {
    let trimmed = store.trim(max).await?;
    if trimmed == Trimmed::default() {
        return Ok(trimmed);
    }
    tracing::warn!(
        "database over its limit of {} MiB: deleted {} raw payload(s) and {} event(s) early",
        max / 1024 / 1024,
        trimmed.raw,
        trimmed.events
    );
    let mut e = Event::new(host, SELF_SOURCE, Category::System, TRIMMED);
    e.outcome = Outcome::Failure;
    e.severity = Severity::Warn;
    e.attrs.insert("raw".into(), trimmed.raw.into());
    e.attrs.insert("events".into(), trimmed.events.into());
    e.attrs.insert("max_mb".into(), (max / 1024 / 1024).into());
    store.write(WriteBatch { events: vec![e], ..Default::default() }).await?;
    Ok(trimmed)
}

/// Minute rollups are kept as long as statistics can use them; hourly ones as long as events
pub fn cutoffs(r: EffectiveRetention, now: DateTime<Utc>) -> Cutoffs {
    let days = |d: u32| now - chrono::Duration::days(d.into());
    Cutoffs {
        events: days(r.event_days),
        raw: days(r.raw_days),
        minute_rollups: now - chrono::Duration::days(StatsQuery::MINUTE_DAYS),
        hour_rollups: days(r.event_days),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oversight_core::Role;
    use oversight_core::api::EventQuery;
    use oversight_core::config::Retention;

    #[test]
    fn cutoffs_follow_the_retention_defaults() {
        let now = Utc::now();
        let day = chrono::Duration::days(1);
        let hub = cutoffs(Retention::default().effective(Role::Hub), now);
        assert_eq!(hub.events, now - day * 365);
        assert_eq!(hub.raw, now - day * 14);
        assert_eq!(hub.minute_rollups, now - day * 14);
        assert_eq!(hub.hour_rollups, now - day * 365);
        let edge = cutoffs(Retention { raw_days: Some(3), ..Default::default() }.effective(Role::Edge), now);
        assert_eq!(edge.events, now - day * 90);
        assert_eq!(edge.raw, now - day * 3);
    }

    #[tokio::test]
    async fn trimming_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("events.db")).unwrap();
        assert_eq!(enforce_size("vps-a", &store, 1 << 30).await.unwrap(), Trimmed::default());
        assert!(store.events(EventQuery::default()).await.unwrap().events.is_empty());

        let mut e = Event::new("vps-a", "test", Category::Auth, "login");
        e.attrs.insert("text".into(), "x".repeat(100).into());
        store.write(WriteBatch { events: vec![e], ..Default::default() }).await.unwrap();
        assert_eq!(enforce_size("vps-a", &store, 1).await.unwrap().events, 1);
        let events = store.events(EventQuery::default()).await.unwrap().events;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, TRIMMED);
        assert_eq!(events[0].attrs["events"], 1);
    }
}
