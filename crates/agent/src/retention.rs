//! The retention job: deletes data older than the configured retention, shortly after startup and
//! then once a day. See "Retention defaults" in `docs/design.md`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use oversight_core::api::StatsQuery;
use oversight_core::config::EffectiveRetention;
use oversight_store::{Cutoffs, Store};
use tokio_util::sync::CancellationToken;

/// Delay before the first run, so startup isn't slowed down
const FIRST_RUN: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_secs(24 * 3600);

pub async fn run(store: Store, retention: EffectiveRetention, shutdown: CancellationToken) {
    let mut wait = FIRST_RUN;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        wait = INTERVAL;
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
}
