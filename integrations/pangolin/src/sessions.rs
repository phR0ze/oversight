//! Sign-ins to Pangolin itself, from the dashboard or a client's device-code flow. Pangolin records
//! none of them in its audit logs, but each one creates a row in its `session` table, which this
//! polls through the helper, without ever seeing a session's ID. How Pangolin creates, refreshes
//! and deletes sessions is in this integration's `README.md`.
//!
//! - **Look-back window.** Each poll reads every session issued in the [`WINDOW_MS`] before the
//!   newest one seen. Pangolin marks a browser session that approves a device's sign-in only after
//!   the fact, at most 5 minutes after the session was issued, and sets `issuedAt` before inserting,
//!   so sign-ins at nearly the same moment can be committed out of order. Both stay within the
//!   window.
//! - **Checkpoint.** The newest `issuedAt` and the sessions in the window: what was reported and
//!   whether each had approved a device. It commits together with the events. The first run
//!   records the window without events, so history isn't imported.
//! - **Events.** A session not seen before is a `login`; one that approves a device afterwards adds
//!   a `device.approve`. A device's own session is an ordinary `login`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use oversight_core::event::{Category, Entity, Event, Origin, Outcome, Severity};
use oversight_integration::{BoxFuture, Source, SourceContext, redact};
use oversight_store::WriteBatch;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::PangolinSessionsSource;
use crate::db::{DbError, MAX_ROWS, PangolinDb, Session};

/// How far before the newest session each poll reads again. Pangolin lets a session approve a
/// device only while it is at most 5 minutes old.
pub const WINDOW_MS: i64 = 5 * 60 * 1000;

pub struct PangolinSessions {
    config: PangolinSessionsSource,
}

impl PangolinSessions {
    pub fn new(config: PangolinSessionsSource) -> Self {
        Self { config }
    }
}

/// A session in the window, keyed by [`key`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Seen {
    issued_at: i64,
    /// Whether it had approved a device when last read
    approved: bool,
}

/// The source's checkpoint
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Progress {
    /// The newest `issuedAt` read, in Unix milliseconds; `None` while Pangolin had no sessions
    newest: Option<i64>,
    /// Sessions issued in the window before `newest`
    seen: BTreeMap<String, Seen>,
}

impl Progress {
    /// Where the next read starts
    fn since(&self) -> i64 {
        self.newest.map_or(0, |n| n.saturating_sub(WINDOW_MS))
    }
}

/// What tells sessions apart: the user, the time to the millisecond and the IP. The session's own
/// ID never leaves Pangolin's database.
fn key(s: &Session) -> String {
    format!("{}/{}/{}", s.user_id, s.issued_at, s.ip.as_deref().unwrap_or(""))
}

impl Source for PangolinSessions {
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
            let mut failing: Option<String> = None;
            let mut interval = tokio::time::interval(Duration::from_secs(self.config.interval_secs.into()));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ctx.shutdown.cancelled() => return Ok(()),
                    _ = interval.tick() => {}
                }
                match poll(&ctx, &id, &db, &mut progress).await {
                    Ok(()) => {
                        if failing.take().is_some() {
                            tracing::info!(source = %id, "reading Pangolin's sessions works again");
                        }
                    }
                    Err(PollError::Store(e)) => return Err(e),
                    Err(PollError::Db(DbError::Missing)) => {
                        if failing.as_deref() != Some("missing") {
                            tracing::info!(source = %id, "Pangolin's database doesn't exist yet");
                            failing = Some("missing".into());
                        }
                    }
                    Err(PollError::Db(DbError::Failed(e))) => {
                        // Pangolin stopped, or an upgrade changed its schema: keep trying, loudly once
                        if failing.as_ref() != Some(&e) {
                            tracing::warn!(source = %id, "reading Pangolin's sessions failed: {e}");
                            failing = Some(e);
                        }
                    }
                }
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

/// Read the window and store what's new in it
async fn poll(
    ctx: &SourceContext,
    id: &str,
    db: &PangolinDb,
    progress: &mut Option<Progress>,
) -> Result<(), PollError> {
    let Some(prev) = progress.as_ref() else {
        // First run: the sessions in the window are the starting point, not news
        let newest = db.sessions(0, 0).await?.newest;
        let start = Progress { newest, seen: BTreeMap::new() };
        let sessions = if newest.is_some() { read(db, start.since()).await? } else { Vec::new() };
        let (_, next) = step(&ctx.host, id, &start, &sessions, Utc::now());
        tracing::info!(source = %id, "starting at the newest session, {} in the look-back window", next.seen.len());
        commit(ctx, id, Vec::new(), &next).await?;
        *progress = Some(next);
        return Ok(());
    };
    let sessions = read(db, prev.since()).await?;
    let (events, next) = step(&ctx.host, id, prev, &sessions, Utc::now());
    if next == *prev {
        return Ok(());
    }
    let count = events.len();
    let result = commit(ctx, id, events, &next).await?;
    if count > 0 {
        tracing::info!(source = %id, "read {} session(s): {} new event(s)", sessions.len(), result.inserted);
    }
    *progress = Some(next);
    Ok(())
}

/// Every session issued at or after `since`, oldest first, in pages of [`MAX_ROWS`]
async fn read(db: &PangolinDb, mut since: i64) -> Result<Vec<Session>, DbError> {
    let mut out: Vec<Session> = Vec::new();
    loop {
        let page = db.sessions(since, MAX_ROWS).await?.sessions;
        let full = page.len() >= MAX_ROWS as usize;
        let last = page.last().map(|s| s.issued_at);
        // Pages overlap at their boundary time: keep the sessions not already read
        for s in page {
            if out.iter().rev().take_while(|o| o.issued_at == s.issued_at).all(|o| key(o) != key(&s)) {
                out.push(s);
            }
        }
        match last {
            Some(last) if full => {
                if last == since {
                    // A full page of one millisecond: skip past it rather than read it forever
                    tracing::warn!("more than {MAX_ROWS} Pangolin sessions issued at {since}, some are skipped");
                    since = last + 1;
                } else {
                    since = last;
                }
            }
            _ => return Ok(out),
        }
    }
}

/// The events for `sessions` (the window as read now) and the checkpoint after them
fn step(
    host: &str,
    source: &str,
    prev: &Progress,
    sessions: &[Session],
    recv: DateTime<Utc>,
) -> (Vec<Event>, Progress) {
    let mut next = prev.clone();
    let mut events = Vec::new();
    for s in sessions {
        let k = key(s);
        match next.seen.get_mut(&k) {
            None => {
                events.push(login(host, source, &k, s, recv));
                if s.device_auth_used {
                    events.push(approve(host, source, &k, s, recv));
                }
                next.seen.insert(k, Seen { issued_at: s.issued_at, approved: s.device_auth_used });
            }
            Some(seen) if s.device_auth_used && !seen.approved => {
                events.push(approve(host, source, &k, s, recv));
                seen.approved = true;
            }
            Some(_) => {}
        }
        next.newest = next.newest.max(Some(s.issued_at));
    }
    let since = next.since();
    next.seen.retain(|_, s| s.issued_at >= since);
    (events, next)
}

/// `login`: a session was issued
fn login(host: &str, source: &str, key: &str, s: &Session, recv: DateTime<Utc>) -> Event {
    let mut e = event(host, source, "login", s, recv);
    e.ts = DateTime::from_timestamp_millis(s.issued_at).unwrap_or(recv);
    e.fingerprint = Some(format!("{host}/{source}/session/{key}"));
    e
}

/// `device.approve`: a browser session approved a device's sign-in. Pangolin doesn't record when,
/// so the time is when it was noticed.
fn approve(host: &str, source: &str, key: &str, s: &Session, recv: DateTime<Utc>) -> Event {
    let mut e = event(host, source, "device.approve", s, recv);
    if let Some(issued) = DateTime::from_timestamp_millis(s.issued_at) {
        e.attrs.insert("session_issued_at".into(), issued.to_rfc3339().into());
    }
    e.fingerprint = Some(format!("{host}/{source}/session/{key}/approve"));
    e
}

fn event(host: &str, source: &str, action: &str, s: &Session, recv: DateTime<Utc>) -> Event {
    let mut e = Event::new(host, source, Category::Auth, action);
    e.outcome = Outcome::Success;
    e.severity = Severity::Notice;
    e.recv = recv;
    e.ts = recv;
    e.actor = Some(Entity { kind: "user".into(), id: Some(s.user_id.clone()), name: s.username.clone() });
    let ip = s.ip.as_deref().and_then(|ip| ip.parse().ok());
    let country = s.country_code.clone().filter(|c| !c.is_empty());
    let asn = s.asn.and_then(|a| u32::try_from(a).ok());
    if ip.is_some() || country.is_some() || asn.is_some() {
        e.origin = Some(Origin { ip, country, asn });
    }
    if let Some(agent) = &s.user_agent {
        let mut attrs = Map::from_iter([("user_agent".to_owned(), Value::from(agent.as_str()))]);
        redact::object(&mut attrs);
        e.attrs.extend(attrs);
    }
    e
}

async fn commit(
    ctx: &SourceContext,
    id: &str,
    events: Vec<Event>,
    next: &Progress,
) -> anyhow::Result<oversight_store::WriteResult> {
    let checkpoint = Some((id.to_owned(), serde_json::to_string(next)?));
    Ok(ctx.store.write(WriteBatch { events, checkpoint, ..Default::default() }).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdb;
    use oversight_core::api::EventQuery;
    use oversight_store::Store;
    use tokio_util::sync::CancellationToken;

    const ALICE: &str = "u1x9k2p8q7";

    fn session(issued_at: i64, ip: &str, approved: bool) -> Session {
        Session {
            user_id: ALICE.into(),
            username: Some("alice".into()),
            issued_at,
            device_auth_used: approved,
            ip: Some(ip.into()),
            user_agent: Some("Mozilla/5.0 (X11; Linux x86_64)".into()),
            country_code: Some("US".into()),
            asn: Some(64496),
        }
    }

    fn actions(events: &[Event]) -> Vec<&str> {
        events.iter().map(|e| e.action.as_str()).collect()
    }

    #[test]
    fn maps_a_sign_in() {
        let t = 1_790_000_000_123;
        let (events, _) =
            step("vps-a", "sessions", &Progress::default(), &[session(t, "192.0.2.10", false)], Utc::now());
        let [e] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((e.category.as_str(), e.action.as_str(), e.severity), ("auth", "login", Severity::Notice));
        assert_eq!(e.outcome, Outcome::Success);
        assert_eq!(e.ts.timestamp_millis(), t);
        let actor = e.actor.as_ref().unwrap();
        assert_eq!(
            (actor.kind.as_str(), actor.id.as_deref(), actor.name.as_deref()),
            ("user", Some(ALICE), Some("alice"))
        );
        let origin = e.origin.as_ref().unwrap();
        assert_eq!(origin.ip, Some("192.0.2.10".parse().unwrap()));
        assert_eq!((origin.country.as_deref(), origin.asn), (Some("US"), Some(64496)));
        assert_eq!(e.attrs["user_agent"], "Mozilla/5.0 (X11; Linux x86_64)");
        assert_eq!(e.fingerprint.as_deref(), Some(format!("vps-a/sessions/session/{ALICE}/{t}/192.0.2.10").as_str()));
    }

    #[test]
    fn device_sign_in_is_a_login_then_an_approval() {
        let t = 1_790_000_000_000;
        let browser = session(t, "192.0.2.10", false);
        let (events, p) = step("vps-a", "s", &Progress::default(), std::slice::from_ref(&browser), Utc::now());
        assert_eq!(actions(&events), ["login"]);

        // The browser approves the device's code, then the device gets its own session
        let approved = Session { device_auth_used: true, ..browser.clone() };
        let device =
            Session { user_agent: Some("pangolin-cli/1.0".into()), ..session(t + 24_000, "192.0.2.20", false) };
        let (events, p) = step("vps-a", "s", &p, &[approved.clone(), device.clone()], Utc::now());
        assert_eq!(actions(&events), ["device.approve", "login"]);
        assert_eq!(events[0].origin.as_ref().unwrap().ip, Some("192.0.2.10".parse().unwrap()));
        assert!(events[0].fingerprint.as_deref().unwrap().ends_with("/approve"));
        assert_eq!(events[1].attrs["user_agent"], "pangolin-cli/1.0");

        // Nothing changes: nothing to report
        let (events, again) = step("vps-a", "s", &p, &[approved, device], Utc::now());
        assert!(events.is_empty());
        assert_eq!(again, p);

        // Already approved when first read, e.g. after the agent was down
        let late = session(t + 60_000, "192.0.2.30", true);
        let (events, _) = step("vps-a", "s", &p, &[late], Utc::now());
        assert_eq!(actions(&events), ["login", "device.approve"]);
    }

    #[test]
    fn same_issue_time_across_polls() {
        let t = 1_790_000_000_000;
        let a = session(t, "192.0.2.10", false);
        let b = session(t, "192.0.2.11", false);
        let (events, p) = step("vps-a", "s", &Progress::default(), std::slice::from_ref(&a), Utc::now());
        assert_eq!(events.len(), 1);
        // `b` was committed after the first read, at the same millisecond
        let (events, p) = step("vps-a", "s", &p, &[a.clone(), b.clone()], Utc::now());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].origin.as_ref().unwrap().ip, Some("192.0.2.11".parse().unwrap()));
        let (events, _) = step("vps-a", "s", &p, &[a, b], Utc::now());
        assert!(events.is_empty(), "neither is reported twice");
    }

    #[test]
    fn window_follows_the_newest_session() {
        let t = 1_790_000_000_000;
        let old = session(t, "192.0.2.10", false);
        let new = session(t + WINDOW_MS + 1, "192.0.2.11", false);
        let (_, p) = step("vps-a", "s", &Progress::default(), &[old, new], Utc::now());
        assert_eq!(p.newest, Some(t + WINDOW_MS + 1));
        assert_eq!(p.seen.len(), 1, "sessions older than the window are forgotten");
        assert_eq!(p.since(), t + 1);
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Progress>(&json).unwrap(), p);
    }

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

    fn insert(db: &rusqlite::Connection, issued_at: Option<i64>, approved: bool, ip: &str) {
        db.execute(
            "INSERT INTO session (id, userId, expiresAt, issuedAt, deviceAuthUsed, ip, userAgent, countryCode, asn)
             VALUES ('fake-session-' || hex(randomblob(4)), ?1, ?2, ?3, ?4, ?5, 'curl/8.0', 'US', 64496)",
            rusqlite::params![ALICE, i64::MAX, issued_at, approved, ip],
        )
        .unwrap();
    }

    #[tokio::test]
    async fn polls_after_recording_the_starting_point() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        let now = Utc::now().timestamp_millis();
        // Before the first run: history, one not approved yet, one without an issue time
        insert(&pangolin, Some(now - 3_600_000), false, "192.0.2.1");
        insert(&pangolin, Some(now - 1_000), false, "192.0.2.2");
        insert(&pangolin, None, false, "192.0.2.3");

        let store = Store::open(dir.path().join("events.db")).unwrap();
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let source = Arc::new(PangolinSessions::new(PangolinSessionsSource {
            id: "sessions".into(),
            db_path: Some(db.clone()),
            db_socket: None,
            interval_secs: 1,
        }));
        let task = tokio::spawn(source.run(ctx));

        eventually(|| async { store.checkpoint("sessions").await.unwrap().is_some() }).await;
        assert!(store.events(EventQuery::default()).await.unwrap().events.is_empty(), "no events on the first run");

        pangolin.execute("UPDATE session SET deviceAuthUsed = 1 WHERE ip = '192.0.2.2'", []).unwrap();
        insert(&pangolin, Some(now + 24_000), false, "192.0.2.4");
        insert(&pangolin, None, false, "192.0.2.5");
        eventually(|| async { store.events(EventQuery::default()).await.unwrap().events.len() == 2 }).await;

        let events = store.events(EventQuery::default()).await.unwrap().events;
        let mut got: Vec<_> =
            events.iter().map(|e| (e.action.as_str(), e.origin.as_ref().unwrap().ip.unwrap().to_string())).collect();
        got.sort();
        assert_eq!(got, [("device.approve", "192.0.2.2".into()), ("login", "192.0.2.4".into())]);
        assert!(events.iter().all(|e| e.actor.as_ref().unwrap().name.as_deref() == Some("alice")));

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }
}
