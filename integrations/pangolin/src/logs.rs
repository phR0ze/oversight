//! Pangolin's audit logs, read from its database. Pangolin's own event streaming is a poll of the
//! same tables, so this gets the same rows, without a listener, token or Enterprise license, and
//! without Pangolin dropping what an agent that was down for a day didn't take.
//!
//! - **Positions.** The last row ID read from each log table is the checkpoint, committed together
//!   with the batch's events, so every row is handled once. Row IDs are assigned in commit order
//!   (SQLite has one writer), so nothing is skipped behind the position.
//! - **First run.** Without a checkpoint, every table starts at its newest row, like a new event
//!   streaming destination: history isn't imported.
//! - **A table whose IDs went backwards** (Pangolin's database replaced) restarts at its newest row.
//!   One that Pangolin's retention emptied goes on from where it was: its IDs do too.
//! - **Log settings.** Pangolin writes no rows for a log whose retention an organization leaves at 0,
//!   the default for all but request logs, so an empty table can mean the log is off. A
//!   `pangolin_logging.<org>` check per organization warns about that.
//! - Rows become events as in [`super::audit`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::PangolinLogsSource;
use anyhow::Context;
use chrono::Utc;
use oversight_core::api::{CheckSpec, CheckStatus};
use oversight_store::WriteBatch;
use serde::{Deserialize, Serialize};

use super::audit::{self, LogRow, Positions};
use super::db::{LogRetention, PangolinDb, Table};
use super::reads::Reads;
use oversight_integration::{BoxFuture, LiveChecks, Source, SourceContext};

/// Rows read from one table at a time. Pangolin's event streaming sends batches of 250.
const BATCH: u32 = 250;

/// How often the organizations' log settings are read. Pangolin itself caches them for 5 minutes.
const SETTINGS_EVERY: Duration = Duration::from_secs(300);

pub struct PangolinLogs {
    config: PangolinLogsSource,
}

impl PangolinLogs {
    pub fn new(config: PangolinLogsSource) -> Self {
        Self { config }
    }
}

/// The source's checkpoint
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    /// Last row ID handled per log type (`request`, `access`, ...)
    tables: BTreeMap<String, i64>,
    /// Denied requests stored as events per hour (Unix time / 3600)
    #[serde(default)]
    denied: BTreeMap<i64, u32>,
}

impl Progress {
    /// This source's checkpoint
    fn parse(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }
}

impl Source for PangolinLogs {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn run(self: Arc<Self>, ctx: SourceContext) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(async move {
            let id = self.config.id.clone();
            let db = PangolinDb::from_config(&self.config.db_path, &self.config.db_socket)
                .context("no dbPath or dbSocket configured")?;
            let mut progress = match ctx.store.checkpoint(&id).await? {
                Some(text) => Progress::parse(&text).unwrap_or_else(|| {
                    tracing::warn!(source = %id, "ignoring unreadable checkpoint");
                    Progress::default()
                }),
                None => Progress::default(),
            };
            let mut poller = Poller {
                source: &self,
                ctx: &ctx,
                db: &db,
                reads: Reads::new(&id, ctx.health.clone()),
                orgs: BTreeSet::new(),
            };
            let mut settings_read: Option<Instant> = None;
            let mut interval = tokio::time::interval(Duration::from_secs(self.config.interval_secs.into()));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ctx.shutdown.cancelled() => return Ok(()),
                    _ = interval.tick() => {}
                }
                if settings_read.is_none_or(|t| t.elapsed() >= SETTINGS_EVERY) {
                    // Tried again at the next poll if it failed
                    settings_read = poller.settings().await.then(Instant::now);
                }
                for table in Table::LOGS {
                    if ctx.shutdown.is_cancelled() {
                        return Ok(());
                    }
                    poller.table(table, &mut progress).await?;
                }
            }
        })
    }
}

struct Poller<'a> {
    source: &'a PangolinLogs,
    ctx: &'a SourceContext,
    db: &'a PangolinDb,
    reads: Reads,
    /// Organizations with a logging check
    orgs: BTreeSet<String>,
}

impl Poller<'_> {
    /// Update each organization's logging check, dropping those of organizations that are gone.
    /// The checks stay as they are while the settings can't be read, which returns `false`.
    async fn settings(&mut self) -> bool {
        let Some(orgs) = self.reads.note("Pangolin's log settings", self.db.log_retention().await) else {
            return false;
        };
        let seen: BTreeSet<String> = orgs.iter().map(|o| o.org_id.clone()).collect();
        for gone in self.orgs.difference(&seen) {
            self.ctx.checks.remove(&logging_check_id(gone));
        }
        for org in &orgs {
            set_logging_check(&self.ctx.checks, org);
        }
        self.orgs = seen;
        true
    }

    /// Read and store everything new in `table`. Only a failed write is an error: the database
    /// being unreadable is reported (see [`Reads`]) and retried at the next poll.
    async fn table(&mut self, table: Table, progress: &mut Progress) -> anyhow::Result<()> {
        let id = &self.source.config.id;
        let log_type = table.log_type();
        loop {
            let after = progress.tables.get(log_type).copied();
            let read = self.db.rows(table, after.unwrap_or(0), if after.is_some() { BATCH } else { 0 }).await;
            let Some(rows) = self.reads.note(&format!("{log_type} logs"), read) else {
                return Ok(());
            };

            let newest = rows.max_id.unwrap_or(0);
            let Some(after) = after.filter(|&after| after <= newest) else {
                match after {
                    None => tracing::info!(source = %id, "starting {log_type} logs at row {newest}"),
                    Some(after) => tracing::warn!(
                        source = %id,
                        "{log_type} log IDs went back from {after} to {newest}, restarting at the newest row"
                    ),
                }
                let mut next = progress.clone();
                next.tables.insert(log_type.into(), newest);
                self.commit(WriteBatch::default(), progress, next).await?;
                return Ok(());
            };
            let Some(last) = rows.rows.last().and_then(|r| r.get("id")).and_then(|v| v.as_i64()) else {
                return Ok(());
            };
            debug_assert!(last > after);

            // Answers stop early when rows are large, so compare with the newest row instead of the count
            let more = last < newest;
            let rows: Vec<LogRow> = rows
                .rows
                .into_iter()
                .map(|data| LogRow { event: log_type.into(), timestamp: None, data, rest: Default::default() })
                .collect();
            let received = rows.len();
            let mut next = progress.clone();
            next.tables.insert(log_type.into(), last);
            let prepared = audit::prepare(
                &self.ctx.host,
                id,
                rows,
                &Positions::new(),
                &mut next.denied,
                self.source.config.max_denied_per_hour,
                Some(self.db),
                Utc::now(),
            )
            .await;
            let audit::Prepared { raw, events, counts, allowed, over_cap, .. } = prepared;
            let result = self.commit(WriteBatch { raw, events, counts, checkpoint: None }, progress, next).await?;
            tracing::info!(
                source = %id,
                "read {received} {log_type} row(s): {} new event(s), {} already stored{}{}",
                result.inserted,
                result.duplicates,
                if allowed > 0 { format!(", {allowed} allowed request(s) counted only") } else { String::new() },
                if over_cap > 0 { format!(", {over_cap} denied request(s) over the hourly cap") } else { String::new() },
            );
            if !more {
                return Ok(());
            }
        }
    }

    /// Store `batch` with `next` as the checkpoint, and move on to it once committed
    async fn commit(
        &self,
        mut batch: WriteBatch,
        progress: &mut Progress,
        next: Progress,
    ) -> anyhow::Result<oversight_store::WriteResult> {
        batch.checkpoint = Some((self.source.config.id.clone(), serde_json::to_string(&next)?));
        let result = self.ctx.store.write(batch).await?;
        *progress = next;
        Ok(result)
    }
}

fn logging_check_id(org_id: &str) -> String {
    format!("pangolin_logging.{org_id}")
}

/// `warn` while the organization keeps any of the logs that are read for 0 days, i.e. not at all
fn set_logging_check(checks: &LiveChecks, org: &LogRetention) {
    let off: Vec<&str> = Table::LOGS.into_iter().filter(|t| org.days.get(t) == Some(&0)).map(Table::log_type).collect();
    let label = org.name.as_deref().unwrap_or(&org.org_id);
    let spec = CheckSpec {
        id: logging_check_id(&org.org_id),
        kind: "pangolin_logging".into(),
        description: format!("Pangolin organization {label} keeps the audit logs that are read"),
    };
    let (status, detail) = if off.is_empty() {
        (CheckStatus::Ok, "audit logs on".to_owned())
    } else {
        (CheckStatus::Warn, format!("{} log retention is 0, so nothing is logged", off.join(", ")))
    };
    checks.set(spec, status, Utc::now(), Some(format!("{label}: {detail}")));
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

    #[tokio::test]
    async fn warns_about_logs_an_organization_turned_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let ctx = SourceContext::new("vps-a", store, CancellationToken::new());
        let source = PangolinLogs::new(config(&path));
        let db = PangolinDb::File(path);
        let mut poller = Poller {
            source: &source,
            ctx: &ctx,
            db: &db,
            reads: Reads::new("pangolin", ctx.health.clone()),
            orgs: BTreeSet::new(),
        };
        let check = |id: &str| ctx.checks.checks().into_iter().find(|c| c.id == id);

        poller.settings().await;
        assert_eq!(check("pangolin_logging.org-1").unwrap().status, CheckStatus::Ok);

        pangolin.execute("UPDATE orgs SET settingsLogRetentionDaysAccess = 0", []).unwrap();
        pangolin.execute("INSERT INTO orgs VALUES ('org-2', NULL, 0, -1, 0, NULL)", []).unwrap();
        poller.settings().await;
        let org1 = check("pangolin_logging.org-1").unwrap();
        assert_eq!(org1.status, CheckStatus::Warn);
        assert_eq!(org1.detail.as_deref(), Some("Example: access log retention is 0, so nothing is logged"));
        let org2 = check("pangolin_logging.org-2").unwrap();
        assert_eq!(org2.detail.as_deref(), Some("org-2: action, request log retention is 0, so nothing is logged"));

        pangolin.execute("DELETE FROM orgs WHERE orgId = 'org-2'", []).unwrap();
        poller.settings().await;
        assert!(check("pangolin_logging.org-2").is_none(), "a deleted organization loses its check");
    }

    fn config(db: &std::path::Path) -> PangolinLogsSource {
        PangolinLogsSource {
            id: "pangolin".into(),
            db_path: Some(db.to_owned()),
            db_socket: None,
            interval_secs: 1,
            max_denied_per_hour: 1000,
        }
    }

    fn access(conn: &rusqlite::Connection, allowed: bool) {
        conn.execute(
            "INSERT INTO accessAuditLog (timestamp, orgId, actorType, actor, actorId, resourceId, ip, type, action)
             VALUES (1790000000, 'org-1', 'user', 'alice', 'u1x9k2p8q7', 7, '198.51.100.7', 'login', ?1)",
            [allowed],
        )
        .unwrap();
    }

    fn request(conn: &rusqlite::Connection, allowed: bool) {
        conn.execute(
            "INSERT INTO requestAuditLog (timestamp, orgId, action, reason, resourceId, ip, path, query,
                originalRequestURL)
             VALUES (1790000000, 'org-1', ?1, 0, 7, '192.0.2.44', '/wp-login.php', 'token=s3cr3t',
                'https://cloud.example.com/wp-login.php?token=s3cr3t')",
            [allowed],
        )
        .unwrap();
    }

    async fn events(store: &Store, action: &str) -> Vec<oversight_core::event::Event> {
        let filter = EventFilter { action: Some(action.into()), ..Default::default() };
        store.events(EventQuery { filter, limit: Some(1000), ..Default::default() }).await.unwrap().events
    }

    #[tokio::test]
    async fn starts_at_the_newest_row_then_reads_each_row_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        access(&pangolin, true);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let task = tokio::spawn(Arc::new(PangolinLogs::new(config(&db))).run(ctx));

        eventually(|| async { store.checkpoint("pangolin").await.unwrap().is_some_and(|c| c.contains("request")) })
            .await;
        assert!(events(&store, "access").await.is_empty(), "history isn't imported");

        access(&pangolin, false);
        request(&pangolin, false);
        request(&pangolin, true);
        eventually(|| async { events(&store, "request.denied").await.len() == 1 }).await;
        eventually(|| async { events(&store, "access").await.len() == 1 }).await;
        let denied = &events(&store, "access").await[0];
        assert_eq!(denied.fingerprint.as_deref(), Some("vps-a/pangolin/org-1/access/2"));
        assert_eq!(denied.actor.as_ref().unwrap().name.as_deref(), Some("alice"));
        assert_eq!(denied.target.as_ref().unwrap().name.as_deref(), Some("Cloud"), "names from the database");

        // The same rows aren't read again, also after a restart
        shutdown.cancel();
        task.await.unwrap().unwrap();
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let task = tokio::spawn(Arc::new(PangolinLogs::new(config(&db))).run(ctx));
        request(&pangolin, false);
        eventually(|| async { events(&store, "request.denied").await.len() == 2 }).await;
        assert_eq!(events(&store, "access").await.len(), 1);

        let all = store.events(EventQuery::default()).await.unwrap();
        let dump = serde_json::to_string(&all).unwrap();
        assert!(!dump.contains("s3cr3t"), "redacted: {dump}");
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn catches_up_in_batches() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        // Positions from before the rows were written
        let checkpoint = r#"{"tables":{"access":0,"action":0,"connection":0,"request":0}}"#;
        store
            .write(WriteBatch { checkpoint: Some(("pangolin".into(), checkpoint.into())), ..Default::default() })
            .await
            .unwrap();
        for _ in 0..(BATCH * 2 + 5) {
            request(&pangolin, true);
        }
        access(&pangolin, false);
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let task = tokio::spawn(Arc::new(PangolinLogs::new(config(&db))).run(ctx));
        eventually(|| async {
            store
                .checkpoint("pangolin")
                .await
                .unwrap()
                .is_some_and(|c| c.contains(&format!("\"request\":{}", BATCH * 2 + 5)))
        })
        .await;
        assert_eq!(events(&store, "access").await.len(), 1);
        let q = oversight_core::api::StatsQuery {
            filter: EventFilter {
                action: Some("request.allowed".into()),
                since: chrono::DateTime::from_timestamp(1_789_990_000, 0),
                ..Default::default()
            },
            bucket: Some(oversight_core::api::Bucket::Day),
            ..Default::default()
        };
        assert_eq!(store.stats(q).await.unwrap().total, u64::from(BATCH * 2 + 5), "each counted once");
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[test]
    fn reads_its_own_checkpoint() {
        let own = Progress { tables: BTreeMap::from([("action".into(), 5)]), denied: BTreeMap::new() };
        assert_eq!(Progress::parse(&serde_json::to_string(&own).unwrap()).unwrap(), own);
        assert!(Progress::parse("nope").is_none());
    }

    #[tokio::test]
    async fn goes_on_after_retention_emptied_a_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        for _ in 0..3 {
            access(&pangolin, true);
        }
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let ctx = SourceContext::new("vps-a", store.clone(), CancellationToken::new());
        let source = PangolinLogs::new(config(&path));
        let db = PangolinDb::File(path);
        let mut poller = Poller {
            source: &source,
            ctx: &ctx,
            db: &db,
            reads: Reads::new("pangolin", ctx.health.clone()),
            orgs: BTreeSet::new(),
        };
        let mut progress = Progress::default();
        poller.table(Table::AccessLog, &mut progress).await.unwrap();
        pangolin.execute("DELETE FROM accessAuditLog", []).unwrap();
        poller.table(Table::AccessLog, &mut progress).await.unwrap();
        assert_eq!(progress.tables["access"], 3, "the position stays");

        access(&pangolin, false);
        poller.table(Table::AccessLog, &mut progress).await.unwrap();
        assert_eq!(progress.tables["access"], 4);
        assert_eq!(events(&store, "access").await.len(), 1);
    }

    #[tokio::test]
    async fn login_session_ids_are_never_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let ctx = SourceContext::new("vps-a", store.clone(), CancellationToken::new());
        let source = PangolinLogs::new(config(&path));
        let db = PangolinDb::File(path);
        let mut poller = Poller {
            source: &source,
            ctx: &ctx,
            db: &db,
            reads: Reads::new("pangolin", ctx.health.clone()),
            orgs: BTreeSet::new(),
        };
        let mut progress = Progress::default();
        for table in [Table::AccessLog, Table::ConnectionLog] {
            poller.table(table, &mut progress).await.unwrap();
        }
        pangolin
            .execute_batch(
                r#"INSERT INTO accessAuditLog (timestamp, orgId, type, action, metadata)
                   VALUES (1790000000, 'org-1', 'accessToken', 1, '{"resourceSessionId":"fake-login-session"}');
                   INSERT INTO connectionAuditLog (sessionId, orgId, startedAt) VALUES ('tunnel-1', 'org-1', 1790000000);"#,
            )
            .unwrap();
        for table in [Table::AccessLog, Table::ConnectionLog] {
            poller.table(table, &mut progress).await.unwrap();
        }
        let access = &events(&store, "access").await[0];
        assert_eq!(access.attrs["metadata"]["resourceSessionId"], oversight_integration::redact::REDACTED);
        let oversight_store::Lookup::Found(detail) = store.event(&access.id.to_string()).await.unwrap() else {
            panic!("the event is stored");
        };
        let payload = detail.raw.expect("a stored payload").body;
        assert!(payload.contains("resourceSessionId") && !payload.contains("fake-login-session"), "{payload}");
        // Newt's name for a connection through its tunnel, which logs nobody in
        assert_eq!(events(&store, "connection").await[0].attrs["session_id"], "tunnel-1");
    }

    #[tokio::test]
    async fn restarts_a_table_whose_ids_went_back() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        access(&pangolin, true);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let checkpoint = r#"{"tables":{"access":500,"action":0,"connection":0,"request":0}}"#;
        store
            .write(WriteBatch { checkpoint: Some(("pangolin".into(), checkpoint.into())), ..Default::default() })
            .await
            .unwrap();
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let task = tokio::spawn(Arc::new(PangolinLogs::new(config(&db))).run(ctx));
        eventually(|| async {
            store.checkpoint("pangolin").await.unwrap().is_some_and(|c| c.contains("\"access\":1"))
        })
        .await;
        access(&pangolin, false);
        eventually(|| async { events(&store, "access").await.len() == 1 }).await;
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }
}
