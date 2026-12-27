//! How a source's reads of Pangolin's database are going: logged when that changes, and reported as
//! the source's health, so its check is `warn` while any of them fails.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use oversight_integration::SourceHealth;

use crate::db::DbError;

/// How long the database may be missing before that counts as a failure: Pangolin creates it when
/// it first starts, which may be after the agent
pub const MISSING_GRACE: Duration = Duration::from_secs(5 * 60);

pub struct Reads {
    source: String,
    health: SourceHealth,
    grace: Duration,
    /// The reads that failed when last tried, by what they read, with the error
    failing: BTreeMap<String, String>,
    missing: Option<Missing>,
}

struct Missing {
    since: Instant,
    /// Whether it was logged as a failure
    warned: bool,
}

impl Reads {
    pub fn new(source: &str, health: SourceHealth) -> Self {
        Self { source: source.into(), health, grace: MISSING_GRACE, failing: BTreeMap::new(), missing: None }
    }

    /// Note how reading `what` went, e.g. `access logs`, returning what was read
    pub fn note<T>(&mut self, what: &str, result: Result<T, DbError>) -> Option<T> {
        let source = &self.source;
        let read = match result {
            Ok(read) => {
                self.missing = None;
                if self.failing.remove(what).is_some() {
                    tracing::info!(%source, "reading {what} works again");
                }
                Some(read)
            }
            Err(DbError::Missing) => {
                let missing = self.missing.get_or_insert_with(|| {
                    tracing::info!(%source, "Pangolin's database doesn't exist yet");
                    Missing { since: Instant::now(), warned: false }
                });
                if !missing.warned && missing.since.elapsed() >= self.grace {
                    tracing::warn!(%source, "Pangolin's database still doesn't exist");
                    missing.warned = true;
                }
                None
            }
            Err(DbError::Failed(e)) => {
                // Pangolin stopped, or an upgrade changed its schema: keep trying, loudly once
                self.missing = None;
                if self.failing.get(what) != Some(&e) {
                    tracing::warn!(%source, "reading {what} failed: {e}");
                    self.failing.insert(what.into(), e);
                }
                None
            }
        };
        match self.problem() {
            Some(problem) => self.health.failing(problem),
            None => self.health.ok(),
        }
        read
    }

    fn problem(&self) -> Option<String> {
        // No grace if reads failed before: that they now find no database isn't a recovery
        if let Some(missing) = &self.missing {
            return (missing.warned || !self.failing.is_empty()).then(|| DbError::Missing.to_string());
        }
        let (what, e) = self.failing.first_key_value()?;
        let more = match self.failing.len() - 1 {
            0 => String::new(),
            n => format!(" (and {n} more)"),
        };
        Some(format!("reading {what} failed: {e}{more}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{clients, config, logs, sessions, status, testdb};
    use oversight_integration::{Source, SourceContext};
    use oversight_store::Store;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    fn failed(e: &str) -> Result<(), DbError> {
        Err(DbError::Failed(e.into()))
    }

    #[test]
    fn reports_a_problem_until_every_read_works() {
        let health = SourceHealth::default();
        let mut reads = Reads::new("x", health.clone());
        assert_eq!(reads.note("a", Ok(1)), Some(1));
        assert_eq!(health.problem(), None);
        reads.note("a", failed("locked"));
        assert_eq!(health.problem().as_deref(), Some("reading a failed: locked"));
        reads.note("b", failed("no such table"));
        assert_eq!(health.problem().as_deref(), Some("reading a failed: locked (and 1 more)"));
        reads.note("a", Ok(()));
        assert_eq!(health.problem().as_deref(), Some("reading b failed: no such table"));
        reads.note("b", Ok(()));
        assert_eq!(health.problem(), None);
    }

    #[test]
    fn a_missing_database_is_a_problem_after_the_grace_period() {
        let health = SourceHealth::default();
        let mut reads = Reads::new("x", health.clone());
        reads.note::<()>("a", Err(DbError::Missing));
        assert_eq!(health.problem(), None, "Pangolin may not have started yet");
        reads.grace = Duration::ZERO;
        reads.note::<()>("a", Err(DbError::Missing));
        assert_eq!(health.problem().as_deref(), Some("Pangolin's database doesn't exist"));
        reads.note("a", Ok(()));
        assert_eq!(health.problem(), None);

        // Failing reads don't look fixed once the database is gone altogether
        reads.grace = MISSING_GRACE;
        reads.note("a", failed("disk I/O error"));
        reads.note::<()>("a", Err(DbError::Missing));
        assert_eq!(health.problem().as_deref(), Some("Pangolin's database doesn't exist"));
    }

    /// Wait up to 10 seconds for a source's problem to be, or no longer be, about `what`
    async fn wait_for(id: &str, health: &SourceHealth, what: Option<&str>) {
        for _ in 0..200 {
            let problem = health.problem();
            if problem.is_some() == what.is_some() && problem.iter().all(|p| p.contains(what.unwrap_or(""))) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{id}: {:?}, expected {what:?}", health.problem());
    }

    #[tokio::test]
    async fn every_source_reports_failing_reads_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&path);
        let store = Store::open(dir.path().join("events.db")).unwrap();
        let db_path = Some(path);
        let sources: [(&str, Arc<dyn Source>); 5] = [
            (
                "actionAuditLog",
                Arc::new(logs::PangolinLogs::new(config::PangolinLogsSource {
                    id: "logs".into(),
                    db_path: db_path.clone(),
                    db_socket: None,
                    interval_secs: 1,
                    max_denied_per_hour: 1000,
                })),
            ),
            (
                "orgs",
                Arc::new(logs::PangolinLogs::new(config::PangolinLogsSource {
                    id: "logs-settings".into(),
                    db_path: db_path.clone(),
                    db_socket: None,
                    interval_secs: 1,
                    max_denied_per_hour: 1000,
                })),
            ),
            (
                "statusHistory",
                Arc::new(status::PangolinStatus::new(config::PangolinStatusSource {
                    id: "status".into(),
                    db_path: db_path.clone(),
                    db_socket: None,
                    interval_secs: 1,
                })),
            ),
            (
                "clients",
                Arc::new(clients::PangolinClients::new(config::PangolinClientsSource {
                    id: "clients".into(),
                    db_path: db_path.clone(),
                    db_socket: None,
                    interval_secs: 1,
                })),
            ),
            (
                "session",
                Arc::new(sessions::PangolinSessions::new(config::PangolinSessionsSource {
                    id: "sessions".into(),
                    db_path,
                    db_socket: None,
                    interval_secs: 1,
                })),
            ),
        ];
        // As after a Pangolin upgrade that changed its schema
        let rename = |table: &str, to: &str| {
            pangolin.execute_batch(&format!("ALTER TABLE {table} RENAME TO {to}")).unwrap();
        };
        for (table, _) in &sources {
            rename(table, &format!("{table}_moved"));
        }
        let shutdown = CancellationToken::new();
        let running: Vec<_> = sources
            .into_iter()
            .map(|(table, source)| {
                let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
                let health = ctx.health.clone();
                (table, source.id().to_owned(), health, tokio::spawn(source.run(ctx)))
            })
            .collect();
        for (table, id, health, _) in &running {
            // The two log sources fail for both of their tables, and name one
            let error = if id.starts_with("logs") { "no such table" } else { table };
            wait_for(id, health, Some(error)).await;
        }
        for (table, ..) in &running {
            rename(&format!("{table}_moved"), table);
        }
        for (_, id, health, _) in &running {
            wait_for(id, health, None).await;
        }
        shutdown.cancel();
        for (.., task) in running {
            task.await.unwrap().unwrap();
        }
    }
}
