//! Pangolin client connections. Pangolin has no event for a client (a user's device or a machine
//! client) coming online, so this polls the `online` flag of its `clients` table and reports
//! changes as `client.connect` and `client.disconnect` events.
//!
//! The set of online clients is the checkpoint, committed together with the events it produced. On
//! the very first run there is no checkpoint, so the current set is recorded without events
//! rather than reporting every connected client at once.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use oversight_core::config::PangolinClientsSource;
use oversight_core::event::{Category, Entity, Event, Outcome, Severity};
use oversight_store::WriteBatch;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::open_db;
use crate::{BoxFuture, Source, SourceContext};

pub struct PangolinClients {
    config: PangolinClientsSource,
}

impl PangolinClients {
    pub fn new(config: PangolinClientsSource) -> Self {
        Self { config }
    }
}

/// An online client, keyed by its ID in [`Online`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// Online clients by ID
pub type Online = BTreeMap<i64, Client>;

impl Source for PangolinClients {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn run(self: Arc<Self>, ctx: SourceContext) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(async move {
            let id = self.config.id.clone();
            let mut known: Option<Online> = match ctx.store.checkpoint(&id).await? {
                Some(text) => serde_json::from_str(&text).ok(),
                None => None,
            };
            let mut missing_logged = false;
            let mut interval = tokio::time::interval(Duration::from_secs(self.config.interval_secs.into()));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ctx.shutdown.cancelled() => return Ok(()),
                    _ = interval.tick() => {}
                }

                let path = self.config.db_path.clone();
                if !path.exists() {
                    if !missing_logged {
                        tracing::info!(source = %id, "Pangolin database {} doesn't exist yet", path.display());
                        missing_logged = true;
                    }
                    continue;
                }
                missing_logged = false;

                let now = match tokio::task::spawn_blocking(move || read_online(&path)).await? {
                    Ok(now) => now,
                    Err(e) => {
                        // Most likely a Pangolin upgrade changed its schema: keep trying, loudly
                        tracing::warn!(source = %id, "reading Pangolin clients failed: {e}");
                        continue;
                    }
                };
                if known.as_ref() == Some(&now) {
                    continue;
                }

                let events = match &known {
                    Some(prev) => diff(&ctx.host, &id, prev, &now),
                    None => {
                        tracing::info!(source = %id, "recorded {} online client(s) as the starting point", now.len());
                        Vec::new()
                    }
                };
                let checkpoint = Some((id.clone(), serde_json::to_string(&now)?));
                ctx.store.write(WriteBatch { events, checkpoint, ..Default::default() }).await?;
                known = Some(now);
            }
        })
    }
}

fn read_online(path: &std::path::Path) -> rusqlite::Result<Online> {
    let conn = open_db(path)?;
    let mut stmt = conn.prepare(
        r#"SELECT c.clientId, c.name, c.userId, u.username
           FROM clients c LEFT JOIN "user" u ON u.userId = c.userId
           WHERE c.online = 1"#,
    )?;
    stmt.query_map([], |r| Ok((r.get(0)?, Client { name: r.get(1)?, user_id: r.get(2)?, username: r.get(3)? })))?
        .collect()
}

/// Events for the clients that came online or went offline between `prev` and `now`
pub fn diff(host: &str, source: &str, prev: &Online, now: &Online) -> Vec<Event> {
    let connected =
        now.iter().filter(|(id, _)| !prev.contains_key(id)).map(|c| (c, "client.connect", Severity::Notice));
    let disconnected =
        prev.iter().filter(|(id, _)| !now.contains_key(id)).map(|c| (c, "client.disconnect", Severity::Info));
    connected
        .chain(disconnected)
        .map(|((id, client), action, severity)| {
            let mut e = Event::new(host, source, Category::Network, action);
            e.outcome = Outcome::Success;
            e.severity = severity;
            e.actor = Some(Entity { kind: "client".into(), id: Some(id.to_string()), name: client.name.clone() });
            if let Some(user_id) = &client.user_id {
                e.attrs.insert("user".into(), json!({ "id": user_id, "name": client.username }));
            }
            e
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pangolin::testdb;
    use oversight_core::api::EventQuery;
    use oversight_store::Store;
    use tokio_util::sync::CancellationToken;

    fn client(name: &str) -> Client {
        Client { name: Some(name.into()), user_id: None, username: None }
    }

    #[test]
    fn diff_reports_both_directions() {
        let prev = Online::from([(1, client("a")), (2, client("b"))]);
        let now = Online::from([(2, client("b")), (3, client("c"))]);
        let events = diff("vps-a", "clients", &prev, &now);
        let actions: Vec<_> =
            events.iter().map(|e| (e.action.as_str(), e.actor.as_ref().unwrap().id.clone())).collect();
        assert_eq!(actions, vec![("client.connect", Some("3".into())), ("client.disconnect", Some("1".into()))]);
        assert!(diff("vps-a", "clients", &now, &now).is_empty());
    }

    #[test]
    fn reads_online_clients_with_their_users() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let conn = testdb::create(&db);
        assert!(read_online(&db).unwrap().is_empty());
        conn.execute("UPDATE clients SET online = 1 WHERE clientId = 11", []).unwrap();
        let online = read_online(&db).unwrap();
        assert_eq!(online[&11].name.as_deref(), Some("alice-laptop"));
        assert_eq!(online[&11].username.as_deref(), Some("alice"));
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

    #[tokio::test]
    async fn polls_and_reports_changes_after_seeding() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let pangolin = testdb::create(&db);
        pangolin.execute("UPDATE clients SET online = 1 WHERE clientId = 12", []).unwrap();

        let store = Store::open(dir.path().join("events.db")).unwrap();
        let shutdown = CancellationToken::new();
        let ctx = SourceContext { host: "vps-a".into(), store: store.clone(), shutdown: shutdown.clone() };
        let source = Arc::new(PangolinClients::new(PangolinClientsSource {
            id: "clients".into(),
            db_path: db.clone(),
            interval_secs: 1,
        }));
        let task = tokio::spawn(source.run(ctx));

        // The first poll only seeds the state
        eventually(|| async { store.checkpoint("clients").await.unwrap().is_some() }).await;
        assert!(store.events(EventQuery::default()).await.unwrap().events.is_empty());

        pangolin.execute("UPDATE clients SET online = 1 WHERE clientId = 11", []).unwrap();
        pangolin.execute("UPDATE clients SET online = 0 WHERE clientId = 12", []).unwrap();
        eventually(|| async { store.events(EventQuery::default()).await.unwrap().events.len() == 2 }).await;

        let events = store.events(EventQuery::default()).await.unwrap().events;
        let mut actions: Vec<_> = events.iter().map(|e| e.action.as_str()).collect();
        actions.sort();
        assert_eq!(actions, vec!["client.connect", "client.disconnect"]);

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }
}
