//! The agent end to end: rows written to a stand-in Pangolin database are read by a
//! `pangolinLogs` source, and the events come out through the client over the Unix socket.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use oversight_client::{ClientError, LocalClient};
use oversight_core::api::{
    Bucket, CheckStatus, Dimension, EventFilter, EventQuery, StatsQuery, StreamQuery, StreamedEvent,
};
use oversight_core::event::Outcome;
use oversight_core::event::Severity;
use oversight_registry::Config;
use tokio_util::sync::CancellationToken;

const SCHEMA: &str = include_str!("../../../integrations/pangolin/tests/fixtures/pangolin-schema.sql");
/// One or two rows of each audit log: 5 events (one of them a denied access, at `warn`) and an
/// allowed request, which is only counted
const ROWS: &str = include_str!("../../../integrations/pangolin/tests/fixtures/pangolin-rows.sql");

fn config(dir: &Path) -> Config {
    let json = serde_json::json!({
        "version": 1,
        "host": "vps-a",
        "role": "hub",
        "dataDir": dir.join("data"),
        "socket": dir.join("run/oversight.sock"),
        "sources": [{
            "type": "pangolinLogs",
            "id": "pangolin",
            "dbPath": dir.join("pangolin.sqlite"),
            "intervalSecs": 1,
        }]
    });
    Config::from_json(&json.to_string()).unwrap()
}

/// Run SQL against the stand-in Pangolin database, creating its tables first if needed
fn pangolin(dir: &Path, sql: &str) {
    let db = rusqlite::Connection::open(dir.join("pangolin.sqlite")).unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db.execute_batch(sql).unwrap();
}

/// `n` action-log rows in one transaction
fn actions(n: u32) -> String {
    format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {n})
         INSERT INTO actionAuditLog (timestamp, orgId, action) SELECT strftime('%s', 'now'), 'org-1', 'x' FROM n;"
    )
}

async fn wait_for_socket(client: &LocalClient) {
    for _ in 0..100 {
        if client.health().await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("agent didn't come up");
}

async fn query(client: &LocalClient, filter: EventFilter) -> Vec<oversight_core::Event> {
    client.events(&EventQuery { filter, ..Default::default() }).await.unwrap().events
}

/// A running agent polling a stand-in Pangolin database, stopped and awaited by [`Agent::stop`]
struct Agent {
    dir: tempfile::TempDir,
    client: LocalClient,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Agent {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        pangolin(dir.path(), "");
        let (client, shutdown, task) = spawn(dir.path()).await;
        Self { dir, client, shutdown, task }
    }

    fn insert(&self, sql: &str) {
        pangolin(self.dir.path(), sql);
    }

    async fn stop(self) {
        self.shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), self.task).await.expect("agent stops").unwrap().unwrap();
    }
}

/// Start an agent on `dir` and wait until its source has polled, so rows written from now on are
/// read (a first run starts at the newest row)
async fn spawn(dir: &Path) -> (LocalClient, CancellationToken, tokio::task::JoinHandle<anyhow::Result<()>>) {
    let config = config(dir);
    let client = LocalClient::new(&config.agent.socket);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(oversight_agent::run(config, shutdown.clone()));
    wait_for_socket(&client).await;
    wait_for_check(&client, "source.pangolin", CheckStatus::Ok).await;
    (client, shutdown, task)
}

async fn wait_for_check(client: &LocalClient, id: &str, status: CheckStatus) -> oversight_core::api::Check {
    for _ in 0..100 {
        let checks = client.checks().await.unwrap();
        if let Some(c) = checks[0].checks.iter().find(|c| c.id == id && c.status == status) {
            return c.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{id} never turned {status:?}");
}

/// The events once there are `n`, failing if there are ever more
async fn wait_for_events(client: &LocalClient, n: usize) -> Vec<oversight_core::Event> {
    for _ in 0..100 {
        let events = client.events(&EventQuery::default()).await.unwrap().events;
        assert!(events.len() <= n, "{} events, expected {n}", events.len());
        if events.len() == n {
            return events;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never got {n} events");
}

async fn next(stream: &mut oversight_client::EventStream) -> StreamedEvent {
    tokio::time::timeout(Duration::from_secs(10), stream.next()).await.expect("an event in time").unwrap().unwrap()
}

#[tokio::test]
async fn streams_new_events_live_and_resumes() {
    let agent = Agent::start().await;
    let c = &agent.client;
    let mut all = c.stream(&StreamQuery::default()).await.unwrap();
    let warn_filter = EventFilter { severity: Some(Severity::Warn), ..Default::default() };
    let mut warn = c.stream(&StreamQuery { filter: warn_filter, after: None }).await.unwrap();

    agent.insert(ROWS);
    let mut seqs = Vec::new();
    for _ in 0..5 {
        seqs.push(next(&mut all).await.seq);
    }
    assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
    let w = next(&mut warn).await;
    assert_eq!((w.event.action.as_str(), w.event.outcome), ("access", Outcome::Failure));
    assert_eq!(warn.last_seq(), Some(w.seq));

    // Reconnecting after seq 2 replays exactly what came later
    let mut resumed = c.stream(&StreamQuery { after: Some(2), ..Default::default() }).await.unwrap();
    for seq in 3..=5 {
        assert_eq!(next(&mut resumed).await.seq, seq);
    }

    // Open streams end when the agent stops, instead of holding up its shutdown
    agent.stop().await;
    assert!(all.next().await.is_none());
}

#[tokio::test]
async fn a_burst_larger_than_the_live_buffer_arrives_complete() {
    let agent = Agent::start().await;
    let mut stream = agent.client.stream(&StreamQuery::default()).await.unwrap();
    // Not reading meanwhile, so the stream falls behind the live channel and has to catch up
    agent.insert(&actions(3000));
    for seq in 1..=3000 {
        assert_eq!(next(&mut stream).await.seq, seq);
    }
    agent.stop().await;
}

#[tokio::test]
async fn stats_checks_and_manifest() {
    let agent = Agent::start().await;
    let c = &agent.client;
    agent.insert(ROWS);
    wait_for_events(c, 5).await;

    let since = chrono::Utc::now() - chrono::Duration::days(1);
    let q = StatsQuery {
        filter: EventFilter { since: Some(since), ..Default::default() },
        group_by: Some("action".into()),
        bucket: Some(Bucket::Day),
    };
    let stats = c.stats(&q).await.unwrap();
    // 5 events plus the allowed request, which is only counted
    assert_eq!(stats.total, 6);
    let action = |a: &str| stats.series.iter().find(|s| s.group[&Dimension::Action] == a).map(|s| s.total);
    assert_eq!(action("access"), Some(2));
    assert_eq!(action("request.allowed"), Some(1));

    let manifest = c.manifest().await.unwrap();
    let ids: Vec<_> = manifest[0].checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids[..3], ["source.pangolin", "store.size", "disk.data"]);

    let checks = c.checks().await.unwrap();
    assert_eq!(checks[0].host, "vps-a");
    for id in ["source.pangolin", "store.size"] {
        assert_eq!(checks[0].checks.iter().find(|c| c.id == id).unwrap().status, CheckStatus::Ok, "{id}");
    }
    // How full this machine's disk is isn't the test's business, but it must be readable
    let disk = checks[0].checks.iter().find(|c| c.id == "disk.data").unwrap();
    assert_ne!(disk.status, CheckStatus::Unknown, "{disk:?}");

    // A query the store can't answer is the caller's mistake, not the agent's
    let bad = c.events(&EventQuery { q: Some("ab".into()), ..Default::default() }).await;
    assert!(matches!(bad, Err(ClientError::Rejected(_))), "{bad:?}");
    let bad = c.stats(&StatsQuery { group_by: Some("ip".into()), ..Default::default() }).await;
    assert!(matches!(bad, Err(ClientError::Rejected(_))), "{bad:?}");

    let status = c.status().await.unwrap();
    assert_eq!(status.health.host, "vps-a");
    agent.stop().await;
}
#[tokio::test]
async fn sources_add_their_own_checks() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db.sqlite");
    let pangolin = rusqlite::Connection::open(&db).unwrap();
    pangolin
        .execute_batch(
            "CREATE TABLE sites (siteId INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE resources (resourceId INTEGER PRIMARY KEY, name TEXT, fullDomain TEXT);
             CREATE TABLE targetHealthCheck (targetHealthCheckId INTEGER PRIMARY KEY, name TEXT, hcEnabled INTEGER);
             CREATE TABLE statusHistory (id INTEGER PRIMARY KEY AUTOINCREMENT, entityType TEXT, entityId INTEGER,
                 orgId TEXT, status TEXT, timestamp INTEGER);
             INSERT INTO sites VALUES (42, 'homelab');
             INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp)
                 VALUES ('site', 42, 'org-1', 'offline', 1790000000);",
        )
        .unwrap();
    let json = serde_json::json!({
        "version": 1, "host": "vps-a", "role": "hub",
        "dataDir": dir.path().join("data"), "socket": dir.path().join("run/oversight.sock"),
        "sources": [{ "type": "pangolinStatus", "id": "status", "dbPath": db, "intervalSecs": 1 }]
    });
    let config = Config::from_json(&json.to_string()).unwrap();
    let client = LocalClient::new(&config.agent.socket);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(oversight_agent::run(config, shutdown.clone()));
    wait_for_socket(&client).await;

    let mut site = None;
    for _ in 0..100 {
        site = client.checks().await.unwrap()[0].checks.iter().find(|c| c.id == "site.42").cloned();
        if site.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let site = site.expect("the status source reports the site");
    assert_eq!((site.kind.as_str(), site.status), ("site", CheckStatus::Crit));
    assert_eq!(site.detail.as_deref(), Some("homelab: offline"));
    let manifest = client.manifest().await.unwrap();
    assert!(manifest[0].checks.iter().any(|c| c.id == "site.42" && c.description.contains("homelab")));

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), task).await.expect("agent stops").unwrap().unwrap();
}

#[tokio::test]
async fn status_lists_crits_before_the_warnings_that_follow() {
    let dir = tempfile::tempdir().unwrap();
    pangolin(dir.path(), "");
    let mut json = serde_json::to_value(&config(dir.path()).agent).unwrap();
    json["sources"][0] = serde_json::json!({
        "type": "pangolinStatus", "id": "pangolin", "dbPath": dir.path().join("pangolin.sqlite"), "intervalSecs": 1
    });
    let config = Config::from_json(&json.to_string()).unwrap();
    let client = LocalClient::new(&config.agent.socket);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(oversight_agent::run(config, shutdown.clone()));
    wait_for_socket(&client).await;
    wait_for_check(&client, "source.pangolin", CheckStatus::Ok).await;

    // A site goes down, and everything behind it a moment later
    pangolin(
        dir.path(),
        "INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp) VALUES
             ('site', 42, 'org-1', 'offline', unixepoch('now') - 60);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 8)
             INSERT INTO resources (resourceId, name) SELECT 100 + i, 'app-' || i FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 8)
             INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp)
             SELECT 'resource', 100 + i, 'org-1', 'unhealthy', unixepoch('now') - 50 + i FROM n;",
    );
    wait_for_events(&client, 9).await;

    let recent = client.status().await.unwrap().recent;
    let names: Vec<_> = recent.iter().map(|e| e.target.as_ref().unwrap().name.as_deref().unwrap()).collect();
    assert_eq!(names, ["homelab", "app-8", "app-7", "app-6", "app-5"]);
    assert_eq!(recent[0].severity, Severity::Crit);
    shutdown.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn database_to_cli_round_trip() {
    let agent = Agent::start().await;
    let client = &agent.client;
    assert_eq!(client.health().await.unwrap().host, "vps-a");
    agent.insert(ROWS);

    let events = wait_for_events(client, 5).await;
    let warn = query(client, EventFilter { severity: Some(Severity::Warn), ..Default::default() }).await;
    assert_eq!(warn.len(), 1);
    assert_eq!(warn[0].action, "access");

    // Drill in by ID prefix, with the raw payload
    let id = events[0].id.to_string();
    let detail = client.event(&id[..id.len() - 4]).await.unwrap();
    assert_eq!(detail.event.id, events[0].id);
    assert!(detail.raw.unwrap().body.contains("\"event\""));
    assert!(matches!(client.event("ffffffff").await, Err(ClientError::NotFound(_))));
    assert!(matches!(client.event("u1x9k2").await, Err(ClientError::InvalidId(_))));

    let socket = config(agent.dir.path()).agent.socket;
    let client = client.clone();
    agent.stop().await;
    assert!(!socket.exists(), "socket removed on shutdown");
    assert!(matches!(client.health().await, Err(ClientError::Connect { .. })));
}

#[tokio::test]
async fn events_and_identity_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    pangolin(dir.path(), "");
    let (client, shutdown, agent) = spawn(dir.path()).await;
    pangolin(dir.path(), ROWS);
    wait_for_events(&client, 5).await;
    let identity = client.health().await.unwrap().identity.expect("agent reports its identity");
    assert!(identity.starts_with("mldsa87:"), "{identity}");
    let key = config(dir.path()).agent.data_dir.join(oversight_agent::IDENTITY_FILE);
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    shutdown.cancel();
    agent.await.unwrap().unwrap();

    // Rows written while the agent is stopped are read once it's back, and nothing twice
    pangolin(dir.path(), ROWS);
    let (client, shutdown, agent) = spawn(dir.path()).await;
    // The identity key is kept, not replaced
    assert_eq!(client.health().await.unwrap().identity, Some(identity));
    wait_for_events(&client, 10).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(client.events(&EventQuery::default()).await.unwrap().events.len(), 10);
    shutdown.cancel();
    agent.await.unwrap().unwrap();
}

#[tokio::test]
async fn readable_identity_key_fails_startup() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    std::fs::create_dir_all(&config.agent.data_dir).unwrap();
    let key = config.agent.data_dir.join(oversight_agent::IDENTITY_FILE);
    std::fs::write(&key, "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = oversight_agent::run(config, CancellationToken::new()).await.unwrap_err();
    assert!(format!("{err:#}").contains("may be read by other users"), "{err:#}");
}

#[tokio::test]
async fn refuses_a_socket_in_use() {
    let agent = Agent::start().await;
    let mut second = config(agent.dir.path());
    second.sources.clear();
    second.agent.sources.clear();
    let err = oversight_agent::run(second, CancellationToken::new()).await.unwrap_err();
    assert!(err.to_string().contains("already serving"), "{err:#}");
    agent.stop().await;
}
