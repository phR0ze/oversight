//! The agent end to end: a webhook delivery goes in over TCP, the events come out through the
//! client over the Unix socket.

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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const SAMPLE: &str = include_str!("../../../integrations/pangolin/tests/fixtures/pangolin-batch.json");

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn config(dir: &Path, port: u16) -> Config {
    std::fs::write(dir.join("token"), "s3cret").unwrap();
    let json = serde_json::json!({
        "version": 1,
        "host": "vps-a",
        "role": "hub",
        "dataDir": dir.join("data"),
        "socket": dir.join("run/oversight.sock"),
        "sources": [{
            "type": "pangolinWebhook",
            "id": "pangolin",
            "listen": format!("127.0.0.1:{port}"),
            "tokenFile": dir.join("token"),
        }]
    });
    Config::from_json(&json.to_string()).unwrap()
}

/// POST a body with a minimal HTTP/1.1 request, returning the status code. Retries the connection
/// briefly: sources start independently of the API socket, so the webhook may not be bound yet.
async fn post(port: u16, token: &str, body: &str) -> u16 {
    let mut stream = None;
    for _ in 0..100 {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    let mut stream = stream.expect("webhook didn't start listening");
    let req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut res = String::new();
    stream.read_to_string(&mut res).await.unwrap();
    res.split_whitespace().nth(1).unwrap().parse().unwrap()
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

/// A running agent with a Pangolin webhook, stopped and awaited by [`Agent::stop`]
struct Agent {
    _dir: tempfile::TempDir,
    port: u16,
    client: LocalClient,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Agent {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port();
        let config = config(dir.path(), port);
        let client = LocalClient::new(&config.agent.socket);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(oversight_agent::run(config, shutdown.clone()));
        wait_for_socket(&client).await;
        Self { _dir: dir, port, client, shutdown, task }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), self.task).await.expect("agent stops").unwrap().unwrap();
    }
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

    assert_eq!(post(agent.port, "s3cret", SAMPLE).await, 200);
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
    let rows: Vec<_> = (1..=3000)
        .map(|id| serde_json::json!({"event": "action", "data": {"id": id, "orgId": "org-1", "action": "x"}}))
        .collect();
    // Not reading meanwhile, so the stream falls behind the live channel and has to catch up
    assert_eq!(post(agent.port, "s3cret", &serde_json::to_string(&rows).unwrap()).await, 200);
    for seq in 1..=3000 {
        assert_eq!(next(&mut stream).await.seq, seq);
    }
    agent.stop().await;
}

#[tokio::test]
async fn stats_checks_and_manifest() {
    let agent = Agent::start().await;
    let c = &agent.client;
    assert_eq!(post(agent.port, "s3cret", SAMPLE).await, 200);

    let since = chrono::DateTime::from_timestamp(1_789_990_000, 0).unwrap();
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
    assert_eq!(ids, ["source.pangolin", "store.size", "disk.data", "stream.pangolin"]);

    // The source turns ok once it has been running for a moment
    let mut status = CheckStatus::Unknown;
    for _ in 0..100 {
        let checks = c.checks().await.unwrap();
        assert_eq!(checks[0].host, "vps-a");
        status = checks[0].checks.iter().find(|c| c.id == "source.pangolin").unwrap().status;
        if status == CheckStatus::Ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(status, CheckStatus::Ok);
    let checks = c.checks().await.unwrap();
    for id in ["stream.pangolin", "store.size"] {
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
async fn a_failing_source_is_a_crit_check() {
    let dir = tempfile::tempdir().unwrap();
    // Take the webhook's port first, so the source can't bind it
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = config(dir.path(), taken.local_addr().unwrap().port());
    let client = LocalClient::new(&config.agent.socket);
    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config, shutdown.clone()));
    wait_for_socket(&client).await;

    let mut check = None;
    for _ in 0..100 {
        let checks = client.checks().await.unwrap();
        let c = checks[0].checks.iter().find(|c| c.id == "source.pangolin").unwrap().clone();
        if c.status == CheckStatus::Crit {
            check = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let check = check.expect("source check turns crit");
    assert!(check.detail.unwrap().contains("binding"));
    shutdown.cancel();
    agent.await.unwrap().unwrap();
}

#[tokio::test]
async fn webhook_to_cli_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let socket = config(dir.path(), port).agent.socket;
    let client = LocalClient::new(&socket);
    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config(dir.path(), port), shutdown.clone()));
    wait_for_socket(&client).await;

    assert_eq!(client.health().await.unwrap().host, "vps-a");
    assert_eq!(post(port, "wrong", SAMPLE).await, 401);
    assert_eq!(post(port, "s3cret", SAMPLE).await, 200);

    let events = client.events(&EventQuery::default()).await.unwrap().events;
    assert_eq!(events.len(), 5);
    let warn = query(&client, EventFilter { severity: Some(Severity::Warn), ..Default::default() }).await;
    assert_eq!(warn.len(), 1);
    assert_eq!(warn[0].action, "access");

    // Drill in by ID prefix, with the raw payload
    let id = events[0].id.to_string();
    let detail = client.event(&id[..id.len() - 4]).await.unwrap();
    assert_eq!(detail.event.id, events[0].id);
    assert!(detail.raw.unwrap().body.contains("\"event\""));
    assert!(matches!(client.event("ffffffff").await, Err(ClientError::NotFound(_))));
    assert!(matches!(client.event("u1x9k2").await, Err(ClientError::InvalidId(_))));

    shutdown.cancel();
    agent.await.unwrap().unwrap();
    assert!(!socket.exists(), "socket removed on shutdown");
    assert!(matches!(client.health().await, Err(ClientError::Connect { .. })));
}

#[tokio::test]
async fn events_and_identity_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let client = LocalClient::new(&config(dir.path(), port).agent.socket);

    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config(dir.path(), port), shutdown.clone()));
    wait_for_socket(&client).await;
    assert_eq!(post(port, "s3cret", SAMPLE).await, 200);
    let identity = client.health().await.unwrap().identity.expect("agent reports its identity");
    assert!(identity.starts_with("mldsa87:"), "{identity}");
    let key = config(dir.path(), port).agent.data_dir.join(oversight_agent::IDENTITY_FILE);
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    shutdown.cancel();
    agent.await.unwrap().unwrap();

    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config(dir.path(), port), shutdown.clone()));
    wait_for_socket(&client).await;
    // The identity key is kept, not replaced
    assert_eq!(client.health().await.unwrap().identity, Some(identity));
    assert_eq!(client.events(&EventQuery::default()).await.unwrap().events.len(), 5);
    // The same batch again after the restart is still recognised as already stored
    assert_eq!(post(port, "s3cret", SAMPLE).await, 200);
    assert_eq!(client.events(&EventQuery::default()).await.unwrap().events.len(), 5);
    shutdown.cancel();
    agent.await.unwrap().unwrap();
}

#[tokio::test]
async fn readable_identity_key_fails_startup() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), free_port());
    std::fs::create_dir_all(&config.agent.data_dir).unwrap();
    let key = config.agent.data_dir.join(oversight_agent::IDENTITY_FILE);
    std::fs::write(&key, "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = oversight_agent::run(config, CancellationToken::new()).await.unwrap_err();
    assert!(format!("{err:#}").contains("may be read by other users"), "{err:#}");
}

#[tokio::test]
async fn refuses_a_socket_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let client = LocalClient::new(&config(dir.path(), port).agent.socket);
    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config(dir.path(), port), shutdown.clone()));
    wait_for_socket(&client).await;

    let mut second = config(dir.path(), port);
    second.sources.clear();
    second.agent.sources.clear();
    let err = oversight_agent::run(second, CancellationToken::new()).await.unwrap_err();
    assert!(err.to_string().contains("already serving"), "{err:#}");

    shutdown.cancel();
    agent.await.unwrap().unwrap();
}

#[tokio::test]
async fn bad_source_fails_startup() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path(), free_port());
    std::fs::remove_file(dir.path().join("token")).unwrap();
    config.agent.socket = dir.path().join("other.sock");
    let err = oversight_agent::run(config, CancellationToken::new()).await.unwrap_err();
    assert!(format!("{err:#}").contains("token file"), "{err:#}");
}
