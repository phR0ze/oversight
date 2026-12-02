//! The agent end to end: a webhook delivery goes in over TCP, the events come out through the
//! client over the Unix socket.

use std::path::Path;
use std::time::Duration;

use oversight_client::{ClientError, LocalClient};
use oversight_core::AgentConfig;
use oversight_core::api::EventQuery;
use oversight_core::event::Severity;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const SAMPLE: &str = include_str!("../../sources/tests/fixtures/pangolin-batch.json");

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn config(dir: &Path, port: u16) -> AgentConfig {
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
    AgentConfig::from_json(&json.to_string()).unwrap()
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

#[tokio::test]
async fn webhook_to_cli_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let config = config(dir.path(), port);
    let client = LocalClient::new(&config.socket);
    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config.clone(), shutdown.clone()));
    wait_for_socket(&client).await;

    assert_eq!(client.health().await.unwrap().host, "vps-a");
    assert_eq!(post(port, "wrong", SAMPLE).await, 401);
    assert_eq!(post(port, "s3cret", SAMPLE).await, 200);

    let events = client.events(&EventQuery::default()).await.unwrap();
    assert_eq!(events.len(), 5);
    let warn = client.events(&EventQuery { severity: Some(Severity::Warn), ..Default::default() }).await.unwrap();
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
    assert!(!config.socket.exists(), "socket removed on shutdown");
    assert!(matches!(client.health().await, Err(ClientError::Connect { .. })));
}

#[tokio::test]
async fn events_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let config = config(dir.path(), port);
    let client = LocalClient::new(&config.socket);

    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config.clone(), shutdown.clone()));
    wait_for_socket(&client).await;
    assert_eq!(post(port, "s3cret", SAMPLE).await, 200);
    shutdown.cancel();
    agent.await.unwrap().unwrap();

    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config.clone(), shutdown.clone()));
    wait_for_socket(&client).await;
    assert_eq!(client.events(&EventQuery::default()).await.unwrap().len(), 5);
    // The same batch again after the restart is still recognised as already stored
    assert_eq!(post(port, "s3cret", SAMPLE).await, 200);
    assert_eq!(client.events(&EventQuery::default()).await.unwrap().len(), 5);
    shutdown.cancel();
    agent.await.unwrap().unwrap();
}

#[tokio::test]
async fn refuses_a_socket_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), free_port());
    let client = LocalClient::new(&config.socket);
    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(oversight_agent::run(config.clone(), shutdown.clone()));
    wait_for_socket(&client).await;

    let mut second = config.clone();
    second.sources.clear();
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
    config.socket = dir.path().join("other.sock");
    let err = oversight_agent::run(config, CancellationToken::new()).await.unwrap_err();
    assert!(format!("{err:#}").contains("token file"), "{err:#}");
}
