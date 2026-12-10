//! A small HTTP/1 server for network-facing sources, bounded before anyone has authenticated: how
//! many connections are open, how long a client may take to send its headers, and how long a
//! connection may live. Each connection carries one request.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// What an unauthenticated client can use up
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Open connections; more wait in the listen backlog until one ends
    pub connections: usize,
    /// Time to send the request line and headers
    pub headers: Duration,
    /// Time for the whole connection, from accepting it to the end of the response
    pub total: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { connections: 64, headers: Duration::from_secs(5), total: Duration::from_secs(30) }
    }
}

/// Serve until `shutdown`, then let requests in progress finish (within [`Limits::total`])
pub async fn serve(listener: TcpListener, app: Router, limits: Limits, shutdown: CancellationToken) {
    let slots = Arc::new(Semaphore::new(limits.connections));
    let mut open = JoinSet::new();
    loop {
        let slot = tokio::select! {
            _ = shutdown.cancelled() => break,
            slot = slots.clone().acquire_owned() => slot.expect("the semaphore is never closed"),
        };
        let stream = tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    // e.g. out of file descriptors: wait for some to be released
                    tracing::warn!("accepting a connection failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let (app, shutdown) = (app.clone(), shutdown.clone());
        open.spawn(async move {
            let _slot = slot;
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.headers)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
            tokio::pin!(conn);
            let served = tokio::time::timeout(limits.total, async {
                tokio::select! {
                    result = conn.as_mut() => result,
                    _ = shutdown.cancelled() => {
                        conn.as_mut().graceful_shutdown();
                        conn.await
                    }
                }
            });
            match served.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!("connection ended: {e}"),
                Err(_) => tracing::debug!("connection closed after {:?}", limits.total),
            }
        });
        // Forget connections that have ended
        while open.try_join_next().is_some() {}
    }
    while open.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Instant;

    use axum::body::Body;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn start(limits: Limits) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/", get(|| async { "hi" })).route(
            "/body",
            post(|body: Body| async move {
                let _ = axum::body::to_bytes(body, 1 << 20).await;
            }),
        );
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve(listener, app, limits, shutdown.clone()));
        (addr, shutdown, task)
    }

    async fn exchange(addr: SocketAddr, send: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(send.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await.expect("closed in time");
        out
    }

    const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

    #[tokio::test]
    async fn closes_slow_clients_and_frees_their_slots() {
        let limits = Limits { connections: 2, headers: Duration::from_millis(200), total: Duration::from_millis(600) };
        let (addr, shutdown, task) = start(limits).await;
        assert!(exchange(addr, GET).await.contains("200 OK"), "one request per connection, then closed");

        let started = Instant::now();
        exchange(addr, "GET / HT").await;
        assert!(started.elapsed() < Duration::from_millis(550), "headers took {:?}", started.elapsed());

        let started = Instant::now();
        exchange(addr, "POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc").await;
        assert!(started.elapsed() < Duration::from_secs(2), "body took {:?}", started.elapsed());

        // Every slot held by idle clients: a real one gets through once they time out
        let _idle = (TcpStream::connect(addr).await.unwrap(), TcpStream::connect(addr).await.unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(exchange(addr, GET).await.contains("200 OK"));

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), task).await.expect("stops").unwrap();
    }
}
