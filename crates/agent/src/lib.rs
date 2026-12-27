//! The agent daemon: runs the configured sources into the store and serves the query API. See
//! "Fleet model" and "Agent pipeline" in `docs/design.md`.
//!
//! The API is only served on a local Unix socket, whose permissions decide who may query. Besides
//! the sources and the API, the agent runs the retention job and keeps the sources' check state.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use oversight_core::api::CheckStatus;
use oversight_integration::{Source, SourceContext, SourceHealth};
use oversight_registry::Config;
use oversight_store::Store;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

mod api;
mod checks;
mod notify;
mod retention;

/// How long a source has to run before its check turns `ok`
const HEALTHY_AFTER: Duration = Duration::from_secs(2);

/// Name of the event database inside the data directory
pub const DB_FILE: &str = "events.db";

/// Name of the identity key inside the data directory, created on first start
pub const IDENTITY_FILE: &str = "identity.key";

/// Run the agent until `shutdown` is cancelled
pub async fn run(config: Config, shutdown: CancellationToken) -> anyhow::Result<()> {
    // Build every source before starting any, so a bad one fails startup as a whole
    let sources = config.sources.iter().map(|s| s.build()).collect::<anyhow::Result<Vec<_>>>()?;
    let config = config.agent;
    create_private_dir(&config.data_dir)
        .with_context(|| format!("creating data directory {}", config.data_dir.display()))?;
    let (identity, created) =
        oversight_tls::Identity::load_or_create(&config.data_dir.join(IDENTITY_FILE), &config.tls)
            .context("loading the identity key")?;
    if created {
        tracing::info!(identity = %identity.pin(), "created a new identity key");
    }
    let store = Store::open(config.data_dir.join(DB_FILE))
        .with_context(|| format!("opening store in {}", config.data_dir.display()))?;

    let listener = bind_socket(&config.socket)?;
    tracing::info!(
        host = %config.host,
        role = ?config.role,
        sources = sources.len(),
        identity = %identity.pin(),
        "agent started, API on {}",
        config.socket.display()
    );
    // From here on clients can connect: they're answered as soon as the API below runs
    notify::ready();

    let retention = config.retention.effective(config.role);
    let checks = checks::Checks::new(&config);
    let ctx =
        SourceContext { checks: checks.live(), ..SourceContext::new(&config.host, store.clone(), shutdown.clone()) };
    let mut tasks = JoinSet::new();
    for source in sources {
        tasks.spawn(supervise(source, ctx.clone(), checks.clone()));
    }
    tasks.spawn(retention::run(config.host.clone(), store.clone(), retention, shutdown.clone()));

    let app = api::router(api::ApiState {
        host: config.host.clone(),
        identity: identity.pin().to_string(),
        store,
        checks,
        manifest: checks::manifest(&config),
        shutdown: shutdown.clone(),
    });
    let served = axum::serve(listener, app).with_graceful_shutdown(shutdown.clone().cancelled_owned()).await;

    // The API stopping for any reason stops the agent
    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_file(&config.socket);
    tracing::info!("agent stopped");
    served.context("serving the API")
}

/// Create a directory (and its parents) only its owner can enter. An existing one is left alone.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Run a source, restarting it after a growing delay whenever it fails, until shutdown. Its check
/// turns `ok` once it has run for [`HEALTHY_AFTER`], or `warn` while it reports a problem through its
/// [`SourceHealth`], and `crit` when it fails.
async fn supervise(source: Arc<dyn Source>, ctx: SourceContext, checks: checks::Checks) {
    const MIN: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(60);
    let id = source.id().to_owned();
    let mut delay = MIN;
    loop {
        let started = Instant::now();
        let health = SourceHealth::default();
        let result = tokio::select! {
            result = source.clone().run(SourceContext { health: health.clone(), ..ctx.clone() }) => result,
            never = follow_health(&id, &health, &checks) => never,
        };
        if ctx.shutdown.is_cancelled() {
            return;
        }
        match result {
            Ok(()) => {
                tracing::warn!(source = %id, "stopped unexpectedly, restarting in {delay:?}");
                checks.set_source(&id, CheckStatus::Crit, "stopped unexpectedly, restarting");
            }
            Err(e) => {
                tracing::error!(source = %id, "failed, restarting in {delay:?}: {e:#}");
                checks.set_source(&id, CheckStatus::Crit, format!("failing, restarting: {e:#}"));
            }
        }
        // A source that ran for a while before failing starts over from the shortest delay
        if started.elapsed() > MAX {
            delay = MIN;
        }
        tokio::select! {
            _ = ctx.shutdown.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        delay = (delay * 2).min(MAX);
    }
}

/// Keep a running source's check up to date with the health it reports
async fn follow_health(id: &str, health: &SourceHealth, checks: &checks::Checks) -> ! {
    let mut reported = health.subscribe();
    tokio::time::sleep(HEALTHY_AFTER).await;
    loop {
        let problem = reported.borrow_and_update().clone();
        match problem {
            Some(problem) => checks.set_source(id, CheckStatus::Warn, problem),
            None => checks.set_source(id, CheckStatus::Ok, "running"),
        }
        // `health` keeps the channel open
        let _ = reported.changed().await;
    }
}

/// Bind the API socket, replacing a stale socket file but refusing to take over one that another
/// agent is still serving. The socket is made group read/write, so the group of its directory
/// (or the service's group) decides who may query.
fn bind_socket(path: &Path) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            anyhow::bail!("another agent is already serving {}", path.display());
        }
        std::fs::remove_file(path).with_context(|| format!("removing stale socket {}", path.display()))?;
    }
    let listener = tokio::net::UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oversight_core::config::AgentConfig;
    use oversight_integration::BoxFuture;

    /// A source that fails as soon as it starts
    struct Failing;

    impl Source for Failing {
        fn id(&self) -> &str {
            "broken"
        }

        fn run(self: Arc<Self>, _ctx: SourceContext) -> BoxFuture<anyhow::Result<()>> {
            Box::pin(async { anyhow::bail!("can't read anything") })
        }
    }

    /// A source that keeps running and reports what it's told to
    struct Reporting(tokio::sync::watch::Receiver<Option<&'static str>>);

    impl Source for Reporting {
        fn id(&self) -> &str {
            "broken"
        }

        fn run(self: Arc<Self>, ctx: SourceContext) -> BoxFuture<anyhow::Result<()>> {
            let mut problem = self.0.clone();
            Box::pin(async move {
                loop {
                    let now = *problem.borrow_and_update();
                    now.map_or_else(|| ctx.health.ok(), |p| ctx.health.failing(p));
                    tokio::select! {
                        _ = ctx.shutdown.cancelled() => return Ok(()),
                        _ = problem.changed() => {}
                    }
                }
            })
        }
    }

    /// Supervise `source` (with the ID `broken`) in a data directory of its own
    async fn supervised(
        source: impl Source + 'static,
    ) -> (tempfile::TempDir, Store, checks::Checks, CancellationToken, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig::from_json(
            &serde_json::json!({
                "version": 1, "host": "vps-a", "role": "hub", "dataDir": dir.path(),
                "sources": [{ "type": "test", "id": "broken" }]
            })
            .to_string(),
        )
        .unwrap();
        let store = Store::open(dir.path().join(DB_FILE)).unwrap();
        let checks = checks::Checks::new(&config);
        let shutdown = CancellationToken::new();
        let ctx = SourceContext::new("vps-a", store.clone(), shutdown.clone());
        let task = tokio::spawn(supervise(Arc::new(source), ctx, checks.clone()));
        (dir, store, checks, shutdown, task)
    }

    /// The source's check once it has this status
    async fn wait_for(checks: &checks::Checks, store: &Store, status: CheckStatus) -> oversight_core::api::Check {
        for _ in 0..200 {
            let check = checks.current(store).await.into_iter().find(|c| c.id == "source.broken" && c.status == status);
            if let Some(check) = check {
                return check;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("source check never turned {status:?}");
    }

    #[tokio::test]
    async fn a_failing_source_is_a_crit_check() {
        let (_dir, store, checks, shutdown, task) = supervised(Failing).await;
        let detail = wait_for(&checks, &store, CheckStatus::Crit).await.detail.unwrap();
        assert!(detail.contains("can't read anything"), "{detail}");
        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_source_reporting_a_problem_is_a_warn_check_until_it_recovers() {
        let (problem, reported) = tokio::sync::watch::channel(Some("reading logs failed: broken"));
        let (_dir, store, checks, shutdown, task) = supervised(Reporting(reported)).await;
        let warn = wait_for(&checks, &store, CheckStatus::Warn).await;
        assert_eq!(warn.detail.as_deref(), Some("reading logs failed: broken"));

        problem.send(None).unwrap();
        let ok = wait_for(&checks, &store, CheckStatus::Ok).await;
        assert_eq!(ok.detail.as_deref(), Some("running"));
        assert!(ok.since >= warn.since);

        problem.send(Some("reading logs failed again")).unwrap();
        wait_for(&checks, &store, CheckStatus::Warn).await;
        shutdown.cancel();
        task.await.unwrap();
    }
}
