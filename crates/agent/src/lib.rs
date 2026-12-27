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
use oversight_integration::{Source, SourceContext};
use oversight_registry::Config;
use oversight_store::Store;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

mod api;
mod checks;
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
/// turns `ok` once it has run for [`HEALTHY_AFTER`] and `crit` when it fails.
async fn supervise(source: Arc<dyn Source>, ctx: SourceContext, checks: checks::Checks) {
    const MIN: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(60);
    let id = source.id().to_owned();
    let mut delay = MIN;
    loop {
        let started = Instant::now();
        let run = source.clone().run(ctx.clone());
        tokio::pin!(run);
        let result = tokio::select! {
            result = &mut run => result,
            _ = tokio::time::sleep(HEALTHY_AFTER) => {
                checks.set_source(&id, CheckStatus::Ok, "running");
                run.await
            }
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

    #[tokio::test]
    async fn a_failing_source_is_a_crit_check() {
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
        let task = tokio::spawn(supervise(Arc::new(Failing), ctx, checks.clone()));

        let mut check = None;
        for _ in 0..100 {
            check = checks
                .current(&store)
                .await
                .into_iter()
                .find(|c| c.id == "source.broken" && c.status == CheckStatus::Crit);
            if check.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let detail = check.expect("source check turns crit").detail.unwrap();
        assert!(detail.contains("can't read anything"), "{detail}");
        shutdown.cancel();
        task.await.unwrap();
    }
}
