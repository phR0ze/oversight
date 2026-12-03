//! Event sources: each one turns webhooks, logs, command output or probes into internal events and
//! keeps a checkpoint so it resumes where it left off. See "Agent pipeline" in `docs/design.md`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use oversight_core::config::SourceConfig;
use oversight_store::Store;
use tokio_util::sync::CancellationToken;

mod http;
pub mod pangolin;
mod redact;

/// What a running source gets from the agent
#[derive(Clone)]
pub struct SourceContext {
    /// This host's name, for events' `host`
    pub host: String,
    pub store: Store,
    /// Cancelled when the agent shuts down; `run` should then return promptly
    pub shutdown: CancellationToken,
}

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// A running producer of events.
///
/// `run` returns when `ctx.shutdown` is cancelled, or with an error the agent logs before starting
/// the source again after a delay. A source keeps its position with checkpoints committed in the
/// same [`oversight_store::WriteBatch`] as its events, so a restart neither loses nor repeats
/// anything.
pub trait Source: Send + Sync {
    fn id(&self) -> &str;
    fn run(self: Arc<Self>, ctx: SourceContext) -> BoxFuture<anyhow::Result<()>>;
}

/// Create the source a config entry describes. Fails if it can't start at all, e.g. an unreadable
/// token file, so a broken config is reported once at startup rather than in a restart loop.
pub fn build(config: &SourceConfig) -> anyhow::Result<Arc<dyn Source>> {
    Ok(match config {
        SourceConfig::PangolinWebhook(c) => Arc::new(pangolin::webhook::PangolinWebhook::new(c.clone())?),
        SourceConfig::PangolinClients(c) => Arc::new(pangolin::clients::PangolinClients::new(c.clone())),
    })
}
