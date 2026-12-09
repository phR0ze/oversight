//! Event sources: each one turns webhooks, logs, command output or probes into internal events and
//! keeps a checkpoint so it resumes where it left off. See "Agent pipeline" in `docs/design.md`.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use oversight_core::api::{Check, CheckSpec, CheckStatus};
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
    /// Checks a source reports on what it watches, e.g. a Pangolin site's status
    pub checks: LiveChecks,
}

impl SourceContext {
    pub fn new(host: impl Into<String>, store: Store, shutdown: CancellationToken) -> Self {
        Self { host: host.into(), store, shutdown, checks: LiveChecks::default() }
    }
}

/// Checks whose set isn't known from the config, kept up to date by the sources that report them.
/// Held in memory; a source restores its own after a restart.
#[derive(Clone, Default)]
pub struct LiveChecks(Arc<Mutex<BTreeMap<String, (CheckSpec, Check)>>>);

impl LiveChecks {
    /// Record a check's state. `since` (when the status was entered) is only taken when the status
    /// changes; the description and detail always are.
    pub fn set(&self, spec: CheckSpec, status: CheckStatus, since: DateTime<Utc>, detail: Option<String>) {
        let mut checks = self.0.lock().expect("live checks lock");
        let check = match checks.get(&spec.id) {
            Some((_, old)) if old.status == status => Check { detail, ..old.clone() },
            _ => Check { id: spec.id.clone(), kind: spec.kind.clone(), status, since, detail },
        };
        checks.insert(spec.id.clone(), (spec, check));
    }

    /// Drop a check that no longer applies
    pub fn remove(&self, id: &str) {
        self.0.lock().expect("live checks lock").remove(id);
    }

    pub fn checks(&self) -> Vec<Check> {
        self.0.lock().expect("live checks lock").values().map(|(_, c)| c.clone()).collect()
    }

    pub fn specs(&self) -> Vec<CheckSpec> {
        self.0.lock().expect("live checks lock").values().map(|(s, _)| s.clone()).collect()
    }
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
        SourceConfig::PangolinLogs(c) => Arc::new(pangolin::logs::PangolinLogs::new(c.clone())),
        SourceConfig::PangolinStatus(c) => Arc::new(pangolin::status::PangolinStatus::new(c.clone())),
        SourceConfig::PangolinClients(c) => Arc::new(pangolin::clients::PangolinClients::new(c.clone())),
        SourceConfig::PangolinWebhook(c) => Arc::new(pangolin::webhook::PangolinWebhook::new(c.clone())?),
    })
}
