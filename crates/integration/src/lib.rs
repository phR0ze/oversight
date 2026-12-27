//! What an integration implements, and what it gets from the agent. An integration is one
//! application oversight watches (Pangolin, sshd, ...), kept in its own crate under
//! `integrations/`. It provides source types for the config and, optionally, helper processes,
//! and depends only on `oversight-core`, `oversight-store`, this crate and its own libraries.
//! `oversight-registry` is the one place that lists them. See "Integrations" in `docs/design.md`.
//!
//! A source turns logs, database rows, command output or probes into internal events and keeps a
//! checkpoint so it resumes where it left off. See "Agent pipeline" in `docs/design.md`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use oversight_core::api::{Check, CheckSpec, CheckStatus};
use oversight_core::config::SourceEntry;
use oversight_store::Store;
use serde::de::DeserializeOwned;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub mod http;
pub mod redact;

/// One application oversight watches
pub trait Integration: Sync {
    /// Short lowercase name, e.g. `pangolin`
    fn name(&self) -> &'static str;

    /// The source types it adds to the config
    fn source_types(&self) -> &'static [SourceType];

    /// Processes it runs beside the agent as `oversight helper <name>`, e.g. to read data the
    /// agent itself is kept away from
    fn helpers(&self) -> &'static [Helper] {
        &[]
    }
}

/// A source type: the config's `type` and how to read an entry of it
pub struct SourceType {
    /// The config's `type`, camelCase and starting with the integration's name, e.g. `pangolinLogs`
    pub name: &'static str,
    /// One line for the config schema
    pub description: &'static str,
    /// JSON schema of an entry's settings, everything but `type`. Usually `schemars::schema_for!`.
    pub schema: fn() -> schemars::Schema,
    /// Parse and check one entry, reporting every problem as `sources.<id>...` (see [`settings`])
    pub parse: fn(&SourceEntry) -> Parsed,
}

/// A parsed entry, or every problem with it
pub type Parsed = Result<Box<dyn SourceSpec>, Vec<String>>;

/// A parsed and checked source entry, ready to start
pub trait SourceSpec: Send + Sync + Debug {
    /// Create the source. Fails if it can't start at all, so a broken config is reported once at
    /// startup rather than in a restart loop.
    fn build(&self) -> anyhow::Result<Arc<dyn Source>>;
}

/// A process an integration runs beside the agent, see [`Integration::helpers`]
pub struct Helper {
    pub name: &'static str,
    /// One line for `oversight helper --help`
    pub about: &'static str,
    /// Run with the arguments after its name, until it is done
    pub run: fn(Vec<OsString>) -> anyhow::Result<()>,
}

/// An entry's settings as the integration's typed struct, which should reject unknown keys.
/// A mismatch is one problem naming the source.
pub fn settings<T: DeserializeOwned>(entry: &SourceEntry) -> Result<T, Vec<String>> {
    serde_json::from_value(entry.without_type()).map_err(|e| vec![format!("sources.{}: {e}", entry.id)])
}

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
    /// How the source itself is doing, shown by its `source.<id>` check
    pub health: SourceHealth,
}

impl SourceContext {
    pub fn new(host: impl Into<String>, store: Store, shutdown: CancellationToken) -> Self {
        Self { host: host.into(), store, shutdown, checks: LiveChecks::default(), health: SourceHealth::default() }
    }
}

/// Where a source that keeps running reports that it can't do its job for now, e.g. because what it
/// reads is unavailable. Its check is `warn` until it reports that it works again. A source that
/// can't go on returns an error from [`Source::run`] instead.
#[derive(Clone, Default)]
pub struct SourceHealth(Arc<watch::Sender<Option<String>>>);

impl SourceHealth {
    /// Something keeps the source from working; `problem` becomes the check's detail
    pub fn failing(&self, problem: impl Into<String>) {
        self.set(Some(problem.into()));
    }

    pub fn ok(&self) {
        self.set(None);
    }

    fn set(&self, problem: Option<String>) {
        self.0.send_if_modified(|old| {
            let changed = *old != problem;
            *old = problem;
            changed
        });
    }

    /// The current problem, if any
    pub fn problem(&self) -> Option<String> {
        self.0.borrow().clone()
    }

    /// Follow the problem as it changes
    pub fn subscribe(&self) -> watch::Receiver<Option<String>> {
        self.0.subscribe()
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
