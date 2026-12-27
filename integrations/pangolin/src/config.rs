//! Pangolin's source types in the agent config: their settings, defaults and checks. Keys are
//! camelCase and unknown keys are rejected, like the rest of the config.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use oversight_core::config::{SourceEntry, require_absolute};
use oversight_integration::{Parsed, Source, SourceSpec, SourceType, settings};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::clients::PangolinClients;
use crate::logs::PangolinLogs;
use crate::sessions::PangolinSessions;
use crate::status::PangolinStatus;
use crate::webhook::PangolinWebhook;

pub static SOURCE_TYPES: [SourceType; 5] = [
    SourceType {
        name: "pangolinLogs",
        description: "Pangolin's audit logs, polled from Pangolin's database",
        schema: logs_schema,
        parse: parse_logs,
    },
    SourceType {
        name: "pangolinStatus",
        description: "Pangolin's site, resource and health check status changes, polled from Pangolin's database",
        schema: status_schema,
        parse: parse_status,
    },
    SourceType {
        name: "pangolinClients",
        description: "Pangolin client connections, polled from Pangolin's database",
        schema: clients_schema,
        parse: parse_clients,
    },
    SourceType {
        name: "pangolinSessions",
        description: "Sign-ins to Pangolin's dashboard and clients, polled from Pangolin's database",
        schema: sessions_schema,
        parse: parse_sessions,
    },
    SourceType {
        name: "pangolinWebhook",
        description: "Pangolin event streaming, received as an HTTP webhook. Superseded by pangolinLogs.",
        schema: webhook_schema,
        parse: parse_webhook,
    },
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PangolinLogsSource {
    /// Unique source ID, used for checkpoints and in events' `source`. Taking over a
    /// `pangolinWebhook` source's ID resumes where its event stream left off.
    pub id: String,

    /// Pangolin's SQLite database, opened read-only. Prefer `dbSocket`, which keeps the rest of
    /// that database out of the agent's reach.
    #[serde(default)]
    pub db_path: Option<PathBuf>,

    /// Socket of an `oversight helper pangolin-db` to query instead of `dbPath`
    #[serde(default)]
    pub db_socket: Option<PathBuf>,

    /// Seconds between polls
    #[serde(default = "default_fast_poll_secs")]
    pub interval_secs: u32,

    /// Most denied requests stored as events per hour. Anyone on the internet can cause them, so
    /// the rest are only counted, with a `request.flood` event marking the hour.
    #[serde(default = "default_max_denied")]
    pub max_denied_per_hour: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PangolinStatusSource {
    /// Unique source ID, used for checkpoints and in events' `source`
    pub id: String,

    /// Pangolin's SQLite database, opened read-only. Prefer `dbSocket`, which keeps the rest of
    /// that database out of the agent's reach.
    #[serde(default)]
    pub db_path: Option<PathBuf>,

    /// Socket of an `oversight helper pangolin-db` to query instead of `dbPath`
    #[serde(default)]
    pub db_socket: Option<PathBuf>,

    /// Seconds between polls
    #[serde(default = "default_fast_poll_secs")]
    pub interval_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PangolinWebhookSource {
    /// Unique source ID, used for checkpoints and in events' `source`
    pub id: String,

    /// Address the webhook listens on, reachable only from the Pangolin container
    pub listen: SocketAddr,

    /// File holding the bearer token Pangolin sends
    pub token_file: PathBuf,

    /// Pangolin's SQLite database, opened read-only to look up names for IDs. Prefer `dbSocket`,
    /// which keeps the rest of that database out of the agent's reach.
    #[serde(default)]
    pub db_path: Option<PathBuf>,

    /// Socket of an `oversight helper pangolin-db` to look up names through, instead of `dbPath`
    #[serde(default)]
    pub db_socket: Option<PathBuf>,

    /// Raise a `stream.gap` event when Pangolin's row IDs skip ahead, i.e. when Pangolin dropped
    /// events it couldn't deliver for 24 hours. Row IDs are shared by all of a Pangolin instance's
    /// organizations, so turn this off if it hosts more than one.
    #[serde(default = "default_true")]
    pub detect_gaps: bool,

    /// Most denied requests stored as events per hour. Anyone on the internet can cause them, so
    /// the rest are only counted, with a `request.flood` event marking the hour.
    #[serde(default = "default_max_denied")]
    pub max_denied_per_hour: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PangolinClientsSource {
    /// Unique source ID, used for checkpoints and in events' `source`
    pub id: String,

    /// Pangolin's SQLite database, opened read-only. Prefer `dbSocket`, which keeps the rest of
    /// that database out of the agent's reach.
    #[serde(default)]
    pub db_path: Option<PathBuf>,

    /// Socket of an `oversight helper pangolin-db` to query instead of `dbPath`
    #[serde(default)]
    pub db_socket: Option<PathBuf>,

    /// Seconds between polls
    #[serde(default = "default_poll_secs")]
    pub interval_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PangolinSessionsSource {
    /// Unique source ID, used for checkpoints and in events' `source`
    pub id: String,

    /// Pangolin's SQLite database, opened read-only. Prefer `dbSocket`, which keeps the rest of
    /// that database out of the agent's reach.
    #[serde(default)]
    pub db_path: Option<PathBuf>,

    /// Socket of an `oversight helper pangolin-db` to query instead of `dbPath`
    #[serde(default)]
    pub db_socket: Option<PathBuf>,

    /// Seconds between polls
    #[serde(default = "default_fast_poll_secs")]
    pub interval_secs: u32,
}

fn default_fast_poll_secs() -> u32 {
    10
}

fn default_poll_secs() -> u32 {
    30
}

fn default_max_denied() -> u32 {
    1000
}

fn default_true() -> bool {
    true
}

impl SourceSpec for PangolinLogsSource {
    fn build(&self) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(PangolinLogs::new(self.clone())))
    }
}

impl SourceSpec for PangolinStatusSource {
    fn build(&self) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(PangolinStatus::new(self.clone())))
    }
}

impl SourceSpec for PangolinClientsSource {
    fn build(&self) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(PangolinClients::new(self.clone())))
    }
}

impl SourceSpec for PangolinSessionsSource {
    fn build(&self) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(PangolinSessions::new(self.clone())))
    }
}

impl SourceSpec for PangolinWebhookSource {
    fn listens(&self) -> Vec<SocketAddr> {
        vec![self.listen]
    }

    fn build(&self) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(PangolinWebhook::new(self.clone())?))
    }
}

fn logs_schema() -> schemars::Schema {
    schemars::schema_for!(PangolinLogsSource)
}

fn status_schema() -> schemars::Schema {
    schemars::schema_for!(PangolinStatusSource)
}

fn clients_schema() -> schemars::Schema {
    schemars::schema_for!(PangolinClientsSource)
}

fn sessions_schema() -> schemars::Schema {
    schemars::schema_for!(PangolinSessionsSource)
}

fn webhook_schema() -> schemars::Schema {
    schemars::schema_for!(PangolinWebhookSource)
}

fn parse_logs(entry: &SourceEntry) -> Parsed {
    let s: PangolinLogsSource = settings(entry)?;
    let mut problems = Vec::new();
    check_db(&mut problems, &s.id, &s.db_path, &s.db_socket, true);
    check_interval(&mut problems, &s.id, s.interval_secs);
    check_max_denied(&mut problems, &s.id, s.max_denied_per_hour);
    done(problems, s)
}

fn parse_status(entry: &SourceEntry) -> Parsed {
    let s: PangolinStatusSource = settings(entry)?;
    let mut problems = Vec::new();
    check_db(&mut problems, &s.id, &s.db_path, &s.db_socket, true);
    check_interval(&mut problems, &s.id, s.interval_secs);
    done(problems, s)
}

fn parse_clients(entry: &SourceEntry) -> Parsed {
    let s: PangolinClientsSource = settings(entry)?;
    let mut problems = Vec::new();
    check_db(&mut problems, &s.id, &s.db_path, &s.db_socket, true);
    check_interval(&mut problems, &s.id, s.interval_secs);
    done(problems, s)
}

fn parse_sessions(entry: &SourceEntry) -> Parsed {
    let s: PangolinSessionsSource = settings(entry)?;
    let mut problems = Vec::new();
    check_db(&mut problems, &s.id, &s.db_path, &s.db_socket, true);
    check_interval(&mut problems, &s.id, s.interval_secs);
    done(problems, s)
}

fn parse_webhook(entry: &SourceEntry) -> Parsed {
    let s: PangolinWebhookSource = settings(entry)?;
    let mut problems = Vec::new();
    require_absolute(&mut problems, &format!("sources.{}.tokenFile", s.id), &s.token_file);
    check_db(&mut problems, &s.id, &s.db_path, &s.db_socket, false);
    check_max_denied(&mut problems, &s.id, s.max_denied_per_hour);
    done(problems, s)
}

fn done(problems: Vec<String>, spec: impl SourceSpec + 'static) -> Parsed {
    if problems.is_empty() { Ok(Box::new(spec)) } else { Err(problems) }
}

fn check_interval(problems: &mut Vec<String>, id: &str, secs: u32) {
    if secs == 0 {
        problems.push(format!("sources.{id}.intervalSecs must be greater than 0"));
    }
}

fn check_max_denied(problems: &mut Vec<String>, id: &str, max: u32) {
    if max == 0 {
        problems.push(format!("sources.{id}.maxDeniedPerHour must be greater than 0"));
    }
}

/// A source reaches Pangolin's database by path or through a helper, not both
fn check_db(problems: &mut Vec<String>, id: &str, path: &Option<PathBuf>, socket: &Option<PathBuf>, required: bool) {
    for (name, value) in [("dbPath", path), ("dbSocket", socket)] {
        if let Some(value) = value {
            require_absolute(problems, &format!("sources.{id}.{name}"), value);
        }
    }
    match (path, socket) {
        (Some(_), Some(_)) => problems.push(format!("sources.{id} has both dbPath and dbSocket")),
        (None, None) if required => problems.push(format!("sources.{id} needs dbPath or dbSocket")),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: serde_json::Value) -> Parsed {
        let entry: SourceEntry = serde_json::from_value(v).unwrap();
        let ty = SOURCE_TYPES.iter().find(|t| t.name == entry.type_name).expect("a Pangolin type");
        (ty.parse)(&entry)
    }

    fn problems(v: serde_json::Value) -> Vec<String> {
        parse(v).expect_err("expected problems")
    }

    #[test]
    fn sources_parse_with_defaults() {
        let logs = parse(json!({ "type": "pangolinLogs", "id": "pangolin", "dbSocket": "/run/db/socket" })).unwrap();
        assert!(format!("{logs:?}").contains("interval_secs: 10, max_denied_per_hour: 1000"), "{logs:?}");
        let clients = parse(json!({ "type": "pangolinClients", "id": "c", "dbPath": "/db" })).unwrap();
        assert!(format!("{clients:?}").contains("interval_secs: 30"), "{clients:?}");
        let sessions = parse(json!({ "type": "pangolinSessions", "id": "s", "dbSocket": "/run/db/socket" })).unwrap();
        assert!(format!("{sessions:?}").contains("interval_secs: 10"), "{sessions:?}");
        let webhook = parse(json!({ "type": "pangolinWebhook", "id": "w", "listen": "192.168.10.1:9872",
            "tokenFile": "/run/secrets/token" }))
        .unwrap();
        assert_eq!(webhook.listens(), ["192.168.10.1:9872".parse().unwrap()]);
    }

    #[test]
    fn reports_every_problem_of_an_entry() {
        assert_eq!(
            problems(json!({ "type": "pangolinLogs", "id": "logs", "intervalSecs": 0, "maxDeniedPerHour": 0 })),
            [
                "sources.logs needs dbPath or dbSocket",
                "sources.logs.intervalSecs must be greater than 0",
                "sources.logs.maxDeniedPerHour must be greater than 0",
            ]
        );
        assert_eq!(
            problems(json!({ "type": "pangolinStatus", "id": "s", "dbPath": "/db", "dbSocket": "s" })),
            ["sources.s.dbSocket s must be an absolute path", "sources.s has both dbPath and dbSocket"]
        );
        assert_eq!(
            problems(json!({ "type": "pangolinWebhook", "id": "w", "listen": "192.168.10.1:9872",
                "tokenFile": "token", "maxDeniedPerHour": 0 })),
            ["sources.w.tokenFile token must be an absolute path", "sources.w.maxDeniedPerHour must be greater than 0"]
        );
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let p = problems(json!({ "type": "pangolinClients", "id": "c", "dbPath": "/db", "typo": 1 }));
        assert!(p[0].starts_with("sources.c: unknown field `typo`"), "{p:?}");
    }

    #[test]
    fn schemas_describe_the_settings() {
        let schema = serde_json::to_string(&webhook_schema()).unwrap();
        assert!(schema.contains("tokenFile") && schema.contains("detectGaps"));
    }
}
