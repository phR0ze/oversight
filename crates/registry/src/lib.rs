//! The integrations built into this agent, and the config they read together. This is the only
//! place that names them: adding an application means a crate under `integrations/`, a cargo
//! feature here and a line in [`INTEGRATIONS`]. See "Integrations" in `docs/design.md`.

use std::collections::HashMap;

use oversight_core::config::{AgentConfig, ConfigError};
use oversight_integration::{Helper, Integration, SourceSpec, SourceType};
use serde_json::{Value, json};

/// Every integration this build has
pub static INTEGRATIONS: &[&dyn Integration] = &[
    #[cfg(feature = "pangolin")]
    &oversight_pangolin::Pangolin,
];

/// A config whose every source was parsed and checked by its integration
#[derive(Debug)]
pub struct Config {
    pub agent: AgentConfig,
    /// One per entry of `agent.sources`, in the same order
    pub sources: Vec<Box<dyn SourceSpec>>,
}

impl Config {
    /// Parse and check a config, reporting every problem at once
    pub fn from_json(text: &str) -> Result<Self, ConfigError> {
        let agent: AgentConfig = serde_json::from_str(text)?;
        let mut problems = agent.problems();
        let mut sources = Vec::new();
        let mut listens = HashMap::new();
        for entry in &agent.sources {
            let Some(ty) = source_types().find(|t| t.name == entry.type_name) else {
                let known: Vec<_> = source_types().map(|t| t.name).collect();
                problems.push(format!(
                    "sources.{}: unknown type {:?}, expected one of: {}",
                    entry.id,
                    entry.type_name,
                    known.join(", ")
                ));
                continue;
            };
            match (ty.parse)(entry) {
                Ok(spec) => {
                    for addr in spec.listens() {
                        if listens.insert(addr, entry.id.clone()).is_some() {
                            problems.push(format!("sources.{}.listen {addr} is used by another source", entry.id));
                        }
                    }
                    sources.push(spec);
                }
                Err(p) => problems.extend(p),
            }
        }
        if problems.is_empty() { Ok(Self { agent, sources }) } else { Err(ConfigError::Invalid(problems)) }
    }
}

/// Every source type of every integration
pub fn source_types() -> impl Iterator<Item = &'static SourceType> {
    INTEGRATIONS.iter().flat_map(|i| i.source_types())
}

/// Every helper of every integration
pub fn helpers() -> impl Iterator<Item = &'static Helper> {
    INTEGRATIONS.iter().flat_map(|i| i.helpers())
}

pub fn helper(name: &str) -> Option<&'static Helper> {
    helpers().find(|h| h.name == name)
}

/// JSON schema of the config, with each source type's settings, for documentation and editor
/// completion
pub fn json_schema() -> Value {
    let mut root = serde_json::to_value(schemars::schema_for!(AgentConfig)).expect("schema serializes");
    let mut defs = root.as_object_mut().and_then(|r| r.remove("$defs")).unwrap_or_else(|| json!({}));
    let defs_map = defs.as_object_mut().expect("$defs is an object");
    defs_map.remove("SourceEntry");
    let mut variants = Vec::new();
    for ty in source_types() {
        let mut schema = serde_json::to_value((ty.schema)()).expect("schema serializes");
        let schema_map = schema.as_object_mut().expect("a source schema is an object");
        if let Some(Value::Object(own)) = schema_map.remove("$defs") {
            defs_map.extend(own);
        }
        schema_map.remove("$schema");
        schema_map.insert("title".into(), ty.name.into());
        schema_map.insert("description".into(), ty.description.into());
        let properties = schema_map.entry("properties").or_insert_with(|| json!({}));
        properties["type"] = json!({ "const": ty.name });
        let required = schema_map.entry("required").or_insert_with(|| json!([]));
        if let Value::Array(required) = required {
            required.insert(0, "type".into());
        }
        variants.push(schema);
    }
    root["properties"]["sources"]["items"] = json!({ "oneOf": variants });
    if !defs_map.is_empty() {
        root["$defs"] = defs;
    }
    root
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn problems(v: Value) -> Vec<String> {
        match Config::from_json(&v.to_string()) {
            Err(ConfigError::Invalid(p)) => p,
            other => panic!("expected problems, got {other:?}"),
        }
    }

    #[test]
    fn names_are_unique_and_prefixed() {
        let mut types = HashSet::new();
        for integration in INTEGRATIONS {
            for ty in integration.source_types() {
                assert!(ty.name.starts_with(integration.name()), "{} isn't prefixed", ty.name);
                assert!(types.insert(ty.name), "source type {} is defined twice", ty.name);
            }
        }
        let mut seen = HashSet::new();
        assert!(helpers().all(|h| seen.insert(h.name)), "a helper name is used twice");
    }

    #[test]
    fn unknown_types_are_reported_with_the_rest() {
        let p = problems(json!({ "version": 2, "host": "vps-a", "role": "hub",
            "sources": [{ "type": "noSuchSource", "id": "x" }] }));
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[1].starts_with(r#"sources.x: unknown type "noSuchSource", expected one of"#), "{p:?}");
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn sources_are_parsed_by_their_integration() {
        let c = Config::from_json(
            &json!({ "version": 1, "host": "vps-a", "role": "hub", "sources": [
                { "type": "pangolinLogs", "id": "logs", "dbSocket": "/run/db/socket" },
                { "type": "pangolinClients", "id": "clients", "dbPath": "/db" }
            ]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(c.sources.len(), 2);

        let p = problems(json!({ "version": 1, "host": "vps-a", "role": "hub", "sources": [
            { "type": "pangolinClients", "id": "dup", "dbPath": "/db", "intervalSecs": 0 },
            { "type": "pangolinClients", "id": "dup", "dbPath": "db" },
            { "type": "pangolinWebhook", "id": "a", "listen": "192.168.10.1:9872", "tokenFile": "/t" },
            { "type": "pangolinWebhook", "id": "b", "listen": "192.168.10.1:9872", "tokenFile": "/t" }
        ]}));
        assert_eq!(
            p,
            [
                r#"source id "dup" is used more than once"#,
                "sources.dup.intervalSecs must be greater than 0",
                "sources.dup.dbPath db must be an absolute path",
                "sources.b.listen 192.168.10.1:9872 is used by another source",
            ]
        );
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn schema_describes_each_source_type() {
        let schema = json_schema();
        let variants = schema["properties"]["sources"]["items"]["oneOf"].as_array().unwrap();
        let webhook = variants.iter().find(|v| v["title"] == "pangolinWebhook").unwrap();
        assert_eq!(webhook["properties"]["type"]["const"], "pangolinWebhook");
        assert_eq!(webhook["required"][0], "type");
        assert!(webhook["properties"]["tokenFile"].is_object());
        assert!(schema.to_string().contains("pangolinLogs"));
    }
}
