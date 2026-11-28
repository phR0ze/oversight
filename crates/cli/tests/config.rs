//! `oversight config validate` against sample config files

use std::path::PathBuf;
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn validate(name: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_oversight")).args(["config", "validate"]).arg(fixture(name)).output().unwrap()
}

#[test]
fn accepts_valid_config() {
    let out = validate("hub.json");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).ends_with(": ok\n"));
}

#[test]
fn rejects_invalid_config_listing_problems() {
    let out = validate("invalid.json");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("host"), "{err}");
    assert!(err.contains("dataDir"), "{err}");
}

#[test]
fn missing_file_is_an_error() {
    let out = validate("does-not-exist.json");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("reading"));
}

#[test]
fn prints_schema() {
    let out = Command::new(env!("CARGO_BIN_EXE_oversight")).args(["config", "schema"]).output().unwrap();
    assert!(out.status.success());
    let schema: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(schema["title"], "AgentConfig");
}
