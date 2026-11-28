# oversight build recipes. Each runs inside the flake's dev shell, entering it when needed.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Already inside `nix develop`? Then run commands directly.
dev := if env("IN_NIX_SHELL", "") != "" { "" } else { "nix develop " + justfile_directory() + " --command" }

# List the recipes
default:
    @just --list

# Build the release binary (target/release/oversight)
build:
    {{ dev }} cargo build --release

# Format check, lints and tests: run before every commit
check:
    {{ dev }} cargo fmt --all --check
    {{ dev }} cargo clippy --workspace --all-targets -- -D warnings
    {{ dev }} cargo test --workspace

# Format the code
fmt:
    {{ dev }} cargo fmt --all

# Print the agent config JSON schema
schema:
    {{ dev }} cargo run -q -p oversight-cli -- config schema
