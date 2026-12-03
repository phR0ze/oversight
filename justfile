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

# Check the dependencies for known vulnerabilities (downloads the RustSec advisories)
audit:
    {{ dev }} cargo audit

# Test the NixOS module in a VM: sandboxing, permissions, redaction, upgrades (needs KVM)
vm-test:
    nix build -L --no-link {{ justfile_directory() }}#checks.$(nix eval --raw --impure --expr builtins.currentSystem).vm

# Format the code
fmt:
    {{ dev }} cargo fmt --all

# Print the agent config JSON schema
schema:
    {{ dev }} cargo run -q -p oversight-cli -- config schema

# Throwaway data dir, config, token and socket for `just run`
data := "/tmp/oversight-dev"
port := "9872"
token := "dev-token"

# Run a local agent with a Pangolin webhook on 127.0.0.1:9872 (stop with Ctrl-C)
run:
    #!/usr/bin/env bash
    set -euo pipefail
    umask 077
    mkdir -p "{{data}}"
    printf '%s\n' "{{token}}" > "{{data}}/token"
    cat > "{{data}}/config.json" <<EOF
    {
      "version": 1,
      "host": "dev",
      "role": "hub",
      "dataDir": "{{data}}/data",
      "socket": "{{data}}/oversight.sock",
      "sources": [
        { "type": "pangolinWebhook", "id": "pangolin", "listen": "127.0.0.1:{{port}}", "tokenFile": "{{data}}/token" }
      ]
    }
    EOF
    echo "config: {{data}}/config.json"
    {{ dev }} cargo run -q -p oversight-cli -- agent --config "{{data}}/config.json"

# Send a Pangolin batch to the local agent (default: the synthetic sample)
send file="crates/sources/tests/fixtures/pangolin-batch.json":
    @curl -sS -w '%{http_code}\n' -H "Authorization: Bearer {{token}}" -H "Content-Type: application/json" \
      --data-binary "@{{file}}" "http://127.0.0.1:{{port}}/"

# Query the local agent, e.g. `just cli events --severity warn` or `just cli show <id>`
cli *args:
    @OVERSIGHT_SOCKET="{{data}}/oversight.sock" {{ dev }} cargo run -q -p oversight-cli -- {{args}}

# Delete the local agent's data
clean-dev:
    @rm -rf "{{data}}"
