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

# Throwaway data dir, config, stand-in Pangolin database and socket for `just run`
data := "/tmp/oversight-dev"
pangolin := data + "/pangolin.sqlite"
fixtures := justfile_directory() + "/integrations/pangolin/tests/fixtures"

# Run a local agent polling a stand-in Pangolin database (stop with Ctrl-C)
run:
    #!/usr/bin/env bash
    set -euo pipefail
    umask 077
    mkdir -p "{{data}}"
    {{ dev }} sqlite3 "{{pangolin}}" ".read {{fixtures}}/pangolin-schema.sql"
    cat > "{{data}}/config.json" <<EOF
    {
      "version": 1,
      "host": "dev",
      "role": "hub",
      "dataDir": "{{data}}/data",
      "socket": "{{data}}/oversight.sock",
      "sources": [
        { "type": "pangolinLogs", "id": "pangolin", "dbPath": "{{pangolin}}", "intervalSecs": 2 },
        { "type": "pangolinStatus", "id": "pangolin-status", "dbPath": "{{pangolin}}", "intervalSecs": 2 },
        { "type": "pangolinClients", "id": "pangolin-clients", "dbPath": "{{pangolin}}", "intervalSecs": 2 },
        { "type": "pangolinSessions", "id": "pangolin-sessions", "dbPath": "{{pangolin}}", "intervalSecs": 2 }
      ]
    }
    EOF
    echo "config: {{data}}/config.json, Pangolin stand-in: {{pangolin}}"
    {{ dev }} cargo run -q -p oversight-cli -- agent --config "{{data}}/config.json"

# Add synthetic audit-log rows to the stand-in database (default: one or two of each kind)
send file=(fixtures + "/pangolin-rows.sql"):
    @{{ dev }} sqlite3 "{{pangolin}}" ".read {{file}}"

# Change the stand-in site's status, e.g. `just site offline` or `just site online`
site status:
    @{{ dev }} sqlite3 "{{pangolin}}" "INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp) \
      VALUES ('site', 42, 'org-1', '{{status}}', strftime('%s', 'now'))"

# Sign in to the stand-in Pangolin as alice: `just signin web`, or `just signin device` for a client's
# device-code flow (a browser session that approves the code, then the device's own session)
signin kind="web":
    #!/usr/bin/env bash
    set -euo pipefail
    session() { # ip, user agent, deviceAuthUsed
      echo "INSERT INTO session (id, userId, expiresAt, issuedAt, deviceAuthUsed, ip, userAgent, countryCode, asn) \
        VALUES ('fake-session-' || hex(randomblob(4)), 'u1x9k2p8q7', (unixepoch('now') + 2592000) * 1000, \
        CAST(unixepoch('subsec') * 1000 AS INTEGER), $3, '$1', '$2', 'US', 64496)"
    }
    sql() { {{ dev }} sqlite3 "{{pangolin}}" "$1"; }
    case "{{kind}}" in
      web) sql "$(session 198.51.100.7 'Mozilla/5.0 (X11; Linux x86_64)' 0)" ;;
      device)
        sql "$(session 198.51.100.7 'Mozilla/5.0 (X11; Linux x86_64)' 0)"
        echo "browser signed in, approving the device's code in 3 seconds"
        sleep 3
        sql "UPDATE session SET deviceAuthUsed = 1 WHERE rowid = (SELECT MAX(rowid) FROM session)"
        sql "$(session 192.0.2.20 'pangolin-cli/1.0' 0)" ;;
      *) echo "usage: just signin [web|device]" >&2; exit 1 ;;
    esac

# Query the local agent, e.g. `just cli events --severity warn` or `just cli show <id>`
cli *args:
    @OVERSIGHT_SOCKET="{{data}}/oversight.sock" {{ dev }} cargo run -q -p oversight-cli -- {{args}}

# Delete the local agent's data
clean-dev:
    @rm -rf "{{data}}"
