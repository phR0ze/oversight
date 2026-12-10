# CLAUDE.md

## Public repo
No PII or private details anywhere (IPs, domains, hostnames, usernames, addresses, local paths).
Scrub recorded test fixtures: IPs to `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` or
`192.168.x.x`; domains to `example.com`; names to generic ones (`vps-a`, `homelab`, `alice`).

## Workflow
* Run everything inside `nix develop`.
* Put feature-branch worktrees in `.worktrees/<name>`.
* `docs/design.md` is the source of truth: update it in the same change when a decision changes.
* Bump `workspace.package.version` in the root `Cargo.toml` per semver; all crates share it.
* Say which components need restarting for local dev.
* Done means `just check` passes. Also run `just audit` when dependencies change, and
  `just vm-test` when `nix/` or the agent's privileges change.

## Conventions
* Commands the agent runs come only from config as absolute paths, never shell strings.
* Each watched application is an integration in `integrations/<name>/` (code, config, helpers,
  Nix module, fixtures, README) and is named outside it only in `crates/registry`. No other crate
  may contain application-specific code.
