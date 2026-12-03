# oversight

Health and security monitoring for a small fleet of self-hosted Linux machines, with a Rust agent,
a command line client and (later) a Flutter app for Linux and Android.

Agents on each host collect events from webhooks, logs, command output and probes, convert them to
one internal event format and store them. Publicly reachable hosts act as **hubs** that replicate
with each other and serve the whole fleet; hosts behind NAT run as **edges** that push their events
to both hubs. Clients connect to the hubs directly over mTLS, with no third-party relay.

**Status:** early development. See [docs/design.md](docs/design.md) for the design and the v1
milestones. Today the agent receives Pangolin's event streaming webhook and polls Pangolin's client
connections, stores the events with per-minute and per-hour counts, and the CLI on the same host
lists, searches, graphs and live-tails them.

## Try it locally

Everything runs inside the flake's dev shell; `just` enters it when needed.

```bash
just run                    # terminal 1: a local agent with a Pangolin webhook on 127.0.0.1:9872
just send                   # terminal 2: post a synthetic Pangolin batch (send it twice: no duplicates)
just cli events             # list events, newest first
just cli events --severity warn --since 24h
just cli events -q wp-login # full-text search (parts of IPs, paths and names work)
just cli events --json      # one JSON event per line
just cli events -f          # follow new events as they arrive (try `just send` meanwhile)
just cli show <id>          # one event in full, with the payload it came from
just cli stats --by action --since 90d --bucket 1d   # counts over time, with sparklines
just cli checks             # whether each source is running
just cli status             # overview
just clean-dev              # delete the local agent's data
```

`just send <file>` posts any other batch. `just check` runs the format check, lints and tests,
`just audit` checks the dependencies for known vulnerabilities, and `just vm-test` tests the NixOS
module's sandboxing in a VM.

## Deploy with NixOS

The flake provides `packages.default` (the `oversight` binary) and `nixosModules.default`
(`services.oversight`). See the comment at the top of [nix/module.nix](nix/module.nix) for an
example. The module validates the generated config at build time. The agent runs as its own user
without privileges; secrets and Pangolin's database are handed to it, see
[Security](docs/design.md#security). On the host, members of the
`oversight` group can run `oversight status`, `events`, `show <id>`, `stats` and `checks` directly.

For Pangolin, add an **HTTP Webhook** destination under *Logs & Analytics → Event Streaming*
pointing at the agent's `listen` address, with **Bearer token** authentication using the token from
the source's `tokenFile` and the **JSON array** payload format. Pangolin streams only rows recorded
after the destination is created.

## License

[MIT](LICENSE)
