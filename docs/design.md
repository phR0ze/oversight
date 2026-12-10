# Oversight design

Oversight collects health and security events from a small fleet of self-hosted Linux machines,
stores them, and serves them to a command line client and (later) a mobile and desktop app.

Status: **in development**. M0 to M2.1 are built (see [v1 milestones](#v1-milestones)); later parts
of this document are still plans.

> All hostnames, domains and addresses in this document are placeholders (`example.com`,
> `192.168.x.x`, `vps-a`, `vps-b`, `homelab`). Never commit real ones, see [Privacy](#privacy).

## Contents
- [Goals](#goals)
- [Non-goals](#non-goals)
- [Fleet model](#fleet-model)
- [Failure domains](#failure-domains)
- [Agent pipeline](#agent-pipeline)
- [Event model](#event-model)
- [Storage](#storage)
- [Query API](#query-api)
- [Command line client](#command-line-client)
- [Alert delivery](#alert-delivery)
- [Maintenance windows](#maintenance-windows)
- [Security](#security)
- [Declarative configuration](#declarative-configuration)
- [Platforms and distribution](#platforms-and-distribution)
- [Crate layout](#crate-layout)
- [Migration](#migration)
- [v1 milestones](#v1-milestones)
- [After v1](#after-v1)
- [Interim alerting](#interim-alerting)
- [Open questions](#open-questions)
- [Privacy](#privacy)

## Goals
- Receive security and health events from every host in the fleet, wherever they come from:
  webhooks, logs, command output, databases or internal probes.
- Convert them all to one internal event format, persisted efficiently for graphing and drill-in.
- Keep alerting working when any single machine, including one that serves the alerts, is down.
- Make the whole system configurable declaratively through NixOS modules.
- Give the same view of the data through a command line client and a Flutter app.
- Depend on no third-party service in the alert path.

## Non-goals
- iOS. Targets are Linux and Android only.
- General purpose metrics or log platform. Oversight keeps security and health events plus a small
  set of host metrics, not every log line or request.
- Consensus clustering. Two public hosts can't form a quorum, and append-only events don't need one.

## Fleet model

One binary with two roles.

```
          ┌───────── phone / CLI (mTLS to either hub) ─────────┐
          ▼                                                    ▼
   vps-a: agent [hub]  ◄──── peer watch + replication ────►  vps-b: agent [hub]
          ▲                                                    ▲
          └──────── outbound mTLS, sent to both hubs ──────────┘
                                   │
                          homelab: agent [edge]
                          (store-and-forward queue)
```

| Role     | Runs on                                          | Responsibilities                                                                                                                |
| -------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- |
| **hub**  | publicly reachable hosts (VPS)                   | collect its own events, store events from every host, serve clients, watch its peer and all edges, replicate with the other hub |
| **edge** | hosts behind NAT (homelab, other fleet machines) | collect its own events, push them outbound to *both* hubs, queue locally while no hub is reachable                              |

- **No central server.** Every agent serves its own data; hubs additionally serve the fleet's.
- **Clients talk to hubs only.** Either hub answers for the whole fleet; the client fails over
  between them.
- **Hub-to-hub replication** is a pull of "events from origin X after cursor N", inserted
  idempotently by event ID. Events are append-only with a single origin, so nothing conflicts. The
  only mutable state (e.g. acknowledgements) uses last-writer-wins. The cursor is the serving
  store's sequence number (`seq`, see [Storage](#storage)), not the event ID: IDs are created
  before commit and several sources commit concurrently, so a reader could see a newer ID before
  an older one is committed and skip it.

### Who reports what
1. **A host reports what it observes about itself.** Its events go to the hubs (edges) or into its
   own store (hubs).
2. **Absence is reported by observers.** "Host X silent" comes from the hubs, since a missing host
   can't report its own disappearance.
3. **Duplicates are removed by fingerprint.** Both hubs will raise the same absence event; a
   deterministic fingerprint (host + condition + time window) lets clients collapse them.
4. **Corroboration.** With three or more observers, an absence can be held at lower severity until
   a second observer agrees, which reduces false alarms without any consensus protocol.

## Failure domains

The system must not depend on the thing it watches to report that thing's death. Three concerns are
kept separate:

| Concern           | Purpose                        | Must survive                       |
| ----------------- | ------------------------------ | ---------------------------------- |
| alert delivery    | wake the user now              | loss of either hub                 |
| rich view         | history, graphs, drill-in      | loss of one hub (degraded is fine) |
| dead-man's switch | notice when nothing is talking | loss of both hubs                  |

| Failure                              | Outcome                                                                           |
| ------------------------------------ | --------------------------------------------------------------------------------- |
| one hub dies                         | clients fail over to the other hub, which reports the first one silent            |
| both hubs die                        | the client notices its connection is gone and raises a local alert                |
| client offline                       | the client checks its own connectivity first, so this isn't reported as hubs down |
| edge fails during a total hub outage | **accepted gap**: delivered late, once a hub returns, from the edge's queue       |

Hubs should run with different providers or regions where possible. An optional external check-in
(e.g. a free heartbeat service) can cover a simultaneous outage of both hubs.

Clients reach hubs directly over mTLS, **not** through a reverse proxy or tunnel that is itself being
monitored; otherwise a broken proxy would lock the user out of the tool used to diagnose it.

## Agent pipeline

```
 Sources ──► Normalize ──► Enrich ──► Event bus ──┬─► Store (SQLite)
 SQLite read   to the       names,                ├─► Check state (ok/warn/crit)
 journal       internal     geo                   ├─► Replicate (edge → hubs, hub ↔ hub)
 file tail     event                              └─► Live stream (clients)
 command poll  format
 D-Bus, API
 probes, exec, webhook
```

Each source implements a `Source` trait (`id()`, `run(ctx, tx)`) and keeps a **checkpoint**, so a
restart resumes where it left off instead of re-reading or losing data. Nix declares which sources
run and with which parameters.

| Source       | Mechanism                                                                        | Example uses                                                            |
| ------------ | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| SQLite read  | read-only queries against another application's database                         | Pangolin audit logs, status history and client online state             |
| journal      | native `sd-journal` or `journalctl -o json -f --after-cursor`, cursor saved      | sshd, firewall/geo-block drops, kernel messages                         |
| D-Bus        | subscription to systemd unit state changes                                       | failed units, instantly instead of polling                              |
| file tail    | inode + offset saved, handles rotation                                           | reverse proxy access and WAF logs                                       |
| command poll | run a declared command, parse JSON, diff against the last snapshot, emit changes | `cscli … -o json`, `podman ps --format json`, `smartctl -j`             |
| API poll     | an application's local HTTP API, with a cursor where it has one                  | the CrowdSec local API's decision stream                                |
| probe        | internal timers                                                                  | CPU, memory, disk, load, peer heartbeats, public IP, certificate expiry |
| exec plugin  | a declared command printing NDJSON already in the internal format                | custom collectors without recompiling the agent                         |
| webhook      | an HTTP route per source, each with its own bearer token                         | only for senders that can't be read any other way; none in v1           |

Rules:
- **Pull rather than receive.** When what a source watches can be read (a database, a local API,
  a log), the agent reads it instead of opening a listener for pushes: nothing to authenticate, no
  port or firewall rule, and after downtime it catches up from the application's own record. Nothing
  in the Pangolin stack needs a webhook: Pangolin's audit logs and status changes are in its
  database, CrowdSec has a local API, Traefik writes access logs and Gerbil's tunnels show up as
  Pangolin site status.
- **Commands come only from configuration as absolute store paths**, never as shell strings. The
  agent must not become a way to run arbitrary commands.
- **Prefer an API over parsing CLI output** when one exists (e.g. the CrowdSec local API over
  `cscli`).
- **Commit with the checkpoint.** A source's events and its new position commit in one write, so a
  restart neither loses nor repeats anything. A webhook answers 2xx only after that commit.
- **Summarize high-volume input at ingest.** Not every proxied request is an event; denied or
  suspicious ones are, everything else becomes counters. What anyone on the internet can trigger
  is capped, so it can't push out the rest.
- **Redact before storing**, see [Redaction](#redaction).

### Pangolin's database

**Decision: Oversight reads Pangolin's SQLite database instead of receiving its webhooks.**
Pangolin's event streaming (Enterprise Edition) is itself a poll of its audit-log tables, sending
the new rows of each table every 30 seconds, and its alert rules fire from the same status changes
it records in a table. Reading those tables directly gives the same rows, in every edition, with:
- no listener, token, firewall rule or Pangolin-side destination to set up;
- no loss after downtime: event streaming drops a backlog older than 24 hours, while the tables
  keep rows for the organization's log retention setting;
- no duplicates or gap detection, since each row is read once past a stored position;
- one place for the logs Pangolin can't stream, should they be wanted later.

**An organization's log retention also switches the log on.** At 0 days, the default for all but
request logs, Pangolin writes no rows at all (read from `logAccessAudit.ts` at `1.28.3`), so an
empty access log can mean nobody logged in or that logging is off. The `pangolinLogs` source reads
each organization's `settingsLogRetentionDays{Request,Access,Action,Connection}` through the
helper every 5 minutes and reports them as a check.

Costs, accepted: it depends on Pangolin's internal schema (as did event streaming, whose payload
is the raw row), it needs Pangolin's SQLite backend (a Postgres install would need the webhook),
and the helper below reads more than names.

Every Pangolin source reaches the database the same way. **The agent doesn't open it itself**
(`dbSocket`): it also holds password hashes and sessions, and writing to it decides who may log in.
`oversight pangolin-db`, a separate process without network access, answers fixed questions over a
Unix socket only the agent may use: names for given IDs, the clients online now, the rows of one of
the four audit-log tables or `statusHistory` after a given row ID (at most 500), and the latest
status of each site, resource and health check. Table names come from a fixed list, never from the
request. The database is in WAL mode, but SQLite can read it without write access as long as
Pangolin has it open, since the `-shm` and `-wal` files then exist. While Pangolin is stopped, reads
fail and are retried. `dbPath`, where the agent opens the file itself, remains for setups without
the helper.

Row IDs are SQLite auto-increment keys assigned in commit order (SQLite has one writer), so a row
never appears behind a position already read.

### Pangolin audit logs

The `pangolinLogs` source reads Pangolin's four audit-log tables, `accessAuditLog`,
`actionAuditLog`, `connectionAuditLog` and `requestAuditLog`, as rows of the log types `access`,
`action`, `connection` and `request`, the names event streaming uses.

- **Poll** every `intervalSecs` (default 10), each table in turn, 250 rows at a time until it has
  caught up. Each batch's events and the table's new position commit together.
- **Positions.** The last row ID read from each table is the checkpoint. The first run starts every
  table at its newest row: history isn't imported. A table whose IDs went backwards (Pangolin's
  database replaced) restarts at its newest row, with a warning.
- **Taking over from the webhook.** A `pangolinWebhook` checkpoint under the same source ID is read
  as positions (the highest per log type), so switching a source's `type` resumes where its stream
  left off. The fingerprint `<host>/<source id>/<org>/<log type>/<row id>` is the same for both, so
  a row seen by both is stored once.
- **Cap denied requests.** At most `maxDeniedPerHour` (default 1000) are stored as events per hour
  of row time. The rest are only counted, and a `request.flood` event (category `security`,
  severity `warn`) marks the hour.
- **Store only what became events.** The stored payload holds a batch's redacted rows without
  allowed requests and those over the cap.
- **Names** of users, clients and resources come from the same database; without them events carry
  IDs only.

How rows map to events (implemented in `crates/sources/src/pangolin/audit.rs`, shared with the
webhook):

| Log type           | category                                                                                                                        | action           | outcome            | severity                        | actor / target                                           |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------- | ---------------- | ------------------ | ------------------------------- | -------------------------------------------------------- |
| `access`           | `auth`                                                                                                                          | `access`         | success if allowed | `notice` allowed, `warn` denied | user or API key / resource                               |
| `connection`       | `network`                                                                                                                       | `connection`     | success            | `info`                          | client (user in attrs) / private resource                |
| `action`           | `config`                                                                                                                        | `admin.<action>` | success            | `notice`                        | user or API key                                          |
| `request`, denied  | `security`                                                                                                                      | `request.denied` | failure            | `info`                          | user if any / resource; counted only over the hourly cap |
| `request`, allowed | no event (high volume, not security events): counted once in the rollups as `network` / `request.allowed` / `success` / `debug` |                  |                    |                                 |                                                          |
| anything else      | `pangolin`                                                                                                                      | the log type     | unknown            | `info`                          | the whole row kept in `attrs.data`                       |

Pangolin's own request log currently leaves the `headers` and `query` columns empty, but it keeps
the full original URL and free-form `metadata`. Pangolin's SSH and AI session logs aren't read (see
[After v1](#after-v1)).

The client-connect source (`pangolinClients`) polls the `online` flag of Pangolin's `clients` table
(Pangolin records no event for it) and emits `client.connect` (`notice`) and `client.disconnect`
(`info`). The set of online clients is its checkpoint; the first run records it without emitting
events.

### Pangolin event streaming (superseded)

The `pangolinWebhook` source received Pangolin's event streaming until `pangolinLogs` replaced it.
It stays until `pangolinLogs` is verified on the Pangolin VPS (M2.3), then it's removed. Pangolin's
behavior, as read from the upstream source at tag `1.26.0` (under Pangolin's commercial license,
read to understand the behavior only, none of it copied):
- **At-least-once delivery**: every 30 seconds, batches of up to 250 rows per destination and log
  type; a timeout (30 s), network error or non-2xx response resends the batch later.
- **Back-off** of 1, 2, 5, 10, then 30 minutes after consecutive failures, kept in memory.
- **Backlog discarded after 24 hours** of failures; new destinations start at the newest row.

What the source does about it: commits before answering 2xx, removes duplicates by fingerprint,
raises a `stream.gap` event (`warn`) when row IDs jump between batches (`detectGaps`, off for hosts
with several organizations, whose IDs skip legitimately), checks the token before reading the body
(at most 64 connections, 5 seconds for headers, 30 in all, one request each) and binds with
`IP_FREEBIND` so it can listen on a container bridge's address before the bridge exists.

### Pangolin status changes

Pangolin tracks the state of sites (a Newt tunnel online or offline), resources (healthy, degraded
or unhealthy, from their targets' health checks) and standalone health checks. Its behavior, as read
from the upstream source at tag `1.27.2` (the alert code is under Pangolin's commercial license and
was read only to understand the behavior):

- **Every change is a row in `statusHistory`**, in every edition: an auto-increment `id`,
  `entityType` (`site`, `resource`, `health_check`), `entityId`, `orgId`, `status` and `timestamp`
  (Unix seconds). For health checks `entityId` is the `targetHealthCheckId`. Pangolin writes the row
  first, then runs the org's alert rules. The table exists since `1.18` and nothing prunes it.
- **Rows repeat a status.** Despite its name, `statusHistory` also gets rows that repeat an
  entity's last status: a Newt reconnecting reports every health check behind it again, giving up
  to five identical `healthy` rows per check within a second (seen on `ee-1.28.1`).
- **A health check can be turned off** (`targetHealthCheck.hcEnabled` 0, the default for a target
  created without one). Its status then stays `unknown` and says nothing about the service.
- **A site going offline also marks its health checks unhealthy**, so one outage gives a
  `site.offline` and a `health_check.unhealthy` per check behind that site.
- **Alert rules** (Enterprise Edition) turn changes into email or webhook actions. A webhook action
  sends one `{event, timestamp, status, data}` object per change, with bearer, basic, custom-header
  or no authentication, and an optional body template.
- **Alert webhooks are best effort.** Three attempts, 15 seconds each, 0.5 then 1 second apart.
  After that the alert is dropped, so a receiver that is restarting misses it.
- **The cooldown is per rule, not per entity.** While a rule cools down (`cooldownSeconds`), changes
  to every entity it covers are skipped, not delayed.
- **Only toggle events carry the entity's ID.** `site_offline`, `resource_unhealthy`,
  `health_check_healthy` and the like carry the name only. `site_toggle`, `resource_toggle` and
  `health_check_toggle` add the ID and `status`.

**Decision: poll `statusHistory`; alert rules aren't used.** The `pangolinStatus` source reads the
rows after its checkpoint through the `pangolin-db` helper, like the audit logs. That gives every
change once, with a row ID, in every edition, including changes made while the agent was down.
Alert-rule webhooks were rejected as an input: with no ID on most events, a cooldown that drops
changes and no redelivery, they would be a lossy copy of the table. Using them only to trigger an
immediate read was rejected too: it would save at most one poll interval, at the cost of a second
listener, token, firewall rule and three alert rules to maintain in Pangolin. It can be added later
without changing the source.

Source behavior:
- **Poll** every `intervalSecs` (default 10) for up to 500 rows after the checkpoint, oldest first.
  Each poll is one indexed read through the helper. Events and the new checkpoint commit in one
  batch. The first run starts at the newest row without emitting events, and a table whose IDs
  went backwards restarts there.
- **Changes only**: a row makes an event only if its status differs from the entity's last one,
  so repeats are read and checkpointed but not stored. The last status is kept in memory, seeded at
  start from each entity's latest row up to the checkpoint; a newer row is still to be read and is
  compared with that. An entity whose latest row came while the agent was down isn't seeded, so
  its next row always makes an event.
- **Fingerprint** `<host>/<source id>/status/<row id>`.
- **Checks**, one per entity seen (see [Checks and manifest](#checks-and-manifest)), seeded at start
  from each entity's latest row, so unlike the other checks they don't restart at `unknown`. A
  health check that is turned off gets none, and loses the one it had; its rows still make events.

| `entityType`   | `status`    | category   | action                   | outcome | severity |
| -------------- | ----------- | ---------- | ------------------------ | ------- | -------- |
| `site`         | `offline`   | `network`  | `site.offline`           | failure | `crit`   |
| `site`         | `online`    | `network`  | `site.online`            | success | `notice` |
| `resource`     | `unhealthy` | `service`  | `resource.unhealthy`     | failure | `warn`   |
| `resource`     | `degraded`  | `service`  | `resource.degraded`      | failure | `warn`   |
| `resource`     | `healthy`   | `service`  | `resource.healthy`       | success | `notice` |
| `health_check` | `unhealthy` | `service`  | `health_check.unhealthy` | failure | `warn`   |
| `health_check` | `healthy`   | `service`  | `health_check.healthy`   | success | `notice` |
| anything else  | any         | `pangolin` | `<entityType>.<status>`  | unknown | `info`   |

The target is the entity (`site`, `resource` or `health_check`), named from Pangolin's `sites`,
`resources` and `targetHealthCheck` tables. Nothing needs configuring on the Pangolin side.

## Event model

Three kinds of data, stored and queried differently:

1. **Events**: discrete things that happened (a login, a ban, a unit failing, a backup finishing).
2. **Metrics**: numeric samples over time (CPU, disk usage, request counts, active ban count).
3. **Check state**: the current status of each check, derived from events and metrics.

### Event envelope

Field names borrow from the Elastic Common Schema (ECS) where it has a suitable vocabulary.

| Field         | Description                                                                         |
| ------------- | ----------------------------------------------------------------------------------- |
| `id`          | UUIDv7: time-ordered, globally unique                                               |
| `ts`, `recv`  | when it happened, when the agent received it                                        |
| `host`        | originating host                                                                    |
| `source`      | the ID of the source that produced it, from the config, e.g. `pangolin`             |
| `category`    | `auth`, `network`, `security`, `service`, `backup`, `system`, `config`              |
| `action`      | e.g. `login`, `client.connect`, `ban`, `unit.failed`, `backup.completed`            |
| `outcome`     | `success`, `failure`, `unknown`                                                     |
| `severity`    | `debug`, `info`, `notice`, `warn`, `crit`                                           |
| `actor`       | `{type: user \| ip \| client \| apikey, id, name}`                                  |
| `target`      | `{type: resource \| site \| health_check \| unit \| container \| backup, id, name}` |
| `origin`      | `{ip, country, asn}`                                                                |
| `attrs`       | fields specific to the kind of event (JSON)                                         |
| `raw_ref`     | reference to the original payload, stored separately                                |
| `fingerprint` | deduplication key                                                                   |
| `sig`         | **reserved** for a future origin signature, see [Security](#security)               |

In JSON, empty optional fields are left out, and `category` keeps values it doesn't know (e.g. from
a newer agent) as plain strings. `source` is the config's source ID, e.g. `pangolin`,
or `oversight` for events the agent raises itself.

`core` defines typed structs for known kinds. Unknown kinds pass through generically, so an exec
plugin or a newer agent never breaks an older hub or client.

### Checks and manifest

A check has `id`, `kind`, `status` (`ok`, `warn`, `crit`, `unknown`), `since`, `detail` and optional
`metrics`, e.g. `backup.<service>`, `container.<name>`, `crowdsec.decisions`, `pangolin.access`,
`disk./var/lib`, `smart.sda`.

Each agent publishes a **manifest** of the checks it runs, including those its sources add as they
find what they watch (e.g. a Pangolin site). Clients build each host's view from it, so a new kind
of host needs no client changes.

Until check sources exist (after v1), the checks describe the agent's own sources. Their state is
kept in memory, so after a restart every source starts at `unknown` again.
- `source.<id>` (kind `source`): `unknown` until the source has run for two seconds, then `ok`;
  `crit` while it is failing and being restarted, with the error in `detail`.
- `stream.<id>` (kind `stream`), for a Pangolin webhook with `detectGaps`: `warn` for 24 hours
  after a `stream.gap` event, `ok` otherwise.
- `site.<id>`, `resource.<id>`, `health_check.<id>` (kinds `site`, `resource`, `health_check`),
  from a `pangolinStatus` source, with the entity's name in `detail`: `ok` online or healthy, `warn`
  degraded, `crit` offline or unhealthy, `unknown` otherwise. Seeded from Pangolin at start; one
  deleted in Pangolin stays until the agent restarts.
- `pangolin_logging.<org>` (kind `pangolin_logging`), from a `pangolinLogs` source: `warn` while
  the organization keeps any of the four audit logs read for 0 days, naming them; `ok` otherwise.
  Dropped when the organization is deleted.
- `store.size` (kind `store`): `warn` for 24 hours after a `store.trimmed` event (see
  [Retention defaults](#retention-defaults)), `ok` otherwise.
- `disk.data` (kind `disk`): free space where the database lives. `warn` under 10% (at most 10 GiB),
  `crit` under 2% (at most 2 GiB).

## Storage

SQLite in WAL mode, one store per agent (`events.db` in the data directory).

- **Single writer thread with group commit.** Each time it wakes, it takes every write request
  queued at that moment (up to 256) and commits them in one transaction, then answers each. There
  is no fixed delay: under load requests queue up and share commits, and a lone request commits
  at once. `synchronous=FULL`, so an acknowledged webhook survives power loss, not just a crash.
- **Atomic batches.** A write holds a raw payload, the events parsed from it, counters and the
  source's new checkpoint, committed together, so a source never records progress without its
  data.
- **Readers** open their own read-only connections and never wait for the writer.
- **Narrow `events` table** keyed by the event ID as text (UUIDv7 text sorts by time, and allows
  lookup by prefix), indexed on `(ts)`, `(host, ts)` and `(category, action, ts)`, with a unique
  `fingerprint`. The complete event is kept as JSON in a `data` column. Frequently filtered fields
  of that JSON are indexed virtual generated columns: `origin_ip`, `actor` and `target` (the name,
  else the ID), each indexed with `ts`.
- **Sequence numbers.** The writer gives each new event the next `seq`, in commit order. The last
  one handed out is kept in a `meta` table, so numbers are never reused even after retention
  deletes every event. `seq` is where a live stream resumes and the replication cursor.
- **Raw payloads**, redacted, in a separate zstd-compressed table, stored only when at least one of
  their events is new, so redeliveries don't keep copies.
- **Private files.** The database and its WAL files are `0600`, the data directory `0700` if the
  agent creates it.
- **Checkpoints** in their own table, one row per source.
- **Rollup tables**: counts per minute (`rollup_1m`) and per hour (`rollup_1h`) by host, source,
  category, action, outcome and severity, in UTC buckets by event time, updated in the same
  transaction as the events (only for new ones, so duplicates aren't counted). Sources can also
  add counts with no event behind them, e.g. Pangolin's allowed requests. Graphs read rollups,
  never raw events.
- **Full-text search**: a contentless FTS5 table with the `trigram` tokenizer, keyed by `seq`. It
  indexes the host, action, actor and target names and IDs, origin and every attribute value, and
  matches substrings case-insensitively (so parts of IPs and paths work). Every search term is
  quoted, so FTS5's query syntax is never interpreted; terms need at least 3 characters.
- **Metrics** in their own table with downsampling (M5).
- **One database file.** Monthly files combined with `ATTACH` were considered and rejected: SQLite
  attaches at most 10 databases while a hub keeps 13 months of events, a commit spanning attached
  databases isn't atomic in WAL mode (breaking atomic batches), and deduplication, ID lookup and
  search would all have to span files. Retention instead deletes in chunks, and
  `auto_vacuum = INCREMENTAL` returns the space. Revisit only if measured volumes demand it.
- **Schema versions** in `PRAGMA user_version`, migrated in place at startup in one transaction.
  Version 2 (M2) added `seq`, the generated columns, rollups and search, filled from the events
  already stored. An older agent refuses a newer database.

### Retention defaults

Overridable per host in Nix.

| Tier                       | hub       | edge                       |
| -------------------------- | --------- | -------------------------- |
| raw payloads               | 14 days   | 14 days                    |
| events                     | 1 year    | 90 days (hubs keep a copy) |
| metrics, raw samples       | 48 hours  | 48 hours                   |
| metrics, 5-minute averages | 30 days   | 30 days                    |
| metrics, hourly averages   | 1 year    | 1 year                     |
| rollups, per minute        | 14 days   | 14 days                    |
| rollups, per hour          | as events | as events                  |

The agent's retention job runs a minute after startup and then daily. It deletes events by event
time and raw payloads by receive time, a chunk of 2000 at a time through the writer so webhook
commits aren't held up, then runs `PRAGMA incremental_vacuum`. Minute rollups are kept for a
fixed 14 days, which is as far back as statistics with buckets under an hour can go.

**Size limit.** `retention.maxDatabaseMb` (default 4096 on a hub, 1024 on an edge) is checked every
10 minutes. Past it the oldest data is deleted until the database is 10% below: raw payloads first,
then events up to `info`, then any. Rollups stay. A `store.trimmed` event (`warn`) reports it.

Rejected alternatives: DuckDB (single writer, too heavy for a small VPS), fjall/redb (would need a
custom query layer), VictoriaLogs/Loki/ClickHouse (extra services and memory, breaks the single
binary).

## Query API

Defined once in `core` (`crates/core/src/api.rs`), served the same way by hubs (whole fleet) and
edges (local only). JSON over HTTPS with mTLS, Server-Sent Events for the stream. Every path is
under `/v1`. Errors are `{"error": "..."}` with a non-2xx status; a query the agent can't answer
(a bad filter value, cursor or search term) is a 400.

**Filters**, shared by events, stats and the stream: `since`, `until` (event time), `host`,
`source`, `category`, `action`, `outcome`, `severity` (at or above), `ip` (origin), `actor` and
`target` (name, else ID). Stats can't use the last three, since rollups don't keep them.

| Endpoint                                  | Purpose                                                                                                 | Since  |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------- | ------ |
| `GET /v1/health`                          | host name and agent version                                                                             | M1     |
| `GET /v1/events?<filters>&q&cursor&limit` | `{events, next_cursor, head_seq}`: newest first, at most 1000; `q` is full-text search                  | M1, M2 |
| `GET /v1/events/{id}`                     | full detail plus raw payload; a unique ID prefix of at least 4 characters works (404 none, 409 several) | M1     |
| `GET /v1/stats?<filters>&group_by&bucket` | graph data from the rollups                                                                             | M2     |
| `GET /v1/metrics/{series}?range`          | resolution picked automatically from the range                                                          | M5     |
| `GET /v1/checks`                          | current state of every check, per host                                                                  | M2     |
| `GET /v1/manifest`                        | checks each host runs                                                                                   | M2     |
| `GET /v1/stream?<filters>&after`          | live tail as Server-Sent Events                                                                         | M2     |

- **Paging** is by keyset: `next_cursor` is the last event's `<ts in ms>_<id>`, and clients treat
  it as opaque. It's absent on the last page. Pages only go back in time.
- **Stats** answer `{start, bucket, buckets, group_by, series, total}`. `group_by` is a
  comma-separated list of host, source, category, action, outcome and severity. Each series is
  dense (one count per bucket from `start`), largest first; past 20, the rest are summed into one
  `other` series. `since` defaults to 24 hours ago, `until` to now. `bucket` is 1m, 5m, 15m, 1h,
  6h or 1d, picked from the range when left out (aiming for at most 200 buckets). Buckets are UTC,
  and `start` is `since` rounded down to the bucket. Buckets under an hour read the minute
  rollups, so they reach back 14 days; at most 5000 buckets per query.
- **The stream** sends one `event` message per event, with the event's `seq` as its `id` and the
  event JSON as `data`, plus a keepalive comment every 30 seconds. With `after`, stored events
  after that `seq` are replayed first; without it, only new ones are sent. `head_seq` in an events
  page is the matching starting point: list, then stream with `after=head_seq`. A client that
  reconnects with the last `seq` it got misses nothing, and a stream that falls behind the live
  feed catches up from the store. `q` isn't available on the stream.
- **Why SSE rather than WebSocket**: the tail flows one way only, and SSE is plain HTTP on the same
  hyper stack as every other request, working the same over the Unix socket and mTLS. Anything a
  client sends back (e.g. acknowledgements) can be a normal request.

The API is served only on the local Unix socket (mode 0660, so the socket's group decides who may
query). Remote access over mTLS comes in M3.

The config and wire schemas are versioned. Clients render unknown check kinds as a generic status
row.

All clients use the **`oversight-client`** Rust crate (connection, mTLS, failover, queries,
stream). The CLI links it directly, the Flutter app through `flutter_rust_bridge` and the Android
background service through UniFFI, so behavior and security-critical code exist exactly once.

## Command line client

One `oversight` binary runs both the agent and the client.

```
oversight agent --config <file>                       # the daemon, run by systemd (role is in the config)
oversight status                                      # overview: checks, last day by severity, recent warnings
oversight events --since 24h --host vps-a --category auth --severity warn
oversight events --ip 192.0.2.7 -q wp-login           # more filters and full-text search
oversight events --page <cursor>                      # the next page, as printed after a full one
oversight events -f --category security               # live tail, reconnecting after agent restarts
oversight show <event-id>                             # drill-in, including raw payload
oversight stats --by action --bucket 1h --since 7d    # tables, sparklines on a terminal
oversight checks [--failing]
oversight pair                                        # create a client key / pairing code
oversight config validate <file>                      # used by the Nix build
```

- **Target**: with no target, the CLI talks to the local agent over a Unix socket whose group
  controls access. That still works with the network down. `--hub <name>` goes remote over mTLS
  with a user key from `~/.config/oversight/client.toml`.
- **Output**: human-readable tables by default, `--json` on every query command (NDJSON for event
  lists and the live tail) for scripting. Events carry text chosen by attackers, so control and
  invisible formatting characters are always escaped, in text and JSON (except `show --raw` into a
  file or pipe). Formatting is
  separate from `oversight-client`, so a terminal dashboard can be added later on the same client.
- **v1 is plain output.** A `tui` dashboard is deferred.

## Alert delivery

**Decision: clients hold their own connection to the hubs. No ntfy, UnifiedPush or Firebase.**

- **Android**: a native Kotlin foreground service holds one mTLS stream to one hub at a time, failing
  over to the other. It calls the Rust client through UniFFI and only shows notifications itself.
  It needs a permanent, low-importance notification and an exemption from battery optimization.
- **Linux desktop**: the app runs as a systemd user service holding the same stream and shows
  notifications through the desktop's notification service. `oversight events -f` is the same in a
  terminal.
- **Battery**: one idle connection with a keepalive every ~4-5 minutes (adjustable), reconnect with
  backoff and jitter, and only events above a severity threshold go out live. The rest sync when
  the app is opened.
- **Losing the connection is itself a signal**: a client that loses both hubs (while it is online
  itself) raises a local alert.

Considered and rejected:
- **UnifiedPush via ntfy.sh**: keeps alerts flowing when both hubs are down and is simpler on
  Android, but adds a third-party relay and a distributor app.
- **Firebase Cloud Messaging**: most battery efficient, but requires Google.

## Maintenance windows

**Decision: known downtime is declared in the config and applied when events are read, never when
they are collected.** Everything is recorded as it happens; a window only changes what asks for
attention. Example: a nightly backup that stops a service, which Pangolin then reports unhealthy.

```json
"maintenance": [
  { "id": "media-backup", "start": "01:00", "durationMins": 30,
    "match": { "host": "vps-a", "targets": ["*media*"] } }
]
```

- **Recurring windows**: a start time and length, daily or on the given `days`, in the local time of
  the agent applying them. `match` narrows by host, source and target name (globs); a check matches
  through the entity it watches.
- **Collection is untouched**: sources, storage, checkpoints and check states ignore windows.
- **Applied when read**: query results mark a matching event with the window's `maintenance` ID,
  computed rather than stored, so a window added later also marks the past nights it covers. A
  check keeps its true status and carries the ID while it is not `ok` inside a window.
- **Ignored where attention goes**: `oversight status` leaves marked events out of its warn and crit
  list and counts them separately, `oversight events` can hide them, and notifications skip them.
- **The window's end is the guard**: a check still not `ok` when its window ends is no longer
  covered and alerts as usual, so a stuck backup isn't hidden. Pick a length with some margin.
- **Finding candidates**: a repeated downtime shows as the same time every day in
  `oversight events --action resource.unhealthy --since 7d`.

## Security

### Transport
- **mTLS on every connection**: client to hub, edge to hub, hub to hub. Both sides pin keys. TLS 1.3
  only.
- **rustls with the `ring` provider**, chosen over `aws-lc-rs` for its lighter build. No OpenSSL.
- **Port 9873/tcp** by default, configurable. The NixOS module opens it in the firewall only with
  `openFirewall = true`.
- **Bounded before authentication**: every network listener limits connections, header and total
  time, and reads nothing it doesn't need before it knows who is asking (as the webhook does since
  0.4.0).
- **Access is recorded**: remote connections and rejected keys become events, with rejections
  summarized so they can't flood the store. Removing a key also closes its open streams.

### Privileges
- **The agent runs as its own user with no capabilities**, in a read-only system, and writes only its
  own state. Secrets reach it as systemd credentials.
- **Anything needing more is a separate helper** with no network access, a fixed set of questions and
  a socket only the agent may use, e.g. `oversight pangolin-db`: a dynamic user that may read any
  file, in an otherwise empty root with only that database's directory, read-only. Future sources
  that need privileges follow the same pattern.
- `nix/test.nix` checks this in a VM, from inside each service's own view of the system.

### Redaction
Received data is redacted before anything is stored, indexed or logged:
- Fields named like a credential (password, token, secret, cookie, authorization, API key, ...) lose
  their value.
- Of request headers only a list of harmless ones keep theirs.
- Query strings keep parameter names but lose values, also inside URLs, which lose user names,
  passwords and fragments as well.
- JSON inside strings is treated the same.

This works by name and shape, so a secret in an unexpected place, such as a URL path, is kept.
Payloads stored before 0.4.0 aren't rewritten; they expire within `rawDays`.

### No message-level encryption
Decided against encrypting events end to end. Hubs store normalized events readable, so graphs,
filters and search work across the whole fleet. Reasoning: a hub that also runs the reverse proxy
already terminates TLS for the services behind it, so a compromised hub already has far more than
Oversight's event metadata. Encryption would protect the least sensitive data on that host while
costing server-side queries and adding key management. Revisit if a hub ever runs somewhere less
trusted than the reverse proxy itself.

### Later hardening
- **Origin signatures** (soon after v1, since a security log should show tampering): an agent signs
  its events with its identity key, so clients can detect a
  compromised hub forging or altering them. The envelope reserves `sig` now; this requires a
  deterministic serialization.
- **Raw payloads stay on their origin**: edges replicate normalized events only, and drill-in to a
  raw payload is forwarded through the edge's existing outbound connection.

### Identity and trust
- **Every agent has its own Oversight identity key**, hubs and edges alike, passed through systemd
  `LoadCredential`. Edges reusing their SSH host key was decided against: a compromised agent could
  then impersonate the host over SSH.
- **Pinning**: self-signed certificates, with only the ed25519 public key compared. Nothing expires
  and no CA is needed.
- **A key is tied to the hosts it may report for.** A hub rejects events whose `host` isn't the
  sending edge's own, and takes events of other hosts only from a peer hub, so one compromised edge
  can't forge another's history.
- **Phones** generate their key on the device. It is stored encrypted under an Android Keystore
  wrapping key. Only the public key leaves the device.
- **CLI users** get a key from `oversight pair`, or from sops on Linux. A key file other users can
  read is refused.
- **Hubs authorize by a declared allowlist** of edge, peer and client public keys, like
  `authorized_keys`. Each host's build stays self-contained, with no cross-host evaluation.

## Declarative configuration

Everything except device enrollment is configured through NixOS modules.

- **Agents**: role, peers, hub addresses and keys, sources, thresholds, severities, live-delivery
  thresholds and retention. Fleet-wide defaults, overridable per host.
- **Checks generated from existing registrations**: modules that already register backups,
  containers and image versions with an alerts module feed the same registrations into the agent's
  config, so enabling a service adds its checks automatically.
- **Build-time validation**: the generated config is checked against the JSON schema derived from
  the Rust types, so a mismatch fails the build instead of the service.
- **Clients**: everything the app displays (hosts, names, layout, rules, quiet hours) comes from the
  hubs, which get it from Nix. The phone keeps only its key and the hubs' addresses and keys, loaded
  from a pairing QR code. The Linux desktop app and CLI config can be written entirely by Nix.
- **Runtime state Nix doesn't own**: enrolled-device sessions and user acknowledgements. Declared
  items are rewritten on each start; runtime-created ones are kept.

### Module split
- **This repository** provides `packages` and a generic `nixosModules.default` (role, keys, peers,
  a plain list of sources and checks) that anyone can use. Since M1: `services.oversight` in
  `nix/module.nix`, with `settings` as the agent's JSON config (validated with
  `oversight config validate` at build time), sandboxed unprivileged services and a socket group for
  the CLI. The module rewrites each `tokenFile` to a systemd credential and each `dbPath` to the
  database helper's socket.
- **A downstream NixOS configuration** adds a thin glue module mapping its own conventions (secret
  handling, alert registrations, build-time arguments) onto it.

## Platforms and distribution

|              | Linux                                 | Android                                                                    |
| ------------ | ------------------------------------- | -------------------------------------------------------------------------- |
| agent        | yes                                   | no                                                                         |
| CLI          | yes                                   | no                                                                         |
| app          | Flutter desktop, systemd user service | Flutter, Kotlin foreground service                                         |
| Rust targets | `x86_64-linux`                        | `aarch64-linux-android` (`armv7` optional) via `cargo-ndk`                 |
| distribution | Nix package                           | reproducible APK from the flake, GitHub releases, installed with Obtainium |

The APK signing keystore is kept out of the repository and backed up: losing it prevents updating
existing installs.

## Crate layout

| Crate     | Contents                                                           |
| --------- | ------------------------------------------------------------------ |
| `core`    | event, metric and check types; query and wire types; config schema |
| `store`   | SQLite schema and migrations, rollups, search, retention           |
| `sources` | one module per collector, each behind a feature flag               |
| `agent`   | event bus, sinks, replication, API server                          |
| `client`  | API client shared by the CLI and the apps                          |
| `cli`     | the `oversight` binary (agent and client subcommands)              |
| `app/`    | Flutter app (after v1)                                             |

Parsers get golden tests on recorded sample inputs. Samples **must be scrubbed** of real addresses,
domains and names before they are committed.

## Migration

1. **First**: the Pangolin integration (audit logs, status changes and client connections, read from
   Pangolin's database) moves into the agent.
2. **Later**: existing host checks (failed units, containers, backups, image updates, public IP,
   security digest) move from shell scripts into agent sources.
3. **Last**: the existing ntfy-based notifications are removed once the app has proven reliable.
   Until then they run in parallel, see [Interim alerting](#interim-alerting).

## v1 milestones

v1 is the hub and edge agents plus a Linux CLI that can query remote hubs. Each milestone leaves
something working and deployable.

### M0: Project setup
**Status: done** (v0.1.0).

- Cargo workspace (`core`, `store`, `sources`, `agent`, `client`, `cli`), flake dev shell, rustfmt,
  clippy, tests.
- `core`: event envelope (with reserved `sig`) and config types, JSON schema via `schemars`.
- `oversight config validate`.
- Policy for scrubbed test samples.

**Done when** the workspace builds in the dev shell and `config validate` accepts and rejects sample
configs correctly.

### M1: One agent with Pangolin data and a local CLI
**Status: built** (v0.2.0), tested locally against a synthetic Pangolin batch. Done once verified
on a staging VM or the Pangolin VPS (see M2.3) with real Pangolin deliveries.

- `Source` trait with checkpoints.
- Pangolin webhook source: event parsing, persist before acknowledging, read-only name lookups in
  Pangolin's database.
- Pangolin client-connect source: read-only SQLite poll of client online state.
- Store: WAL, batched single writer, narrow events table, compressed raw payloads.
- Local CLI over a Unix socket: `events` with basic filters, `show <id>`.
- Minimal Nix module to run the agent on a staging VM.

**Done when** a login through Pangolin on the staging VM appears in `oversight events` and `show`
displays its full detail.

### M2: Query API, statistics and live stream
**Status: built** (v0.3.0), tested locally with a synthetic week of events. Done once verified on
the staging VM or the Pangolin VPS (see M2.3) with a week of real Pangolin deliveries.

- Store schema version 2, migrated in place: sequence numbers, indexed generated columns, rollup
  tables, trigram full-text search, incremental auto-vacuum.
- Cursor paging, filters on outcome, origin IP, actor and target, full-text search.
- Pangolin's allowed requests counted in the rollups, once per row.
- `/stats`, `/checks`, `/manifest` and the `/stream` live tail (Server-Sent Events).
- Checks from the agent's own sources until check sources exist.
- CLI `status`, `stats`, `checks`, `events -f`, `events --page` and `-q`, `--json` everywhere.
- Retention job with the defaults above. One database file (monthly files rejected, see
  [Storage](#storage)).

**Done when** the CLI shows aggregated statistics for a week of Pangolin access and live-tails new
events.

### M2.1: Hardening
**Status: built** (v0.4.0), tested locally and in a NixOS VM. Done once verified on the staging VM
(or the Pangolin VPS, see M2.3), together with M2.

- The agent runs unprivileged; `oversight pangolin-db` helper for Pangolin's database.
- Redaction before storing; stored payloads hold only rows that became events.
- Control characters escaped in all CLI output.
- Webhook: token before body, connection limits and timeouts.
- Hourly cap on stored denied requests, database size limit, `store.size` and `disk.data` checks.
- Private database files; SQLite with the fix for RUSTSEC-2026-0459; `just audit`, `just vm-test`.

**Done when** the staging VM runs a week of real Pangolin deliveries on it.

### M2.3: Pangolin from its database, verified on the Pangolin VPS
**Status: built** (v0.5.0), tested locally and in a NixOS VM. Done once verified on the Pangolin
VPS.

Replaces the event streaming webhook with reads of Pangolin's database, adds status changes, then
runs on the Pangolin VPS itself, alongside the existing receiver (see
[Interim alerting](#interim-alerting)), before M3 starts.

- `pangolinLogs` source: the four audit-log tables read through the helper, positions per table,
  takes over a webhook checkpoint, mapped as in [Pangolin audit logs](#pangolin-audit-logs).
- `pangolinStatus` source: `statusHistory` read the same way, mapped as in
  [Pangolin status changes](#pangolin-status-changes).
- Checks per site, resource and health check, seeded from Pangolin's latest state at start, and in
  the manifest as they appear.
- `pangolin-db` helper: rows of a fixed set of tables after an ID, latest status per entity, names
  for sites and health checks.
- Target types `site` and `health_check`.
- `just run` polls a stand-in Pangolin database; `nix/test.nix` reads synthetic rows through the
  helper in the VM.
- On the VPS: `pangolinLogs`, `pangolinStatus` and `pangolinClients`, nothing to set up in Pangolin.
- Once verified, the `pangolinWebhook` source is removed with its listener, token and firewall rule.

**Done when**, on the Pangolin VPS:
- a login through Pangolin shows in `oversight events` within `intervalSecs`, with names;
- stopping a site's Newt shows `site.offline` within `intervalSecs` of Pangolin marking it offline,
  and the site `crit` in `oversight checks`; starting it again shows `site.online` and `ok`;
- a failing health check shows `health_check.unhealthy`;
- logins and status changes made while the agent is stopped appear once after it starts;
- the done-when checks of M1, M2 and M2.1 pass on the VPS too, which closes those milestones.

### M3: Remote access over mTLS
- rustls (`ring`) mTLS listener on port 9873 (TLS 1.3, limits before authentication), hub identity
  key from sops.
- Client key allowlist declared in Nix; every allowed key may read everything. `oversight pair`
  creates a key and prints the Nix line for it.
- Events for remote connections and rejected keys; removing a key closes its streams.
- `~/.config/oversight/client.toml`, writable by a Nix module. Readable key files are refused.
- `--hub <name>` on every command.

**Done when** `oversight --hub <staging> events` works from a workstation and an unknown key is
rejected.

### M4: Hub to hub
- Replication by origin and `seq` cursor, idempotent inserts, origin checked against the sending key.
- Peer heartbeat and "peer silent" events from the observer.
- Fingerprint deduplication.
- CLI fleet-wide queries from either hub, with failover.
- Deploy to both hubs.

**Done when** stopping one hub's agent produces a "silent" event on the other, and the CLI still
shows the stopped hub's history through the other.

### M5: Edge and metrics
- Edge role: outbound mTLS to both hubs with its own identity key, store-and-forward queue, edge key
  allowlist on the hubs naming the host each key may report for.
- Metrics: `sysinfo` probe on every agent, metrics table, downsampling, `/metrics` and a CLI
  command.
- Absence detection for edges on both hubs.

**Done when** the edge's metrics and heartbeat are visible from the CLI through either hub, cutting
the edge's network produces a "silent" event, and its queued events arrive once it reconnects.

## After v1
- Android app (Kotlin foreground service + UniFFI) and Linux desktop app.
- Alert delivery to devices.
- Maintenance windows (see [Maintenance windows](#maintenance-windows)).
- Journal source, starting with sshd (the first source after v1, see [SSH](#ssh)).
- Remaining sources: D-Bus, `cscli`/CrowdSec API, file tail, backups, containers.
- Origin signatures, raw-payload drill-in through the edge.
- Terminal dashboard (`oversight tui`).
- Cross-checking edge absence against the tunnel's own state (the `site.<id>` checks from M2.3).
- Pangolin's SSH and AI session logs, read from Pangolin's database like the audit logs.

### SSH
**Decision: sshd is covered by the journal source, as the first source after v1.** Until then the
existing daily digest keeps counting SSH rejects (see [Interim alerting](#interim-alerting)).
- **Logins are events.** `Accepted publickey …` becomes an `auth`/`login` success with the user,
  origin and the key's type and SHA256 fingerprint in `attrs`. An optional per-host allowlist of
  fingerprints in the config makes a login with any other key `crit`.
- **Rejections are events.** An existing user refused by `AllowGroups`, `DenyUsers` or
  `PermitRootLogin` (`User … not allowed because …`) is a failure at `notice`; `Invalid user` a
  failure at `info`.
- **Scanner noise is counted, not stored.** Penalties, kex and MAC negotiation failures,
  `[preauth]` closes and timeouts become hourly counters, since anyone can trigger them.
- **No sshd silence check.** A quiet sshd is normal on a key-only port. Broken logging shows
  instead as the journal source's `source.<id>` check failing, or as the journal as a whole getting
  no new entries.
- **sshd down** comes from the D-Bus source's per-unit checks, not from the journal.
- **The agent doesn't read the journal itself.** Membership of `systemd-journal` would give it
  every log on the host, so a confined helper passes it only the lines of the units it watches,
  like the `pangolin-db` helper for Pangolin's database.

## Interim alerting

**Decision: the existing notifications keep running in parallel with Oversight for a period of
time.** v1 has no device delivery, and even once the app exists, the old path stays until the new
one has proven reliable. Oversight contains no ntfy code.

- **Pangolin events reach both**: the existing receiver keeps its event streaming destination, and
  the agent reads Pangolin's database (see [Pangolin's database](#pangolins-database)). Neither
  affects the other.
- **Existing host checks** are untouched until their own migration step.
- **Cut-over** happens per source once the app has delivered reliably for a while, by removing the
  old receiver or check from the NixOS configuration.

## Open questions
- **Parallel-run period**: how long, and what counts as "proven reliable" (e.g. no missed or late
  alerts compared with the old path).
- **Disk budget** for the retention defaults, once real event volumes are known.

## Privacy

This is a public repository. Never commit:
- real IP addresses, domains, hostnames, usernames or email addresses
- local filesystem paths from a developer's machine
- unscrubbed log, webhook or command output samples
- keys, tokens or any other secret

Use placeholders instead: `example.com` and its subdomains, `192.168.x.x` / `10.x.x.x` or the
documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and generic hostnames
like `vps-a`, `vps-b` and `homelab`. Real values belong in the deploying NixOS configuration's
encrypted secrets and arguments, not here.

Notifications, once alert delivery exists, carry counts, host names and key fingerprints, never IP
addresses or usernames: those stay in the events, on the user's own hosts.
