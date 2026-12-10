# Pangolin integration

Watches a [Pangolin](https://github.com/fosrl/pangolin) server from its own SQLite database: the
audit logs, site, resource and health check status changes, and client connections. One of
oversight's integrations, see [Integrations](../../docs/design.md#integrations).

| Source type       | What it reads                                                                   |
| ----------------- | ------------------------------------------------------------------------------- |
| `pangolinLogs`    | the four audit-log tables, see [Audit logs](#audit-logs)                        |
| `pangolinStatus`  | `statusHistory`, see [Status changes](#status-changes)                          |
| `pangolinClients` | the `online` flag of `clients`                                                  |
| `pangolinWebhook` | event streaming, superseded, see [Event streaming](#event-streaming-superseded) |

- **Settings**: `src/config.rs`, or `oversight config schema`.
- **Helper**: `oversight helper pangolin-db`, see [Pangolin's database](#pangolins-database).
- **NixOS**: `nix/module.nix`, imported by the main module. Sources name the database with
  `dbPath`; the agent gets the helper's socket instead.
- **Test fixtures**: `tests/fixtures/`, a stand-in schema and scrubbed sample rows, also used by
  `just run` and the VM test.

## Checks

- `stream.<id>` (kind `stream`), for a `pangolinWebhook` with `detectGaps`: `warn` for 24 hours
  after a `stream.gap` event, `ok` otherwise.
- `site.<id>`, `resource.<id>`, `health_check.<id>` (kinds `site`, `resource`, `health_check`),
  from a `pangolinStatus` source, with the entity's name in `detail`: `ok` online or healthy, `warn`
  degraded, `crit` offline or unhealthy, `unknown` otherwise. Seeded from Pangolin at start; one
  deleted in Pangolin stays until the agent restarts. A health check that is turned off gets none.
- `pangolin_logging.<org>` (kind `pangolin_logging`), from a `pangolinLogs` source: `warn` while
  the organization keeps any of the four audit logs read for 0 days, naming them; `ok` otherwise.
  Dropped when the organization is deleted.

## Pangolin's database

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
`oversight helper pangolin-db`, a separate process without network access, answers fixed questions
over a Unix socket only the agent may use: names for given IDs, the clients online now, the rows of
one of the four audit-log tables or `statusHistory` after a given row ID (at most 500), and the
latest status of each site, resource and health check. Table names come from a fixed list, never
from the request. The database is in WAL mode, but SQLite can read it without write access as long
as Pangolin has it open, since the `-shm` and `-wal` files then exist. While Pangolin is stopped,
reads fail and are retried. `dbPath`, where the agent opens the file itself, remains for setups
without the helper.

Row IDs are SQLite auto-increment keys assigned in commit order (SQLite has one writer), so a row
never appears behind a position already read.

## Audit logs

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

How rows map to events (implemented in `src/audit.rs`, shared with the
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
[After v1](../../docs/design.md#after-v1)).

The client-connect source (`pangolinClients`) polls the `online` flag of Pangolin's `clients` table
(Pangolin records no event for it) and emits `client.connect` (`notice`) and `client.disconnect`
(`info`). The set of online clients is its checkpoint; the first run records it without emitting
events.

## Event streaming (superseded)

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

## Status changes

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
- **Checks**, one per entity seen (see [Checks and manifest](../../docs/design.md#checks-and-
  manifest)), seeded at start from each entity's latest row, so unlike the other checks they don't
  restart at `unknown`. A health check that is turned off gets none, and loses the one it had; its
  rows still make events.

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
