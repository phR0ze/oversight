# Pangolin integration

Watches a [Pangolin](https://github.com/fosrl/pangolin) server from its own SQLite database: the
audit logs, site, resource and health check status changes, client connections, and sign-ins to
Pangolin itself. One of oversight's integrations, see
[Integrations](../../docs/design.md#integrations).

| Source type        | What it reads                                            |
| ------------------ | -------------------------------------------------------- |
| `pangolinLogs`     | the four audit-log tables, see [Audit logs](#audit-logs) |
| `pangolinStatus`   | `statusHistory`, see [Status changes](#status-changes)   |
| `pangolinClients`  | the `online` flag of `clients`                           |
| `pangolinSessions` | `session`, see [Sign-ins](#sign-ins)                     |

- **Settings**: `src/config.rs`, or `oversight config schema`.
- **Helper**: `oversight helper pangolin-db`, see [Pangolin's database](#pangolins-database).
- **NixOS**: `nix/module.nix`, imported by the main module. Sources name the database with
  `dbPath`; the agent gets the helper's socket instead.
- **Test fixtures**: `tests/fixtures/`, a stand-in schema and scrubbed sample rows, also used by
  `just run` and the VM test.

## Checks

- `source.<id>` of every Pangolin source: `warn` while any of its reads of the database fails, with
  the error in `detail`, and `ok` again once they all work. A database that doesn't exist yet counts
  as a failure after 5 minutes, since Pangolin may start after the agent.
- `site.<id>`, `resource.<id>`, `health_check.<id>` (kinds `site`, `resource`, `health_check`),
  from a `pangolinStatus` source, with the entity's name in `detail`: `ok` online or healthy, `warn`
  degraded, `crit` offline or unhealthy, `unknown` otherwise. Seeded from Pangolin at start, with
  `since` the time it got that status; one deleted in Pangolin stays until the agent restarts. A health check that is turned off gets none.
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
is the raw row), it needs Pangolin's SQLite backend (a Postgres install isn't supported),
and the helper below reads more than names.

Every Pangolin source reaches the database the same way. **The agent doesn't open it itself**
(`dbSocket`): it also holds password hashes and sessions, and writing to it decides who may log in.
`oversight helper pangolin-db`, a separate process without network access, answers fixed questions
over a Unix socket only the agent may use: names for given IDs, the clients online now, the rows of
one of the four audit-log tables or `statusHistory` after a given row ID (at most 500) and the
newest ID given out, the latest status of each site, resource and health check and since when it
has had it, each organization's log retention, and the
sessions issued since a given time (at most 500, without their ID or expiry, see
[Sign-ins](#sign-ins)). Table names come from a fixed list, never from the request. The database
is in WAL mode, but SQLite can read it without write access as long as Pangolin has it open, since
the `-shm` and `-wal` files then exist. While Pangolin is stopped, reads fail and are retried.
`dbPath`, where the agent opens the file itself, remains for setups without the helper.

Row IDs are SQLite auto-increment keys assigned in commit order (SQLite has one writer), so a row
never appears behind a position already read. The newest ID comes from `sqlite_sequence`, which
remembers it after Pangolin's retention deleted the row, so it only goes back when the database was
replaced.

## Audit logs

The `pangolinLogs` source reads Pangolin's four audit-log tables, `accessAuditLog`,
`actionAuditLog`, `connectionAuditLog` and `requestAuditLog`, as rows of the log types `access`,
`action`, `connection` and `request`, the names event streaming uses.

- **Poll** every `intervalSecs` (default 10), each table in turn, 250 rows at a time until it has
  caught up. Each batch's events and the table's new position commit together.
- **Positions.** The last row ID read from each table is the checkpoint. The first run starts every
  table at its newest row: history isn't imported. A table whose IDs went backwards (Pangolin's
  database replaced) restarts at its newest row, with a warning. One that retention emptied goes on
  from its position.
- **Fingerprints** are `<host>/<source id>/<org>/<log type>/<row id>`, the same the removed
  webhook source used, so rows it stored aren't stored again.
- **Cap denied requests.** At most `maxDeniedPerHour` (default 1000) are stored as events per hour
  of row time. The rest are only counted, and a `request.flood` event (category `security`,
  severity `warn`) marks the hour.
- **Store only what became events.** The stored payload holds a batch's redacted rows without
  allowed requests and those over the cap.
- **Names** of users, clients and resources come from the same database; without them events carry
  IDs only.
- **Session IDs.** `metadata.resourceSessionId`, on access through an access token, is the SHA-256 of
  a login session's token (read from the upstream source at `1.28.3`) and is redacted, as are
  `userSessionId` and `requestSessionId`. `connectionAuditLog.sessionId` is kept: Newt makes it up
  to name one connection through its tunnel, and Pangolin only stores it.

How rows map to events (implemented in `src/audit.rs`):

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

## Event streaming (removed)

Until v0.10.0 a `pangolinWebhook` source received Pangolin's event streaming (Enterprise Edition).
`pangolinLogs` replaced it, reading the same rows from the database, and it was removed once that
was verified on a real Pangolin (M2.3). Pangolin's delivery, as read from the upstream source at tag
`1.26.0` (under Pangolin's commercial license, read to understand the behavior only, none of it
copied), was why: batches every 30 seconds, resent after a failure with back-off up to 30 minutes,
and a backlog older than 24 hours discarded, so a long outage lost events. Hosts that ran it can
drop its listener, token and firewall rule. Only v0.5.0 to v0.9.0 take over the webhook's position:
run `pangolinLogs` under the same source ID on one of those first, as later versions ignore that
checkpoint and start at the newest row.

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
  restart at `unknown`. Their `since` is the time of the first of its latest rows that all repeat
  that status, so neither a repeat nor a restart moves it. A health check that is turned off gets none, and loses the one it had; its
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

## Sign-ins

Pangolin writes no audit row when someone signs in to Pangolin itself, from the dashboard or from a
client: `accessAuditLog` only has logins to resources through Pangolin's auth page. Each sign-in
does create a row in its `session` table: on a real `1.28.3` host, a browser sign-in made a
`session` row with `deviceAuthUsed` 0 and no `accessAuditLog` row. Its behavior, as read from the
upstream source at tag `1.28.3` (under Pangolin's commercial license, read to understand the
behavior only, none of it copied), unchanged in `1.29.0-rc.0`:

- **Created** by every way of signing in: password (after any two-factor code), signup, security
  key, OIDC callback, a device's code exchange, and the integration API's `createUserSession` (an
  API key minting a session for a user, with no IP or user agent). `issuedAt` (Unix milliseconds)
  comes from Pangolin's clock just before the insert; `ip`, `userAgent` (cut to 1024 characters),
  `countryCode` and `asn` from the request. The row's `id` is the SHA-256 of the session's token.
- **Refreshed** by moving `expiresAt` only, once half the session's length has passed. `issuedAt`
  never changes, so a session is reported once.
- **Deleted** at logout, when a user's sessions are revoked, when an expired session is presented,
  and by Pangolin's periodic cleanup of expired rows. A session deleted within one poll of being
  created isn't seen, e.g. a device's session that Pangolin revokes at once because the IdP sign-in
  that approved it no longer holds.
- **`issuedAt` is NULL** for sessions from before `1.12`, which added the column. They're skipped.
- **The device-code flow makes two sessions.** A client (the CLI, desktop or mobile app) asks for a
  code. The user signs in to the dashboard in a browser, an ordinary session, and enters the code.
  Pangolin accepts it only from a session at most 5 minutes old that hasn't approved a device
  before, and then sets that browser session's `deviceAuthUsed` to 1. The client, polling, gets a
  new session of its own, created like any other: `deviceAuthUsed` 0, the client's IP and user
  agent. So `deviceAuthUsed` means "this browser session approved a device", it changes after the
  row is written, and nothing in a row marks a device's own session.

**Decision: report each new session as `login`, and a browser session approving a device as
`device.approve`.** A `device` / `web` label from `deviceAuthUsed` was rejected: the flag is on the
other session, and set after a 10-second poll has usually read the row. The user agent tells a
client from a browser in practice.

Source behavior (`pangolinSessions`):
- **Poll** every `intervalSecs` (default 10) for the sessions issued in the 5 minutes before the
  newest one seen, through the helper, 500 at a time. Reading the window again catches a browser
  session approving a device after it was first read, and sessions committed out of `issuedAt`
  order.
- **Checkpoint**: the newest `issuedAt`, and each session in the window with whether it had
  approved a device. Events and the checkpoint commit together. The first run records the window
  without events, so history isn't imported.
- **Fingerprint** `<host>/<source id>/session/<userId>/<issuedAt>/<ip>`, with `/approve` appended
  for `device.approve`. The session's ID is never read, so two sessions of one user from one IP in
  the same millisecond are one event.
- **Checks**: `source.<id>` only.

| action           | when                                                          | category | outcome | severity | time                   |
| ---------------- | ------------------------------------------------------------- | -------- | ------- | -------- | ---------------------- |
| `login`          | a session not seen before                                     | `auth`   | success | `notice` | `issuedAt`             |
| `device.approve` | a session's `deviceAuthUsed` turns 1, or is 1 when first seen | `auth`   | success | `notice` | when the agent noticed |

Both carry the user as actor (named from `user`), the session's `ip`, `countryCode` and `asn` as
origin, and its `userAgent`, redacted like every row, as `attrs.user_agent`. `device.approve` adds
`attrs.session_issued_at`. A CLI sign-in thus shows as a `login` from the browser, a
`device.approve` from the same browser within 5 minutes, and a `login` from the client, followed by
its `client.connect` from `pangolinClients`.

## Not covered yet (proposals)

Other Pangolin state worth watching, not built. Where Pangolin keeps it is as of `1.28.3`. The last
column says whether the `pangolin-db` helper could answer it as one more fixed question without
passing on secrets.

| What                                                                                      | Where Pangolin keeps it                                                                                                                                                                                                                                                                                                                                                                                          | Helper                                                                                                                                                                                                                                                                                |
| ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Admin changes: users invited or removed, roles, API keys, IdPs, sites and clients created | `actionAuditLog`, already read by `pangolinLogs`. Written only by the Enterprise Edition (a no-op otherwise), only for actions within an organization, and only while it keeps action logs: `pangolin_logging.<org>` warns when it doesn't, the likely reason the table is empty on the host                                                                                                                     | already read: turn the setting on                                                                                                                                                                                                                                                     |
| Failed dashboard sign-ins                                                                 | not in the database: Pangolin's own log, with `log_failed_attempts` on (off by default). Failed resource logins are in `accessAuditLog`                                                                                                                                                                                                                                                                          | no: needs a journal or container-log source                                                                                                                                                                                                                                           |
| Devices waiting to sign in                                                                | `deviceWebAuthCodes`: device and application name, IP, city, creation, expiry, approving user. Deleted when the device fetches its session, seconds after approval                                                                                                                                                                                                                                               | yes, never `code`; a 10-second poll misses most                                                                                                                                                                                                                                       |
| Clients and devices enrolled                                                              | `olms` (`dateCreated`, name, agent and version, user) and `clients` (no creation time; new IDs)                                                                                                                                                                                                                                                                                                                  | yes, never `secretHash` or `pubKey`                                                                                                                                                                                                                                                   |
| Users created, made server admin, two-factor turned off, password changed                 | `user`: `dateCreated`, `serverAdmin`, `twoFactorEnabled`, `lastPasswordChange`                                                                                                                                                                                                                                                                                                                                   | yes, as a snapshot to diff; never `passwordHash` or `twoFactorSecret`                                                                                                                                                                                                                 |
| Organization owners and roles                                                             | `userOrgs` (`isOwner`), `userOrgRoles`, `roles`                                                                                                                                                                                                                                                                                                                                                                  | yes, as a snapshot to diff                                                                                                                                                                                                                                                            |
| API keys created, root keys especially                                                    | `apiKeys`: `name`, `dateCreated`, `isRoot`, `lastChars`                                                                                                                                                                                                                                                                                                                                                          | yes, never `apiKeyHash`                                                                                                                                                                                                                                                               |
| Security keys registered                                                                  | `webauthnCredentials`: `name`, `dateCreated`, `lastUsed`                                                                                                                                                                                                                                                                                                                                                         | yes, never `publicKey`                                                                                                                                                                                                                                                                |
| Sign-ins to resources, as sessions                                                        | `resourceSessions`: `resourceId`, `issuedAt`, `ip`, `userAgent`, `countryCode`, `asn`, and which method made it (`userSessionId`, `passwordId`, `pincodeId`, `whitelistId`, `accessTokenId` or their `policy*` forms). Not built: each one is also an `accessAuditLog` row, already read, whenever the organization keeps access logs, and an access token sent without a cookie makes a new session per request | yes: method as `user`, `password`, `pincode`, `email` or `token`, user joined through `session`, only rows with `isRequestToken` 0; never `id`, `userSessionId` or `requestSessionId`. Worth it only for organizations that keep no access log, with access tokens left out or capped |
| SSO access to a resource revoked (Enterprise Edition)                                     | `resourceSessionReauth`: `userSessionId`, `resourceId`, `revokedAt`, written when an admin revokes a dashboard session's access to a resource, deleted with that session                                                                                                                                                                                                                                         | yes: resource, `revokedAt` and the user joined through `session`, never `userSessionId`                                                                                                                                                                                               |
| Client approvals (Enterprise Edition)                                                     | `approvals`: auto-increment ID, `timestamp`, `decision`, client, user, `ip`                                                                                                                                                                                                                                                                                                                                      | yes, by row ID like the audit logs                                                                                                                                                                                                                                                    |
| Site provisioning keys (Enterprise Edition)                                               | `siteProvisioningKeys`: `name`, `dateCreated`, `lastUsed`, `numUsed`, `validUntil`                                                                                                                                                                                                                                                                                                                               | yes, never the hash                                                                                                                                                                                                                                                                   |
