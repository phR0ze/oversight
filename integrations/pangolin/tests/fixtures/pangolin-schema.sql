-- A stand-in for Pangolin's SQLite database with just the tables and columns oversight reads, and a
-- few named entities. Column names are SQLite's (`PRAGMA table_info`), not Pangolin's Drizzle field
-- names: its `user` table keys on `id`, which Drizzle calls `userId`. Values are placeholders.
CREATE TABLE IF NOT EXISTS resources (resourceId INTEGER PRIMARY KEY, name TEXT, fullDomain TEXT);
CREATE TABLE IF NOT EXISTS siteResources (siteResourceId INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS "user" (id TEXT PRIMARY KEY, username TEXT, passwordHash TEXT);
CREATE TABLE IF NOT EXISTS clients (clientId INTEGER PRIMARY KEY, name TEXT, userId TEXT, online INTEGER);
CREATE TABLE IF NOT EXISTS sites (siteId INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS targetHealthCheck (targetHealthCheckId INTEGER PRIMARY KEY, name TEXT,
    hcEnabled INTEGER);
CREATE TABLE IF NOT EXISTS requestAuditLog (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER,
    orgId TEXT, action INTEGER, reason INTEGER, actorType TEXT, actor TEXT, actorId TEXT, resourceId INTEGER,
    siteResourceId INTEGER, ip TEXT, location TEXT, userAgent TEXT, metadata TEXT, headers TEXT, query TEXT,
    originalRequestURL TEXT, scheme TEXT, host TEXT, path TEXT, method TEXT, tls INTEGER);
CREATE TABLE IF NOT EXISTS accessAuditLog (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER,
    orgId TEXT, actorType TEXT, actor TEXT, actorId TEXT, resourceId INTEGER, siteResourceId INTEGER, ip TEXT,
    location TEXT, type TEXT, action INTEGER, userAgent TEXT, metadata TEXT);
CREATE TABLE IF NOT EXISTS actionAuditLog (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER,
    orgId TEXT, actorType TEXT, actor TEXT, actorId TEXT, action TEXT, metadata TEXT);
CREATE TABLE IF NOT EXISTS connectionAuditLog (id INTEGER PRIMARY KEY AUTOINCREMENT, sessionId TEXT,
    siteResourceId INTEGER, orgId TEXT, siteId INTEGER, clientId INTEGER, clientEndpoint TEXT, userId TEXT,
    sourceAddr TEXT, destAddr TEXT, protocol TEXT, startedAt INTEGER, endedAt INTEGER, bytesTx INTEGER,
    bytesRx INTEGER);
CREATE TABLE IF NOT EXISTS orgs (orgId TEXT PRIMARY KEY, name TEXT, settingsLogRetentionDaysRequest INTEGER,
    settingsLogRetentionDaysAccess INTEGER, settingsLogRetentionDaysAction INTEGER, sshCaPrivateKey TEXT);
CREATE TABLE IF NOT EXISTS statusHistory (id INTEGER PRIMARY KEY AUTOINCREMENT, entityType TEXT,
    entityId INTEGER, orgId TEXT, status TEXT, timestamp INTEGER);
-- `id` is the hash of the session's token in Pangolin; here only obviously fake placeholders
CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY, userId TEXT NOT NULL, expiresAt INTEGER NOT NULL,
    issuedAt INTEGER, deviceAuthUsed INTEGER DEFAULT false NOT NULL, ip TEXT, userAgent TEXT, countryCode TEXT,
    asn INTEGER);
INSERT OR IGNORE INTO orgs VALUES ('org-1', 'Example', 7, 7, 7, 'not-a-key');
INSERT OR IGNORE INTO resources VALUES (7, 'Cloud', 'cloud.example.com');
INSERT OR IGNORE INTO siteResources VALUES (3, 'NAS share');
INSERT OR IGNORE INTO "user" VALUES ('u1x9k2p8q7', 'alice', 'not-a-hash');
INSERT OR IGNORE INTO clients VALUES (11, 'alice-laptop', 'u1x9k2p8q7', 0);
INSERT OR IGNORE INTO clients VALUES (12, 'backup-runner', NULL, 0);
INSERT OR IGNORE INTO sites VALUES (42, 'homelab');
INSERT OR IGNORE INTO targetHealthCheck VALUES (5, 'nas-web', 1);
INSERT OR IGNORE INTO targetHealthCheck VALUES (6, 'old-web', 0);
