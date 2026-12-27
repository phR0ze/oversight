-- Synthetic audit-log rows for the stand-in database (see pangolin-schema.sql), one or two of each
-- kind, and a dashboard sign-in, timestamped now. Not a recording: values are placeholders.
INSERT INTO accessAuditLog (timestamp, orgId, actorType, actor, actorId, resourceId, ip, location, type, action,
    userAgent)
VALUES (strftime('%s', 'now'), 'org-1', 'user', 'alice', 'u1x9k2p8q7', 7, '198.51.100.7', 'US', 'login', 1,
        'Mozilla/5.0 (X11; Linux x86_64)'),
       (strftime('%s', 'now'), 'org-1', NULL, NULL, NULL, 7, '203.0.113.9', 'DE', 'pincode', 0, 'curl/8.0');
INSERT INTO connectionAuditLog (sessionId, siteResourceId, orgId, siteId, clientId, clientEndpoint, userId,
    sourceAddr, destAddr, protocol, startedAt, bytesTx, bytesRx)
VALUES ('s-' || hex(randomblob(2)), 3, 'org-1', 2, 11, '203.0.113.20:51820', 'u1x9k2p8q7', '100.64.0.2:40001',
        '192.168.1.10:445', 'tcp', strftime('%s', 'now'), 0, 0);
INSERT INTO actionAuditLog (timestamp, orgId, actorType, actor, actorId, action, metadata)
VALUES (strftime('%s', 'now'), 'org-1', 'user', 'alice', 'u1x9k2p8q7', 'createResource', '{"resourceId":7}');
INSERT INTO requestAuditLog (timestamp, orgId, action, reason, resourceId, ip, location, userAgent,
    originalRequestURL, scheme, host, path, method, tls)
VALUES (strftime('%s', 'now'), 'org-1', 0, 201, 7, '192.0.2.44', 'NL', 'scanner/1.0',
        'https://cloud.example.com/wp-login.php', 'https', 'cloud.example.com', '/wp-login.php', 'GET', 1),
       (strftime('%s', 'now'), 'org-1', 1, 100, 7, '198.51.100.7', 'US', 'Mozilla/5.0 (X11; Linux x86_64)',
        'https://cloud.example.com/index.php', 'https', 'cloud.example.com', '/index.php', 'GET', 1);
INSERT INTO session (id, userId, expiresAt, issuedAt, deviceAuthUsed, ip, userAgent, countryCode, asn)
VALUES ('fake-session-' || hex(randomblob(4)), 'u1x9k2p8q7', (unixepoch('now') + 2592000) * 1000,
        CAST(unixepoch('subsec') * 1000 AS INTEGER), 0, '198.51.100.7', 'Mozilla/5.0 (X11; Linux x86_64)', 'US',
        64496);
