-- SPDX-License-Identifier: AGPL-3.0-only
-- Browser sign-ins live here so a restart no longer signs everyone out. Only a
-- SHA-256 of the cookie token is kept: the table alone cannot sign anyone in.
CREATE TABLE admin_sessions (
    id TEXT PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE,
    csrf TEXT NOT NULL,
    created INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    idle_expires INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    agent TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT ''
);
CREATE INDEX admin_sessions_expiry ON admin_sessions(expires);
