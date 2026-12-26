-- Migration 046: when a controller last became ready, and its version.
--
-- One row per lease owner (`prefixd.<pop>.<target>`). The controller that
-- holds the fence writes it with its port open and its certificate loaded, before
-- it answers a request, changes a route or starts work that writes to the database.
-- A standby writes it when it takes the fence, before it acts as the active
-- controller; until then it answers reads and sign-ins and removes expired sign-ins
-- without a row. Lease renewal may start before the row.
--
-- Creates one table and locks no other.
CREATE TABLE IF NOT EXISTS controller_ready (
    owner TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    ready_at TIMESTAMPTZ NOT NULL
);
