-- Migration 046: when a controller last became ready, and its version.
--
-- One row per lease owner (`prefixd.<pop>.<target>`). The controller writes it
-- with its port open and its certificate loaded, before it answers a request,
-- changes a route or starts work that writes to the database; a standby writes it
-- when it takes the fence. Lease renewal may start earlier.
--
-- Creates one table and locks no other.
CREATE TABLE IF NOT EXISTS controller_ready (
    owner TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    ready_at TIMESTAMPTZ NOT NULL
);
