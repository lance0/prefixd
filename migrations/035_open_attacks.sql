-- Migration 035: open attacks (ADR 045).
--
-- Both columns stay NULL for unbans, for paused, outgoing-only and ID-less bans,
-- and for every event stored before this migration. attack_mode is written with
-- the ban and attack_rules_refused with its final answer. Nullable columns
-- without a default rewrite no rows. The index build reads events once while the
-- lock is held; until the setting is on it holds no row. An attack is open for a
-- day at most, so every search for open ones reads only the newest part of it. A
-- safelist entry ends attacks at every POP, so the time alone is the key.
ALTER TABLE events
    ADD COLUMN IF NOT EXISTS attack_mode TEXT,
    ADD COLUMN IF NOT EXISTS attack_rules_refused INTEGER;

CREATE INDEX IF NOT EXISTS idx_events_attacks
    ON events (ingested_at)
    WHERE attack_mode IS NOT NULL;

-- The ends of attacks. What ends an attack adds a row and leaves its event alone:
-- a repeated ban locks its event and must not wait for a stuck write of an end.
-- Neither unique nor a foreign key, so that an insert waits for no transaction
-- either. The earliest row counts. A row without its event does no harm.
CREATE TABLE IF NOT EXISTS attack_ends (
    event_id UUID NOT NULL,
    ended_at TIMESTAMPTZ NOT NULL,
    ended_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attack_ends_event ON attack_ends (event_id);
