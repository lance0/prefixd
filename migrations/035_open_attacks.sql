-- Migration 035: open attacks (ADR 045).
--
-- All four columns stay NULL for unbans, for paused, outgoing-only and ID-less
-- bans, and for every event stored before this migration. attack_mode is written
-- with the ban, attack_rules_refused with its final answer, and the end once.
-- Nullable columns without a default rewrite no rows. The index build reads
-- events once while the lock is held; until the setting is on it holds no row.
ALTER TABLE events
    ADD COLUMN IF NOT EXISTS attack_mode TEXT,
    ADD COLUMN IF NOT EXISTS attack_rules_refused INTEGER,
    ADD COLUMN IF NOT EXISTS attack_ended_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attack_ended_by TEXT;

CREATE INDEX IF NOT EXISTS idx_events_open_attacks
    ON events (ban_admission_pop, source)
    WHERE attack_mode IS NOT NULL AND attack_ended_at IS NULL;
