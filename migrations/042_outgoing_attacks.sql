-- Migration 042: record which customer address sent an attack (ADR 050).
--
-- Rows from before this migration keep all three columns null: no rates and no
-- guessed customer. ACCESS EXCLUSIVE on events lasts from the ALTER to the
-- commit, so all reads and writes wait while the index build reads the table.
ALTER TABLE events
    ADD COLUMN IF NOT EXISTS customer_id TEXT,
    ADD COLUMN IF NOT EXISTS sent_bps BIGINT,
    ADD COLUMN IF NOT EXISTS sent_pps BIGINT;

CREATE INDEX IF NOT EXISTS idx_events_sent_attacks
    ON events (ingested_at)
    WHERE sent_pps IS NOT NULL;
