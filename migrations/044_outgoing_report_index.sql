-- Migration 044: answer the list of sent attacks from the index alone (ADR 050).
--
-- With the index of migration 042 the list reads one table row for each report,
-- about 50,000 scattered pages for 90 days, which takes seconds from a disk.
-- The query reads exactly these columns.
--
-- An index row holds about 2,700 bytes. Configuration limits both names to 255
-- bytes from now on. A longer stored one would fail the index build and so the
-- start, so it keeps its first 63 characters, at most 252 bytes.
UPDATE events
SET customer_id = CASE WHEN octet_length(customer_id) > 255
                       THEN left(customer_id, 63) ELSE customer_id END,
    ban_admission_pop = CASE WHEN octet_length(ban_admission_pop) > 255
                       THEN left(ban_admission_pop, 63) ELSE ban_admission_pop END
WHERE sent_pps IS NOT NULL
  AND (octet_length(customer_id) > 255 OR octet_length(ban_admission_pop) > 255);

-- ACCESS EXCLUSIVE on events lasts from the DROP to the commit, so all reads and
-- writes wait while the index build reads the table.
DROP INDEX IF EXISTS idx_events_sent_attacks;
CREATE INDEX idx_events_sent_attacks
    ON events (ingested_at, event_id)
    INCLUDE (victim_ip, customer_id, vector, source, ban_admission_pop, sent_bps, sent_pps)
    WHERE sent_pps IS NOT NULL;

-- PostgreSQL still reads the table for rows added since the last vacuum. By
-- default that can be a fifth of the table before autovacuum starts for inserts.
ALTER TABLE events SET (
    autovacuum_vacuum_insert_scale_factor = 0,
    autovacuum_vacuum_insert_threshold = 10000
);
