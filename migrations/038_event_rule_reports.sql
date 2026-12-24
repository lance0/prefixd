-- Migration 038: find the bans that list a rule.
--
-- `GET /v1/events?mitigation_id=` reads one rule's linked bans through this
-- partial GIN index on `outcome_mitigation_ids`. Unbans also store IDs they
-- withdrew or deferred, and a ban with no linked rule has nothing to search,
-- so the predicate leaves both out. The index build reads events once under
-- the same lock as the other table migrations; until the setting is on it
-- holds no row.
CREATE INDEX IF NOT EXISTS idx_events_outcome_mitigation_ids
    ON events USING gin (outcome_mitigation_ids)
    WHERE action = 'ban' AND cardinality(outcome_mitigation_ids) > 0;
