-- Migration 038: find the bans that list a rule.
--
-- `GET /v1/events?mitigation_id=` reads one rule's linked bans through this
-- partial GIN index on `outcome_mitigation_ids`. Unbans also store IDs they
-- withdrew or deferred, and a ban with no linked rule has nothing to search,
-- so the predicate leaves both out. Every ban with a rule fills
-- `outcome_mitigation_ids`, whatever the setting, so the index is filled at
-- once: the build reads `events` once under the table lock, blocks new reports
-- while it builds, and on the test machine with one million bans took about
-- 3 to 11 seconds and 45 to 69 MB.
CREATE INDEX IF NOT EXISTS idx_events_outcome_mitigation_ids
    ON events USING gin (outcome_mitigation_ids)
    WHERE action = 'ban' AND cardinality(outcome_mitigation_ids) > 0;
