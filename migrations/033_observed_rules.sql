-- Migration 033: what observing playbooks would have done (ADR 044).
--
-- One row per event, playbook and rule. A row is a record, never intent: no
-- quota, reconciliation, expiry or startup check reads this table. Rows are
-- appended and kept; only unbanned_at is ever set later. event_id has no
-- foreign key because an event refused before storage is observed too. A new
-- table takes no lock on events or mitigations.
CREATE TABLE IF NOT EXISTS observed_rules (
    observation_id UUID PRIMARY KEY,
    pop TEXT NOT NULL,
    event_id UUID NOT NULL,
    external_event_id TEXT,
    source TEXT NOT NULL,
    victim_ip TEXT NOT NULL,
    vector TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    playbook TEXT NOT NULL,
    playbook_hash TEXT NOT NULL,
    selection JSONB,
    -- Empty when policy refused before it made a rule.
    scope_hash TEXT NOT NULL,
    match_criteria JSONB,
    action_type TEXT,
    rate_bps BIGINT,
    ttl_seconds BIGINT NOT NULL,
    unban_hold_seconds BIGINT NOT NULL,
    result TEXT NOT NULL CHECK (
        result IN ('would_apply', 'refused', 'awaiting_corroboration', 'not_evaluated')
    ),
    code TEXT,
    reason TEXT,
    live_mitigation_id UUID,
    -- What really happened to the event.
    event_outcome TEXT NOT NULL,
    event_mitigation_ids UUID[] NOT NULL,
    unbanned_at TIMESTAMPTZ
);

-- A detector that sends the same event ID again adds nothing.
CREATE UNIQUE INDEX IF NOT EXISTS idx_observed_rules_resend
    ON observed_rules (pop, source, external_event_id, playbook, playbook_hash, scope_hash)
    WHERE external_event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_observed_rules_time
    ON observed_rules (pop, observed_at DESC, observation_id DESC);
CREATE INDEX IF NOT EXISTS idx_observed_rules_event ON observed_rules (event_id);
CREATE INDEX IF NOT EXISTS idx_observed_rules_unban
    ON observed_rules (pop, source, victim_ip, observed_at)
    WHERE unbanned_at IS NULL AND result = 'would_apply';
