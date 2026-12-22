-- Migration 034: what observing playbooks would have done (ADR 044).
--
-- One row per ban, playbook and rule. A row is a record, never intent: no
-- quota, reconciliation, expiry or startup check reads this table. Only
-- unban_reported_at is ever set later. event_id has no foreign key, because an event
-- refused before storage is observed too, and no unique index, because a stored
-- event that failed can be tried again. A new table takes no lock on events or
-- mitigations.
CREATE TABLE IF NOT EXISTS observed_rules (
    -- One controller writes a POP's rows one transaction at a time, so this is
    -- the order of its decisions even when the clock steps back.
    sequence BIGINT GENERATED ALWAYS AS IDENTITY,
    -- Made once per decision: a retry after a lost COMMIT reply adds nothing.
    observation_id UUID PRIMARY KEY,
    pop TEXT NOT NULL,
    event_id UUID NOT NULL,
    external_event_id TEXT,
    source TEXT NOT NULL,
    victim_ip TEXT NOT NULL,
    vector TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    checked_at TIMESTAMPTZ,
    playbook TEXT NOT NULL,
    playbook_hash TEXT NOT NULL,
    selection JSONB,
    -- Empty when policy refused before it made a rule.
    scope_hash TEXT NOT NULL,
    match_criteria JSONB,
    action_type TEXT,
    -- A rate is an unsigned 64-bit number.
    rate_bps NUMERIC(20),
    ttl_seconds BIGINT NOT NULL,
    unban_hold_seconds BIGINT NOT NULL,
    result TEXT NOT NULL CHECK (
        result IN ('would_apply', 'refused', 'awaiting_corroboration', 'not_evaluated')
    ),
    refusal_scope TEXT CHECK (refusal_scope IN ('event', 'rule')),
    code TEXT,
    reason TEXT,
    effect TEXT CHECK (effect IN ('create', 'extend')),
    live_mitigation_id UUID,
    effective_action_type TEXT,
    effective_rate_bps NUMERIC(20),
    effective_expires_at TIMESTAMPTZ,
    effective_unban_hold_until TIMESTAMPTZ,
    -- What prefixd really decided about the event.
    event_outcome TEXT NOT NULL,
    event_mitigation_ids UUID[] NOT NULL,
    unban_reported_at TIMESTAMPTZ
);

-- Listing, the cursor and removal of the oldest rows over the limit.
CREATE UNIQUE INDEX IF NOT EXISTS idx_observed_rules_sequence
    ON observed_rules (pop, sequence);
-- Removal by age. The clock can step, so this is not the order above.
CREATE INDEX IF NOT EXISTS idx_observed_rules_age ON observed_rules (pop, observed_at);
CREATE INDEX IF NOT EXISTS idx_observed_rules_event ON observed_rules (event_id);
CREATE INDEX IF NOT EXISTS idx_observed_rules_unban
    ON observed_rules (pop, source, victim_ip, effective_expires_at)
    WHERE unban_reported_at IS NULL AND result = 'would_apply';
