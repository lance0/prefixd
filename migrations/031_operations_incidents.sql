-- One durable incident per degraded operations episode (LAN-3264 part 2).
-- The partial unique index keeps one open incident per POP across controllers;
-- resolved rows are history for 30 days (there is no automatic audit retention).
CREATE TABLE IF NOT EXISTS operations_incidents (
    incident_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pop TEXT NOT NULL,
    causes TEXT[] NOT NULL CHECK (
        cardinality(causes) > 0 AND causes <@ ARRAY[
            'withdrawal_pending',
            'speaker_observation',
            'reconciliation_failing'
        ]::text[]
    ),
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ,
    CHECK (resolved_at IS NULL OR resolved_at >= opened_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS operations_incidents_one_open
    ON operations_incidents(pop) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS operations_incidents_resolved
    ON operations_incidents(resolved_at) WHERE resolved_at IS NOT NULL;
