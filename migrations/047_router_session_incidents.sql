-- Migration 047: router session down incidents and persisted peer state (ADR 047).
--
-- Adds `router_session_down` to the controller class causes on
-- `operations_incidents`, adds an optional `detail` text column for operator
-- detail updates without paging, and creates `router_session_peers` to remember
-- armed peers and confirmed outages across controller restarts and takeovers.
--
-- Runs in one transaction under migrate.rs lock_timeout. Adding nullable
-- `detail` rewrites no rows; replacing the cause check constraints reads
-- `operations_incidents` (30 days of resolved rows) once under an
-- ACCESS EXCLUSIVE lock. `router_session_peers` is a new table referencing
-- `speaker_targets` (one row per POP).
--
-- One-way: older binaries refuse schema 47. Stop all controllers sharing the
-- database, back up before migrating, and go back only by restoring that
-- backup.
ALTER TABLE operations_incidents
    ADD COLUMN IF NOT EXISTS detail TEXT,
    DROP CONSTRAINT IF EXISTS operations_incidents_causes_check,
    ADD CONSTRAINT operations_incidents_causes_check CHECK (
        cardinality(causes) > 0 AND causes <@ ARRAY[
            'withdrawal_pending',
            'speaker_observation',
            'reconciliation_failing',
            'router_session_down',
            'detector_silent',
            'detector_traffic_stale'
        ]::text[]
    ),
    DROP CONSTRAINT IF EXISTS operations_incidents_open_kind_causes_check,
    ADD CONSTRAINT operations_incidents_open_kind_causes_check CHECK (
        resolved_at IS NOT NULL
        OR (
            kind = 'controller'
            AND causes <@ ARRAY[
                'withdrawal_pending',
                'speaker_observation',
                'reconciliation_failing',
                'router_session_down'
            ]::text[]
        )
        OR (
            kind = 'detector'
            AND causes <@ ARRAY[
                'detector_silent',
                'detector_traffic_stale'
            ]::text[]
        )
    );

CREATE TABLE IF NOT EXISTS router_session_peers (
    pop TEXT NOT NULL,
    target_id UUID NOT NULL REFERENCES speaker_targets(target_id),
    peer_address TEXT NOT NULL CHECK (peer_address <> ''),
    confirmed_down BOOLEAN NOT NULL DEFAULT FALSE,
    down_state TEXT,
    description TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (pop, target_id, peer_address),
    CHECK (
        (NOT confirmed_down AND down_state IS NULL)
        OR (confirmed_down AND down_state IS NOT NULL AND down_state <> '')
    )
);
