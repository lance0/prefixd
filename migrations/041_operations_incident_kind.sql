-- Migration 041: one open operations incident per class (controller, detector) (ADR 047).
--
-- Splits operations_incidents into controller and detector classes so a silent
-- detector cannot hold open the single page for controller failures.
--
-- Open controller-only and detector-only rows keep their incident_id and causes.
-- An open row that mixes both classes becomes controller with detector causes
-- removed so its existing provider page resolves when controller causes clear;
-- a detector still silent after restart opens a new detector page after one
-- heartbeat interval. Resolved rows keep their original causes as history.
--
-- Runs in one transaction under migrate.rs lock_timeout; operations_incidents
-- retains 30 days of resolved rows. One-way: older binaries refuse schema 41.
ALTER TABLE operations_incidents
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'controller';

UPDATE operations_incidents
SET kind = 'detector'
WHERE causes <@ ARRAY['detector_silent', 'detector_traffic_stale']::text[];

UPDATE operations_incidents
SET causes = ARRAY(
    SELECT cause
    FROM unnest(causes) AS cause
    WHERE cause NOT IN ('detector_silent', 'detector_traffic_stale')
    ORDER BY cause
)
WHERE resolved_at IS NULL
  AND kind = 'controller'
  AND causes && ARRAY['detector_silent', 'detector_traffic_stale']::text[];

ALTER TABLE operations_incidents
    DROP CONSTRAINT IF EXISTS operations_incidents_kind_check,
    ADD CONSTRAINT operations_incidents_kind_check CHECK (
        kind IN ('controller', 'detector')
    ),
    DROP CONSTRAINT IF EXISTS operations_incidents_open_kind_causes_check,
    ADD CONSTRAINT operations_incidents_open_kind_causes_check CHECK (
        resolved_at IS NOT NULL
        OR (
            kind = 'controller'
            AND causes <@ ARRAY[
                'withdrawal_pending',
                'speaker_observation',
                'reconciliation_failing'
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

DROP INDEX IF EXISTS operations_incidents_one_open;
CREATE UNIQUE INDEX IF NOT EXISTS operations_incidents_one_open_per_kind
    ON operations_incidents(pop, kind) WHERE resolved_at IS NULL;
