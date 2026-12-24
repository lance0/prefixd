-- Migration 038: two causes for operations incidents about detectors (ADR 047).
--
-- Replaces only the cause check of migration 031. Rows, their IDs, the one open
-- incident per POP and retention stay. PostgreSQL reads the table once under
-- the exclusive lock to check the stored causes; it keeps 30 days of incidents.
ALTER TABLE operations_incidents
    DROP CONSTRAINT IF EXISTS operations_incidents_causes_check,
    ADD CONSTRAINT operations_incidents_causes_check CHECK (
        cardinality(causes) > 0 AND causes <@ ARRAY[
            'withdrawal_pending',
            'speaker_observation',
            'reconciliation_failing',
            'detector_silent',
            'detector_traffic_stale'
        ]::text[]
    );
