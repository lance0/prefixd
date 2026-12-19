-- Migration 028: the detector unban hold (ADR 036).
--
-- A detector ban records the deadline before which an unban is deferred:
-- min(ban time + hold_seconds, expires_at). A deferred unban lowers the
-- mitigation's expiry to that deadline and records who asked to withdraw it,
-- so the existing TTL expiry path completes it with the detector's identity.
--
-- All `deferred_unban_*` columns are set together or all stay NULL. They stay
-- on terminal rows as retention history; the API exposes them only while the
-- row is active. Adding nullable columns rewrites no row. Adding the CHECK
-- scans mitigations under ACCESS EXCLUSIVE, which blocks every other use of the
-- table until this commits. lock_timeout bounds the wait for that lock, not the
-- scan.
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS unban_hold_until TIMESTAMPTZ;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_operation_id UUID;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_event_id UUID;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_source TEXT;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_actor_type TEXT;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_actor TEXT;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_reason TEXT;
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS deferred_unban_at TIMESTAMPTZ;

-- Replaying this migration must not fail on the constraint it added. The
-- check is skipped when that name already exists, as migration 022 does.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'mitigations'::regclass
          AND conname = 'mitigations_deferred_unban_all_or_none'
    ) THEN
        ALTER TABLE mitigations ADD CONSTRAINT mitigations_deferred_unban_all_or_none CHECK (
            (deferred_unban_operation_id IS NULL
                AND deferred_unban_event_id IS NULL
                AND deferred_unban_source IS NULL
                AND deferred_unban_actor_type IS NULL
                AND deferred_unban_actor IS NULL
                AND deferred_unban_reason IS NULL
                AND deferred_unban_at IS NULL)
            OR (deferred_unban_operation_id IS NOT NULL
                AND deferred_unban_event_id IS NOT NULL
                AND deferred_unban_source IS NOT NULL
                AND deferred_unban_actor_type IS NOT NULL
                AND deferred_unban_actor IS NOT NULL
                AND deferred_unban_reason IS NOT NULL
                AND deferred_unban_at IS NOT NULL)
        );
    END IF;
END;
$$;

-- The targets this unban event deferred or found already deferred, so a
-- resend of its event ID replays the stored decision instead of selecting
-- again. NULL on every ban and on unbans stored before this migration.
ALTER TABLE events ADD COLUMN IF NOT EXISTS unban_deferred_ids UUID[];
