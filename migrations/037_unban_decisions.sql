-- Migration 037: the stored decision of a detector unban (ADR 045).
--
-- unban_kept_ids is also the marker of how the unban was decided. NULL: the
-- way of ADR 036, and a resend is answered as before. Not NULL, even if empty:
-- the way of ADR 045, and a resend repeats these stored lists. NULL on every
-- ban and on every unban stored before this migration.
--
-- unban_deferred_operation_ids holds one operation ID for each entry of
-- unban_deferred_ids, in the same order. It is set together with
-- unban_kept_ids. Two nullable columns without a default rewrite and read no row.
ALTER TABLE events
    ADD COLUMN IF NOT EXISTS unban_kept_ids UUID[],
    ADD COLUMN IF NOT EXISTS unban_deferred_operation_ids UUID[];
