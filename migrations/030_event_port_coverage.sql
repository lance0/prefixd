-- NULL means admission coverage was not recorded. Never infer it from old
-- outcome text. No default or backfill: the table lock covers metadata only.
ALTER TABLE events ADD COLUMN IF NOT EXISTS port_coverage JSONB;
