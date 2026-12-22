-- A legacy pass remains history, not proof of the policy that earned it.
ALTER TABLE signal_groups ADD COLUMN IF NOT EXISTS pass_stamp BYTEA;
