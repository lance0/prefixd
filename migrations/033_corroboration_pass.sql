-- A legacy pass remains history, not proof of the policy that earned it.
-- Adding a nullable column without a default rewrites no rows. The catalog
-- change briefly takes ACCESS EXCLUSIVE, bounded by the runner's lock_timeout.
ALTER TABLE signal_groups ADD COLUMN IF NOT EXISTS pass_stamp BYTEA;
