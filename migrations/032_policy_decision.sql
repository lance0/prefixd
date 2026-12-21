-- Migration 032: record why the policy engine chose a mitigation's action.
--
-- Written once at admission in the same transaction as the mitigation row and
-- never rewritten by extension or withdrawal. NULL on manual and pre-032 rows,
-- meaning the decision is unavailable. Adding a nullable column without a
-- default rewrites no row; the catalog change still takes ACCESS EXCLUSIVE
-- briefly, bounded by the runner's lock_timeout.
ALTER TABLE mitigations ADD COLUMN IF NOT EXISTS policy_decision JSONB;
