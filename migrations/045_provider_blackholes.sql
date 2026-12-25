-- Migration 045: the transit providers of a blackhole (ADR 029).
--
-- mitigations.upstreams is NULL for every local rule, so all rows from before
-- this migration stay local. For a blackhole sent to providers it is one object:
--   providers                  [{"name": ..., "marker": "global:local1:local2"}]
--   earlier_large_communities  the route's large communities before each change
--   withdrawn_not_established  [{"provider": ..., "router": ...}] at the end
-- The route itself stays in action_params_json.
--
-- observed_rules.effect gets `covered`: a blackhole with providers already
-- protects the address, so the observed playbook would change no rule.
--
-- Adding the column rewrites no row. Each new CHECK reads its table once under
-- ACCESS EXCLUSIVE. One-way: an older binary would repair such a route without
-- knowing its providers, and refuses this schema.
ALTER TABLE mitigations
    ADD COLUMN IF NOT EXISTS upstreams JSONB,
    DROP CONSTRAINT IF EXISTS mitigations_upstreams_check,
    ADD CONSTRAINT mitigations_upstreams_check CHECK (
        upstreams IS NULL
        OR (action_type = 'blackhole' AND jsonb_typeof(upstreams) = 'object')
    );

ALTER TABLE observed_rules
    DROP CONSTRAINT IF EXISTS observed_rules_effect_check,
    ADD CONSTRAINT observed_rules_effect_check CHECK (
        effect IN ('create', 'extend', 'covered')
    );
