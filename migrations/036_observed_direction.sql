-- An observation can outlive its event or have no stored event at all.
-- No backfill: older rows keep the event lookup for outgoing unbans.
ALTER TABLE observed_rules ADD COLUMN IF NOT EXISTS direction TEXT;
