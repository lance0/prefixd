-- One durable control row per POP (ADR 039). A detector admission or extension
-- holds it FOR SHARE to COMMIT; pause and resume take it FOR UPDATE. A row that
-- is missing means "never paused": the first lock creates it.
CREATE TABLE IF NOT EXISTS automation_controls (
    pop TEXT PRIMARY KEY,
    paused BOOLEAN NOT NULL DEFAULT false,
    -- Changes on every pause and every resume, so a ban that read its state
    -- before a pause and a resume is refused.
    revision BIGINT NOT NULL DEFAULT 0,
    paused_at TIMESTAMPTZ,
    paused_by TEXT,
    reason TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT automation_controls_pause_complete CHECK (
        (paused AND paused_at IS NOT NULL AND paused_by IS NOT NULL AND reason IS NOT NULL)
        OR (NOT paused AND paused_at IS NULL AND paused_by IS NULL AND reason IS NULL)
    )
);

INSERT INTO automation_controls (pop)
SELECT pop FROM speaker_pop_bindings
ON CONFLICT (pop) DO NOTHING;

-- The events one pause refused, for the review before resume. The event's own
-- ingested_at can be older than the pause: a failed ban that the detector
-- resends during the pause is finished as paused. No foreign key, so this
-- migration takes no lock on events.
CREATE TABLE IF NOT EXISTS automation_paused_events (
    pop TEXT NOT NULL,
    revision BIGINT NOT NULL,
    event_id UUID NOT NULL,
    PRIMARY KEY (pop, revision, event_id)
);
