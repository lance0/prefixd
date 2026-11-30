-- Directory sign-in (ADR 035). Directory accounts never share the operators
-- table: a local row always has a password and a role, and a directory role
-- exists only on the grant one sign-in created.

-- A sign-in waiting for its callback. Only hashes of the state and of the
-- browser's cookie are stored.
CREATE TABLE oidc_logins (
    state_hash    BYTEA PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash  BYTEA NOT NULL CHECK (octet_length(browser_hash) = 32),
    config_hash   BYTEA NOT NULL CHECK (octet_length(config_hash) = 32),
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX ON oidc_logins (expires_at);

-- The account and its permanent audit identity. No code path deletes a row, so
-- the audit actor `oidc:<identity_id>` can always be looked up.
CREATE TABLE oidc_identities (
    identity_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer        TEXT NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 1024),
    subject       TEXT NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 1024),
    display_name  TEXT CHECK (char_length(display_name) BETWEEN 1 AND 128),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at    TIMESTAMPTZ,
    UNIQUE (issuer, subject)
);

-- One successful sign-in. The role, the configuration that mapped it and the
-- absolute deadline belong to this row alone.
CREATE TABLE oidc_grants (
    grant_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id UUID NOT NULL REFERENCES oidc_identities (identity_id),
    role        TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    config_hash BYTEA NOT NULL CHECK (octet_length(config_hash) = 32),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at
        AND expires_at <= created_at + INTERVAL '24 hours')
);
CREATE INDEX ON oidc_grants (identity_id);
CREATE INDEX ON oidc_grants (expires_at);

-- Preferences now belong to either kind of account. Each account's delete
-- transaction removes them.
ALTER TABLE notification_preferences
    DROP CONSTRAINT notification_preferences_operator_id_fkey;
