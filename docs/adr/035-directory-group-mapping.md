# ADR 035: Map directory groups to dashboard roles

## Status

Proposed 2026-11-19, accepted 2026-11-30 and implemented. No release includes it
yet.
This ADR amends the session half of
[ADR 008](008-session-auth-plus-bearer.md). Machine credentials stay under
[ADR 034](034-source-bound-api-tokens.md).

## Context

A directory administrator wants group membership to decide who can use the
prefixd dashboard and with which role: `viewer`, `operator` or `admin`. For
example, an on-call group could receive `operator` while an audit group
receives `viewer`.

ADR 008 left this for later. In `credentials` mode the controller checks a
password in the `operators` table and opens an axum-login session. The role is
on the operator row, and the password hash doubles as the session version, so
changing a password ends every session for that account.

A directory role does not fit that model. It is a fact about one sign-in, under
one controller's mapping, for a limited time:

- A role or session version on the account lets one sign-in change another.
  A second device would sign out the first. If POP B maps a user to `admin`, a
  sign-in there would raise the same user's existing session on POP A.
- The ID token's expiry is not a session length. OpenID Connect defines `exp`
  as the time after which the client must not
  [accept the token](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
  Keycloak 26.4.0 copies it from the access token
  ([source](https://github.com/keycloak/keycloak/blob/26.4.0/services/src/main/java/org/keycloak/protocol/oidc/TokenManager.java#L1264)),
  whose lifespan is
  [300 seconds](https://github.com/keycloak/keycloak/blob/26.4.0/model/storage-private/src/main/java/org/keycloak/storage/datastore/DefaultExportImportManager.java#L239)
  in a realm import that does not set it.
- An account can be deleted, but the audit trail must still say who acted.

## Decision

### 1. Scope and trust

- An installation configures one OpenID Connect issuer, only in `credentials`
  mode and with secure cookies. The Rust controller is the only session
  authority.
- Sign-in uses the authorization code flow with a confidential client, state,
  nonce and PKCE. Before using any claim, the controller verifies the ID
  token's signature, issuer, audience, expiry and nonce. The expiry check has no
  clock-skew allowance, so the controller needs a synchronized clock.
- An ID token's signing algorithm must be advertised by the issuer and be on
  this fixed list of asymmetric algorithms: RS256, RS384, RS512, PS256, PS384,
  PS512, ES256, ES384 and EdDSA with Ed25519. `none` and the HMAC algorithms
  are never allowed, even if the issuer advertises them. By default,
  `openidconnect` allows every algorithm the issuer advertises and checks HMAC
  signatures with the client secret, so the controller sets this smaller list
  itself. If no advertised algorithm is on the list, the sign-in step fails as
  `provider_unavailable`, at stage `discovery` with reason
  `no_supported_signing_algorithm`.
- RSA signing keys must have a modulus of at least 2048 bits. After fetching the
  issuer's keys, the controller removes smaller RSA keys before it verifies the
  ID token, so they can never verify one. An undersized key that did not sign
  the token does not block sign-in. The RSA library refuses keys larger than
  4096 bits.
- Local and directory accounts live in separate tables and are never linked.
  A matching username, display name or email has no effect. Password sign-in
  never contacts the issuer and works while the issuer is down.
- A standby accepts sign-ins, as it does for local accounts, because sessions
  are not routing state. API writes on a standby still return `503`.

RP-initiated logout, refresh tokens and background group checks are out of
scope. So are native LDAP, SAML and RADIUS; see [Alternatives](#alternatives).

### 2. Configuration

The block is `http.auth.oidc`:

| Key | Rule |
| --- | --- |
| `issuer` | HTTPS URL of at most 1024 bytes, equal to the issuer's `iss` byte for byte |
| `client_id` | required |
| `client_secret_env` | name of the environment variable that holds the secret |
| `redirect_uri` | HTTPS URL registered with the issuer, with a path that ends exactly in `/v1/auth/oidc/callback` |
| `extra_scopes` | optional; `openid` and `profile` are always requested |
| `role_claim` | top-level ID token claim that holds an array of strings |
| `role_mappings` | exact, case-sensitive claim value to role; at least one |
| `max_session_seconds` | default `28800` (8 hours), from `300` (5 minutes) to `86400` (24 hours) |

Startup and `prefixd --check` refuse an invalid block, and also a missing,
empty or non-UTF-8 client secret. The error names the key and variable, never
the value. Neither contacts the issuer, so an issuer outage cannot stop the
controller from starting. A prefix before the callback path is allowed, such as
`/api/prefixd`. Anything after it, including a trailing slash, is refused. The
check covers the configured text, which is what the issuer receives, and the
parsed URL.

`config_hash` is the SHA-256 of the whole serialized block. It covers the name
of the secret variable but not its value, so rotating the secret does not affect
sessions. After any other change, including a shorter session limit, and a
restart, the controller refuses directory sessions made under the old block.
**This does not end them.** The sessions and their grants are kept. Restoring the
old block makes the unexpired ones work again, and other controllers that still
use it keep accepting them. To end a person's sessions, delete their account.
Hashing the whole block means a field added later is covered by default.

### 3. Roles

- The highest mapped role wins: `admin`, then `operator`, then `viewer`.
  Unmapped values are ignored.
- The controller denies sign-in when the claim is missing or is not an array,
  when any element is not a string, or when no value is mapped.
- It also denies sign-in when the membership list is incomplete: `_claim_names`
  names the role claim, or `hasgroups` is present while `groups` is the role
  claim. These are Entra's
  [overage markers](https://learn.microsoft.com/en-us/security/zero-trust/develop/configure-tokens-group-claims-app-roles).
- A lone string is not accepted as an array.

### 4. Pending sign-ins

`GET /v1/auth/oidc/login` runs outside the session layer. It neither reads nor
writes the dashboard session, so starting or abandoning a directory sign-in
cannot change or end an existing session.

After discovery, it stores one row and redirects to the issuer. A sign-in starts
when this row takes its number. The browser cannot reach the issuer for this
sign-in before the row is committed.

```sql
CREATE SEQUENCE oidc_sign_in_order AS BIGINT CACHE 1 NO CYCLE;
CREATE TABLE oidc_logins (
    state_hash    BYTEA PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash  BYTEA NOT NULL CHECK (octet_length(browser_hash) = 32),
    config_hash   BYTEA NOT NULL CHECK (octet_length(config_hash) = 32),
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    start_order   BIGINT NOT NULL DEFAULT nextval('oidc_sign_in_order'),
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX ON oidc_logins (expires_at);
```

A row lasts 5 minutes. `browser_hash` is the SHA-256 of 32 random bytes,
independent of the state, that the browser holds in the cookie
`__Host-prefixd-oidc` (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, 5
minutes). The table stores only hashes of the cookie and the state.

`GET /v1/auth/oidc/callback` claims the row in one committed statement before it
looks at `error` or `code`:

```sql
DELETE FROM oidc_logins
WHERE state_hash = $1 AND browser_hash = $2 AND config_hash = $3
  AND expires_at > NOW()
RETURNING nonce, pkce_verifier, start_order;
```

- **Replay.** Exactly one of two identical callbacks gets the row, on whichever
  controller each one lands. The row stays consumed if a later step fails.
- **Other browsers.** A callback without the matching cookie, or with the wrong
  state, consumes nothing. An attacker cannot finish their own sign-in in
  someone else's browser, or cancel someone else's. A leaked callback URL is
  not enough to sign in, because it contains neither the cookie nor the
  verifier.
- **Several tabs.** A second sign-in replaces the cookie. If the first tab's
  callback has not been sent yet, it fails, and the second still works. No
  callback clears the cookie: a slow response could otherwise delete a newer
  tab's. A leftover cookie is harmless. It grants nothing by itself, works only
  with the matching state and an unclaimed row, and its row works once. The
  browser drops it after 5 minutes, and the row's own expiry does not depend on
  that.

### 5. Directory identities and audit actors

```sql
CREATE TABLE oidc_identities (
    identity_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer        TEXT NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 1024),
    subject       TEXT NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 1024),
    display_name  TEXT CHECK (char_length(display_name) BETWEEN 1 AND 128),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at    TIMESTAMPTZ,
    sign_in_cutoff BIGINT NOT NULL DEFAULT 0 CHECK (sign_in_cutoff >= 0),
    UNIQUE (issuer, subject)
);
```

The row is both the account and its permanent audit identity. No code path
deletes it. Deleting the account sets `deleted_at` and raises `sign_in_cutoff`,
which is never cleared or lowered. A later sign-in that started after the cutoff
clears `deleted_at` and keeps the same ID. The identity has no role.

**Actor.** The actor is `oidc:<identity_id>` (41 characters). It serves as the
username for every existing audit write, `created_by` field and log line, so no
audit write changes. Local usernames cannot contain `:`, so the two kinds of
actor cannot collide.

**Display name.** It comes from the ID token's `preferred_username`, or `name`
if `preferred_username` is missing or unusable. The username comes first because
the display name mainly helps an Admin match an actor to a person, and full
names are often shared. A usable value is not empty after cleaning. Cleaning
removes control characters, Unicode line and paragraph separators,
bidirectional controls, U+200B, U+2060 and U+FEFF, then trims the value and cuts it to 128 characters. If
both claims are missing, null or empty after cleaning, the name is null and
sign-in still succeeds. If either claim is present but is neither a string nor
null, the ID token is invalid and sign-in fails as `invalid_response`. Each
sign-in replaces the stored name. The name is never used for authorization or
written to audit rows or logs. The issuer may let users choose their own name,
so always show the ID beside it. Entra needs the `profile` scope to include
[these claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).

| Surface | Shows | Who |
| --- | --- | --- |
| `GET /v1/sso-accounts` and a table in the Admin Users tab | actor, issuer, subject, display name, first and last sign-in, deletion time, including deleted accounts | Admin |
| Audit log and mitigation timeline | the actor; for an Admin, the dashboard adds the display name from that list | unchanged, Operator for the audit log |
| `GET /v1/auth/me` and the account menu | the signed-in user's own display name | that user |
| Other `created_by` and actor fields, and CSV export | the actor only | unchanged |

`GET /v1/operators` and `prefixdctl operators` still list local accounts only.

### 6. Grants

Each successful directory sign-in creates one grant. The role, configuration
and deadline exist only on that grant:

```sql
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
```

**Binding a grant to a session.** axum-login stores the user's ID in the
session and passes it, and nothing else, to `get_user` on each request.
prefixd therefore makes that ID identify the grant rather than only the
account:

- `AuthUser::Id` becomes `SessionId`, an untagged enum. A local session stays a
  bare UUID string, so existing sessions still work. A directory session is
  `{"account": "<identity_id>", "grant": "<grant_id>"}`. Both forms display as
  the account UUID, so the `user.id` log field keeps its meaning.
- The backend's user type becomes `SessionUser`. It holds the `SessionId`, an
  effective `Operator`, the display name and an optional deadline.
- For a local ID, `get_user` reads the account from `operators`. For a
  directory ID, it needs a grant that matches both IDs and this controller's
  `config_hash`, with `expires_at > NOW()`. It builds the effective `Operator`
  from the identity and that grant's role.
- A local session's auth hash is still its password hash. A directory session
  uses its grant ID.

`AuthPrincipal` copies the effective `Operator`, which every role check reads,
including token and account management. `/v1/auth/me` and the WebSocket use the
same `SessionUser`, so no path can see a role from another grant.

**Configuration binding.** If no grant matches, `get_user` returns no user. A
hash mismatch would not be safe here, because axum-login deletes the session
when the hash differs. A controller with another configuration therefore
refuses the session but does not end it. Controllers with the same
configuration and database accept each other's grants.

**Deadline.** `expires_at` is `NOW() + max_session_seconds`, using the database
clock. It is fixed when the grant is created. Activity does not extend it, and
the ID token's `exp` does not affect it. HTTP requests enforce it in the lookup
query. The query also returns the time remaining. The WebSocket adds that to a
monotonic time taken before the query, and closes at that point. Changes to the
controller's clock cannot keep the socket open, and network delay can only
close it early.

The session cookie and row get the same expiry, but only for cleanup. Saving a
session recalculates its expiry from the session layer, so a later write could
restore the layer's seven-day limit. The grant still ends on time.

### 7. Completing a sign-in

The callback claims the pending row, calls the issuer, verifies the token and
maps the role before it writes to the dashboard session. One transaction then:

1. inserts the identity with `ON CONFLICT (issuer, subject) DO NOTHING`. On a
   conflict, a separate statement locks the identity with `FOR UPDATE`, but
   only `WHERE sign_in_cutoff < $start_order`, reads `deleted_at` under that
   lock, then updates the display name and last sign-in and clears
   `deleted_at`. PostgreSQL checks the cutoff again after any wait for the
   lock, and the lock is held until the transaction ends;
2. inserts the grant.

If step 1 updates no row, the transaction rolls back and nothing changes. The
sign-in fails as `login_expired`, at stage `grant` with reason
`account_deleted`.

After the commit, one helper shared with password sign-in:

1. rotates the session ID with `cycle_id`, every time;
2. calls axum-login `login` with the new user;
3. deletes the replaced session's grant, if this controller resolved that
   session to one.

If `get_user` returned no user, this controller cannot tell which grant the
replaced session held. That happens when the grant belongs to another
configuration or its lookup failed. The grant ID is in axum-login's private
session data, which prefixd does not read. Rotation still removes the old
session row. The grant is then left with no session pointing to it, and it
expires at its deadline. [Section 8](#8-logout-deletion-and-cleanup) covers
concurrent saves.

The explicit rotation is needed because axum-login rotates only when the
session holds no auth hash. An earlier sign-in leaves one there, even after its
account or grant is gone. `flush` followed by `login` is not a substitute,
because tower-sessions can then reuse the old ID.

A sign-in that is abandoned, refused or fails before this point leaves any
existing local or directory session unchanged. Rotation itself deletes the old
stored session before the response saves the new one. If PostgreSQL fails
between those two steps, the browser has no session and the user must sign in
again. The new grant cannot be reached and expires normally.

### 8. Logout, deletion and cleanup

- **Logout** deletes the session's grant if this controller resolved one, then
  deletes the session row. Other devices stay signed in. When a grant was
  resolved, either deletion ends access, and a concurrent request that saves the
  old session again cannot restore it once the grant is gone.
- **Unresolved grants.** If logout or a new sign-in could not resolve the old
  grant, only the removal of the session row ends access, and the unused grant
  remains until its deadline. If a concurrent request then saved the old
  session data again, that session would work until the deadline on any
  controller that accepts the grant. No route does this: only sign-in and
  logout write to a session, and neither saves the old user data again. Any new
  route that writes to a session must preserve this. Deleting the account still
  deletes these grants, because it finds them by identity.
- **`DELETE /v1/sso-accounts/{id}`** needs an Admin session and refuses the
  caller's own account. One transaction:
  1. locks the active identity with `SELECT ... FOR UPDATE`, or returns `404` if
     the account is unknown or already deleted;
  2. takes a number with `SELECT nextval('oidc_sign_in_order')`, as a separate
     statement;
  3. sets `deleted_at`, and `sign_in_cutoff` to the larger of its current value
     and that number;
  4. deletes every grant, then the notification preferences.
- **Cleanup** runs every minute and deletes expired sessions, pending sign-ins
  and grants. The two `oidc_` deletes use `FOR UPDATE SKIP LOCKED`, so they
  never wait for a sign-in or an account deletion. A failed pass is logged and
  retried. This replaces the tower-sessions cleanup loop, which stops for good
  after its first error. Expiry never depends on cleanup.

| Race | Outcome |
| --- | --- |
| Two sign-ins for one new user | The unique key and row lock give both the same identity. Each gets its own grant. |
| Sign-in commits, then deletion | Deletion waits for the identity lock. Its next statement sees the new grant and removes it. |
| Deletion commits, then a sign-in that started before its number | The sign-in waits for the lock, then sees the cutoff and is refused, even if its callback was claimed earlier. |
| A newer sign-in reactivates the account, then an older one finishes | The cutoff is unchanged, so the older one is still refused. |
| A sign-in starts after the deletion takes its number | It has a higher number. It waits if the deletion has not committed, then reactivates the account with the same ID. Old grants stay gone. |
| Deletion rolls back | The cutoff is unchanged. The skipped number does no harm. |
| Identical callbacks | The atomic claim lets only one reach the issuer. |
| Sign-ins on two devices or POPs | Each grant keeps its own role, configuration and deadline. |

**Why the order holds.** With `CACHE 1`, every connection takes its next number
from the same counter. If one `nextval` call returns before another starts, it
returns the lower number, whatever the clocks say. Deletion takes its number
while it holds the identity lock:

- A sign-in that finished earlier had a lower number, and deletion waited for
  it, so it removes that grant.
- A pending sign-in that took its number first, even during that wait, is at or
  below the cutoff.
- A sign-in that starts after deletion commits has a higher number.

A single `UPDATE ... SET sign_in_cutoff = nextval(...)` is not safe. PostgreSQL
can call `nextval` before it waits for the row, so a sign-in that starts during
the wait would be above the cutoff. A sign-in that starts after deletion takes
its number but before it commits counts as later. Its browser reaches the
issuer only after that point.

**Crashes and restores.** Rollback never returns a number, so numbers can be
skipped. A sequence change is logged before any commit that uses its number, so
crash recovery or a physical restore that keeps the row also keeps the
sequence past it. PostgreSQL does not document when `pg_dump` reads a sequence
relative to its snapshot, so make logical backups with every controller stopped.
Logical replication does not copy sequence values. Do not restore or replicate
these tables without the sequence, and do not reset it. A restore to a time
before a deletion also loses its cutoff and can bring back access. Stop every
controller for the restore, then repeat every later removal.

**What a cutoff cannot cover.** A first sign-in has no identity row yet. For an
account that is already deleted, `DELETE` returns `404` and does not raise the
cutoff, so a sign-in that started after the earlier deletion can still
reactivate it. The second check in [section 14](#14-removing-access) covers
both.

Deletion is not a ban. A user who still has a mapped group can sign in again.

Logging out or deleting an account, local or directory, does not close a
WebSocket that is already open. A directory feed closes at its grant's
deadline. A local feed has no deadline.

### 9. Connections to the issuer

The controller uses reqwest 0.13 for issuer requests.
`openidconnect` is built without its default features, which removes reqwest
0.12 and its bundled public CA list. The optional parsers for RFC 3339
timestamps and string booleans are enabled, because some issuers use those
forms in `profile` claims. Each sign-in step:

- verifies certificates against the system trust store;
- requires HTTPS for every request, and for the authorization URL given to the
  browser;
- follows no redirects;
- has 10 seconds in total for all of its issuer requests, including reading the
  response bodies;
- reads at most 1 MiB of each response body, whatever length the response
  declares.

There is no option to disable these checks. Discovery and keys are fetched for
each step, so key rotation needs no cache invalidation. Both routes use the
existing `auth` rate limit.

**One client.** All steps share one HTTP client, but each has its own 10-second
deadline. The controller builds the client while creating its state, and only
if OIDC is configured. Building it can fail, for example if no CA certificate
loads. The controller then logs an error at stage `configuration` with reason
`http_client` and keeps running. Directory sign-in returns `internal_error` until
the controller restarts. The client loads the trust store only once, so a CA
change also needs a restart. Its connection pool is turned off, so each request
uses a new connection. Otherwise, a connection the issuer had already closed
could fail the token request. That request is never retried, because the code
works only once.

**No CA certificates.** A mistake in `SSL_CERT_FILE` can leave the controller with
no CA certificates. Mitigation and local sign-in still work, and so does
`prefixdctl` with an `http://` API. Startup and `prefixd --check` refuse to run
**only if rustbgpd uses `https://`, or scrubbers are enabled and their readiness
client cannot be built**:

- **Alerts:** each delivery fails with a fixed error and is not retried. If any
  destinations are configured, startup logs an error.
- **Disabled scrubbers:** startup does not need their readiness client. Without
  it, a readiness check returns an error and never "ready". Profile, credential
  and readiness CA file checks do not change, and saved diversions still refuse
  startup.
- **Enabled scrubbers:** startup is refused if the readiness client cannot be
  built, in dry-run mode too, because diversion needs a working readiness check.
  With a valid `readiness_ca_cert`, the client can be built with no system CAs.
  Startup and `--check` can then succeed while directory sign-in and alerts
  still fail.
- **rustbgpd over HTTPS:** startup is refused, because the controller could not
  verify its speaker. `ca_cert_path` alone is not enough: the system CAs load
  first, and the TLS setup fails if there are none. Unix sockets and loopback
  HTTP do not use TLS.

- **`prefixdctl`:** `operators`, `tokens` and `migrations` use only the database, so
  they do not build an HTTP client. If other commands cannot build the normal one,
  they use one that trusts no CAs. Requests to an `http://` API still work. With an
  `https://` API, or a redirect to one, the command fails with an error.
  Certificate checks are never turned off. If that client cannot be built either,
  the command fails with an error. Nothing panics. When CAs load, nothing changes.

**When CA changes take effect.** Directory sign-in and scrubbers read the CA
certificates only at startup. Alerting reads them again each time its
configuration is saved or reloaded, so a broken bundle can stop alerts while the
controller is running.

`prefixd --check` does not build the directory sign-in or alert clients, so it
cannot find their failures. Run it with the controller's own environment and
mounts. Otherwise, it may use a different CA store.

**Concurrent requests.** At most 16 sign-in starts and 16 callbacks can contact
the issuer at once. Each kind has its own slots, so starts cannot block
callbacks. Nothing waits for a slot. If none is free, the step fails
immediately as `rate_limited`, at stage `provider` with reason `issuer_busy`.

- A start takes its slot before discovery. If refused, it stores no pending
  sign-in.
- A callback takes its slot after the claim and before discovery. If refused,
  its sign-in is already used, so the user must start again. Issuer errors and
  malformed callbacks do not need a slot.
- A slot belongs to the request's future and is released after its last issuer
  request, before any grant is stored. An error, a timeout or a dropped request
  also releases it. If the server does not notice a disconnect, the 10-second
  deadline still applies.

**Accepted limit: callback slots can be filled without signing in.** Someone with
no account can start real sign-ins, then use each one's state and cookie with a
made-up code. Each callback claims its own pending row and holds a slot until its
issuer requests finish, for up to 10 seconds. While the slots are full, other
people's callbacks get `rate_limited`, and those people must start again. The HTTP
rate limiter still applies, and local sign-in is not affected. This was not
tested as an attack.

In [one test](#evidence-and-limits), a stalled issuer used up the controller's
file descriptors without this limit. With it, a detector event and a new
database connection still worked. The limit covers only issuer requests. Client
connections also use descriptors and are not limited here, so they can still use
them up.

**Adding a private CA.**

- **Bare metal:** install the CA in the operating system's trust store with
  `update-ca-certificates` or `update-ca-trust`, then restart prefixd.
- **Compose:** the image installs Debian's `ca-certificates` but runs as an
  unprivileged user. Mount a read-only PEM bundle that contains both the public
  CAs and the private CA. Set `SSL_CERT_FILE` to its path in the controller
  service, then recreate the container.

`SSL_CERT_FILE` and `SSL_CERT_DIR` replace the system store rather than adding
to it. They also affect other controller connections that use the system store,
such as alert webhooks and some rustbgpd TLS connections. That is why the
bundle needs the public CAs too.

### 10. Failures and logging

A failed sign-in step redirects (`303`) to `/login?sso_error=<code>`. The login
page maps each code to fixed text. An unknown code gets one generic message,
and the page never displays the query value. If the user is already signed in,
the page shows the message and a link to the dashboard instead of redirecting
away.

| Code | Meaning |
| --- | --- |
| `not_enabled` | OIDC is not configured |
| `login_expired` | no matching pending sign-in: it expired, was already used, or belongs to another browser or configuration; or the account was deleted after the sign-in started |
| `provider_error` | the issuer returned an OAuth error for a claimed sign-in |
| `provider_unavailable` | discovery, the key fetch or the token exchange failed, or the issuer advertises no supported signing algorithm |
| `invalid_response` | the callback was malformed, or the ID token was missing or failed verification |
| `no_role` | the role claim was missing, malformed, incomplete or had no mapped value |
| `rate_limited` | the rate limiter refused the request, or no issuer slot was free |
| `internal_error` | a database, session or other internal operation failed |

The callback accepts an issuer error without a code. It first claims the row,
then handles the error. A callback with both `code` and `error`, or neither, is
malformed, but a valid state is still consumed. If the parameters cannot be
parsed, nothing is claimed. The controller never reads `error_description` or
`error_uri`.

Middleware outside the session and rate-limit layers turns any other
non-redirect response from these two routes into this redirect. This covers a
`429`, or a session-store failure that happens outside the handler. Other
response headers are kept.

If the dashboard proxy cannot reach the controller on either of these routes,
it redirects (`303`) to the fixed location `/login?sso_error=internal_error`
and copies nothing from the request. Every other proxied route still returns
`502`. A failure between nginx and the dashboard cannot be redirected, because
nothing can serve the login page. If nginx sends a callback directly to the
controller and that connection fails, the dashboard proxy is not involved, and
nginx returns its own error. Register the callback URL that goes through the
dashboard, as the [setup guide](../how-to/oidc.md) shows.

Each failure the controller handles logs a fixed `stage` and `reason`:

- **Stages:** `configuration`, `store_login`, `claim_login`, `provider`,
  `discovery`, `token_exchange`, `id_token`, `role`, `grant`, `session` and
  `request`.
- **Reasons** come from fixed sets, such as `timeout`, `connect`,
  `untrusted_certificate`, `http_status`, `unexpected_content_type`, `response_too_large`,
  `no_supported_signing_algorithm`, `bad_signature` and `database`. A numeric
  HTTP status or SQLSTATE may be added. OAuth error codes are logged only if
  they are standard, and otherwise as `other`.
- Issuer and HTTP-library errors are never formatted into logs. Some contain
  provider text, and a token parse error holds the raw response body.

If the callback removes any RSA signing keys, it logs one warning with a count
for each fixed reason: `rsa_key_too_small`, or `rsa_key_invalid` when the modulus
is missing, empty or invalid. The warning has no key IDs or key contents, and
starting a sign-in does not log it. A token signed by a removed key still fails
as `invalid_response` at `id_token`, with the usual reason for how verification
failed.

Success logs only the actor and role. The code, state, nonce, PKCE verifier,
tokens, client secret and cookies never appear in logs, errors or responses.
The authorization URL and callback necessarily carry the state, and the
authorization URL also carries the nonce. Values held in memory use types whose
debug output is redacted.

**Request URIs** need the same protection:

- The controller has no request-URI trace layer. Its HTTP metrics use the route
  pattern.
- By default, nginx access logs include the query string, and nginx error
  entries include the full request line. In the shipped configuration, both
  callback paths, through the dashboard and direct, log without the query
  string. They also discard nginx error entries, whose format cannot be
  changed. Controller failures on these paths are logged by the controller;
  nginx connection failures still show up on every other path.
- The dashboard proxy logs only a fixed message and a known error code. An
  error object could include the callback query.

The proxy also forwards every `Set-Cookie` header of a response.

Operators must also remove the callback query from the logs of any TLS proxy in
front of prefixd. The sign-in cookie and the server-held verifier still protect
a callback URL that leaks.

### 11. The last local administrator

`DELETE /v1/operators/{id}` uses one `READ COMMITTED` transaction:

1. lock every local Admin and the target, which may not be an Admin, in one
   statement: `SELECT operator_id, role FROM operators WHERE role = 'admin' OR
   operator_id = $1 ORDER BY operator_id FOR UPDATE`;
2. return `404` if the target is missing, or `409` if it is the only Admin;
3. delete the operator's notification preferences, then the operator.

Two simultaneous deletes take the locks in the same order. The second one
waits, and PostgreSQL then leaves the deleted row out of its result. It sees
one remaining admin and refuses to delete it. If an admin was added while it
waited, it may refuse a safe delete, and a retry succeeds. Directory accounts
are never in `operators`, so they are never counted. Self-deletion is still
refused. This protects the API; it cannot stop direct SQL changes. Locking the
Admins first and then deleting a non-Admin target could deadlock with another
transaction that locks the same rows in ID order.

### 12. Writes that create lasting access

A session can end after a request is authorized but before its body arrives, or
while its write waits for a lock. Three writes create access that outlasts the
session: creating an operator, changing a password and creating an API token.
All three use one repository helper, which checks the session again in the same
transaction as the write.

`AuthPrincipal` gives the helper the facts the session was loaded with:

- **Local session:** the operator ID and password hash. axum-login has already
  matched this hash to the one stored at sign-in.
- **Directory session:** the account ID, grant ID and `config_hash`.

These values are never logged, and the type's debug output shows only the
account ID. The hash is compared in Rust, so this check does not send it to
PostgreSQL as a query parameter. The helper runs in `READ COMMITTED`,
PostgreSQL's default:

1. **Lock** in the order below. For a directory session, lock the active
   identity, then the matching grant. Then lock any local actor and any target,
   using one `SELECT ... WHERE operator_id = ANY($1) ORDER BY operator_id FOR
   UPDATE`.
2. **Check** the values read after locking. A local session needs its row, the
   same hash and the required role. A directory session needs its identity,
   grant, `config_hash` and required role. A separate statement then checks
   `expires_at > clock_timestamp()`. `NOW()` would be the transaction's start
   time.
3. **Write.** A missing target returns `404`. Inserts use `ON CONFLICT` on the
   name with `DO NOTHING`, so a duplicate does not abort the transaction.
4. **Check expiry again** as the last statement before `COMMIT`. After step 2,
   the insert can still wait for another transaction that is using the same
   name.

If either check fails, the transaction rolls back and returns `401`, even if the
name was a duplicate. Otherwise, a duplicate returns `409` and writes nothing.
The required role is Admin, or any role when changing your own password. Expiry
is decided just before `COMMIT`, so a slow commit can finish after the deadline.

Argon2 runs before the transaction. When changing their own password, the user's
current password is checked against the hash the session was loaded with. Step 2
then confirms that hash has not changed. An Admin reset does not check the
target's hash. For two resets of the same target, the last commit wins.

`prefixdctl` creates tokens through the same repository method, using an explicit
local CLI variant that no HTTP handler uses.

**Other writes.**

| Write | Why it does not use the helper |
| --- | --- |
| Directory sign-in | It creates a grant, and [section 8](#8-logout-deletion-and-cleanup) covers it. |
| Password sign-in | It needs the password, not a session. Each later request refuses the new session if the account was deleted or its hash changed. |
| Account deletion, token revocation and logout | They remove access and have no body. |
| Last sign-in, token last use and notification preferences | They grant no access. Preferences need the body limit. |
| Configuration reload | It has no body and reads files on the server. It cannot change `http.auth`, which needs a restart. |
| Playbooks, alerting and safelist | They cannot create a credential. They need the body limit. Removal checks must review them separately. |
| Correlation settings | A webhook adapter names a server environment variable but cannot set its value. Someone who already knows that secret could use it under a new source name. They need the body limit, and removal checks must review adapters. |
| `prefixdctl` and direct SQL | They need database credentials, not a session. |

**Lock order.** Transactions only move down this list:

1. one directory identity;
2. its grants;
3. local operators, all in one statement, in ascending ID order;
4. notification preferences;
5. unique keys, when inserting an operator or token.

| Transaction | Locks, in order |
| --- | --- |
| Directory sign-in | identity (upsert, which also waits for another first sign-in by the same user), then the new grant. The grant's foreign key needs `KEY SHARE` on the identity, which this transaction has already locked. |
| Directory account deletion | identity; `nextval` (no row lock); every grant; preferences |
| Protected write, directory session | identity; its grant; the target operator, for a password reset only; the write |
| Protected write, local session | the actor, plus the target for a password change; the write |
| Local account deletion | every Admin plus the target; preferences; the delete, on a row already locked |
| Last sign-in update | one operator |
| Logout, or revoking a replaced grant | one grant |
| Start, or claim | one pending sign-in |
| Preferences update | one preferences row, with no operator lock because migration 027 drops the foreign key |
| Token revocation | one token. Its audit insert waits for none of these locks. |
| Token last-use update and OIDC cleanup | only rows they can lock without waiting (`SKIP LOCKED`) |
| Session store | one session row per statement, outside these transactions |
| `prefixdctl` creation | a unique key only |

Only a transaction that holds the identity can lock several of its grants or
take another lock after a grant. Everything else that locks a grant takes that
one lock or never waits. Operator rows are always locked in ID order, and IDs
never change. An insert that waits for a name waits for a transaction that has
already taken all its other locks. `operators` and `api_tokens` have no foreign
keys, and after migration 027 none point to them. So no cycle is possible among
these transactions. Direct SQL can still break this order.

| Race | Outcome |
| --- | --- |
| Deletion, a directory logout or a password reset commits first | The write waits, reads the new state and returns `401`. |
| The write commits first | The other transaction waits. A review after it commits sees the new account, password change or token. |
| A grant expires during a lock or unique-key wait | Step 2 or 4 rolls the write back. |
| Two Admins reset each other's passwords | Both lock the two rows in ID order. The first succeeds. The second sees its own hash changed and returns `401`. |
| Two sessions change the same user's password | The first succeeds and the second returns `401`. |
| An Admin reset and that user's own change | If the reset commits first, the user's change returns `401`. Otherwise, the reset replaces the new password. |
| An Admin deletes another, who is resetting the first one's password | If the deletion commits first, the reset returns `401`. Otherwise both succeed, so the first Admin's password must be reset. |
| Deletions in either direction, or of a non-Admin | Every operator lock uses ID order, so one waits for the other. Two Admins can delete each other only while another Admin remains. |

Dropping a request rolls back the transaction, unless PostgreSQL already has the
`COMMIT`. In that case, the row locks still enforce the order.

**Limits.** The final check does not cover local logout, which removes only the
session row, so a request that was already authorized can still finish. Account
deletion and token revocation do not check the session again. Expiry is checked
just before `COMMIT`, so a slow commit can finish after the deadline.

### 13. Request body deadline

Every route allows 30 seconds in total to read a request body, starting when the
controller first polls it. Receiving data does not extend the limit. A small
body wrapper sets one deadline on that first poll and never resets it. On every
poll, it compares the clock with the deadline before it reads the inner body. It
also keeps one `Sleep`, so a stalled body is woken at the deadline. The `Sleep`
alone is not enough: if a body always has data ready, the timer may never get a
chance to fire. A body that is already known to be empty, or is never polled,
starts no timer.

From outermost to innermost, the layers are **connection close**
([below](#unread-bodies-and-connection-reuse)), CORS, OIDC failure redirects, rate
limit, 1 MiB size limit, response headers, metrics, request ID, **body
deadline**, Bearer cookie removal, the session layer, the handler's
authorization, and body reading. The layer only wraps the body. On routes that
use a session or API token, authorization finishes before the first poll, so a
slow lookup uses none of the 30 seconds. A slow database therefore cannot reject
a detector event that arrived on time. Password sign-in and webhooks start the
timer when their extractor first reads the body. Webhook HMAC checks need the
whole body, so they run after it is read.

- **Memory.** The layer wraps the body but does not read it. Buffering every
  body first would let clients without a login hold 1 MiB each. For the same
  reason, operator routes refuse a missing credential before they read a body.
  Their shared `AuthPrincipal` extractor returns `401`, as the ingest extractor
  does. A request with no credential and an invalid body therefore gets `401`,
  not a body error. Password sign-in needs the body, and webhook routes read it
  before they authenticate. Both rely on the size limit, rate limit and
  deadline.
- **Response.** The client gets `408` with the fixed JSON body
  `{"error":"request body timed out"}`. The layer returns it only if its own
  deadline ended the body read. The usual headers, request ID and metrics still
  apply.
- **Size errors.** The wrapper passes through `is_end_stream` and `size_hint`.
  It also keeps axum's error nesting, or an oversized chunked body would return
  `400` instead of `413`.
- **Connection.** The body was not fully read, so on HTTP/1 the connection close
  layer adds its header. On HTTP/2, only that request should end.
- **No changes.** Handlers read a body only through axum's `Json` or `Bytes`
  extractors, which collect all of it before the handler runs. The three
  configuration handlers that also receive extraction errors return before
  changing anything. Authentication can still remove an invalid session or
  record a token's last use before the body is read.
- **Not affected.** The limit stops only body reads, so it does not stop a
  handler that keeps working after its body is read. WebSocket upgrades have no
  body to read.

**Clients.** A `408` from this layer means nothing was accepted, so the same
event can be sent again with the same event ID. The bundled FastNetMon script
handles it like `503`: it retries with the same event ID, up to the same attempt
limit. By default, the script gives up on each attempt after 15 seconds, so it
normally never sees a `408`. Other detectors need their own retry rule for
`408`. By default, nginx reads the whole body before it
contacts the controller, so a slow client waits there under nginx's own limits.
The dashboard proxy streams the body instead.

#### Unread bodies and connection reuse

After an HTTP/1 response, hyper closes the connection if the rest of the request
body is not already there to read. A client that is not told can send its next
request on the closing connection, and that request fails. Ingest routes already
had this problem. Refusing a missing credential before the body is read adds it to
more routes.

One middleware is outside every other layer, including CORS and the rate limiter,
in both the production and test routers. It wraps the request body and records
when the body has been fully read: it starts out empty, reaches the end of its
stream after a frame, or returns `None`. A body error does not count. If an HTTP/1
response is ready and the body has not been fully read, the middleware adds
`Connection: close`. hyper then closes the connection after the response.

- **Covered:** early `401`, `403`, `404`, `408`, `413`, `429` and standby `503`
  responses, and successful responses from handlers that do not read the body. This
  replaces a special case for `408`. It must be outside the rate and size limits,
  because they refuse requests before any layer inside them runs.
- **No header from this middleware:** HTTP/2, a fully read body, a WebSocket
  upgrade, or a request framed as having no body (for example,
  `Content-Length: 0`). A `101` response needs its own `Connection: upgrade`.
- **Empty chunked bodies:** Until the terminating chunk is read, the body counts
  as unread even when it carries no data. This includes an empty chunked body
  sent by the dashboard proxy to a route that never reads it.
- **Unchanged:** the body deadline, size-limit errors (including `413` for an
  oversized chunked body), other response headers, metrics and request IDs.
- **Cost:** hyper could have kept some of these connections open, when a small unread
  body had already arrived. They now close too.
- **Routes that never read a body.** If a client sends one anyway, the connection now
  closes after the response: every `GET`, `POST /v1/auth/logout`,
  `POST /v1/config/reload`, `POST /v1/config/alerting/test`,
  `POST /v1/tokens/{name}/revoke`, `DELETE /v1/operators/{id}`,
  `DELETE /v1/sso-accounts/{id}` and `DELETE /v1/safelist/{prefix}`.
- **Dashboard proxy.** It passes the header on, so its client's connection closes
  too. That client is told, and only needs a new connection.
- **Known limit.** A client that is still sending a large body when an early response
  arrives can lose that response. This header might not prevent that. It is also not
  evidence that any dashboard error is fixed.

### 14. Removing access

A pending sign-in can finish after the group is removed if the issuer has
already issued its code with the old membership. A row can be claimed for 5
minutes. The callback then has 10 seconds for issuer requests and up to 30
seconds to get a database connection. That is 5 minutes 40 seconds, **plus time
spent in PostgreSQL, which has no fixed limit** because these statements have no
lock or statement timeout. So there is no fixed maximum, and the 10 minutes
below is a practical minimum, not a guarantee.

1. Remove the assignment and make sure the issuer uses the new membership.
   Directory sync, caches and existing issuer sessions can delay this. The
   waiting time below starts only after the issuer stops using the old
   membership.
2. Delete the account. It may be missing or already deleted. If the removal is
   urgent, also do steps 4 and 5 now, then repeat them after step 3.
3. Wait at least 10 minutes. If PostgreSQL was slow or unavailable, wait at
   least 10 minutes after it recovers, and use `pg_stat_activity` to make sure
   no older prefixd transaction is still running. Then list the accounts again,
   and delete this one if it is active. This catches a first sign-in and an
   account that was already deleted.
4. Do the final review only after step 3. Reset the password of every local
   account the person could have changed, starting with the emergency Admin. An
   Admin could have changed any of them, and logs alone cannot rule that out.
5. Use `created_by` in `GET /v1/operators` and `GET /v1/tokens` to find
   everything the person created. Include accounts whose passwords they knew or
   could have reset. Do the same for each account found, until nothing new turns
   up. `prefixdctl` accounts have no `created_by`, and `prefixdctl` tokens have
   no person's name, so review those too. Delete accounts or reset their
   passwords, and revoke tokens. After each deletion or reset, check again for
   anything that account created. A write covered by
   [section 12](#12-writes-that-create-lasting-access) either committed before
   it, and is visible now, or cannot commit.
6. Review configuration, including webhook adapters, and replace any webhook
   secret the person knew. These writes do not check the session again. Once
   authorized, a request has up to 30 seconds to read its body, starting when
   the controller first reads it. It may then keep working with no total limit.
   A lookup before that read has no fixed limit either. After a local logout, a
   request that was already authorized can also still finish. Do the final
   review after these requests have finished.
7. End open WebSockets. A directory feed ends at its grant's deadline. A local
   feed has no deadline. Restarting only the proxy does not end direct
   connections. To end every feed, restart each controller that could have one,
   following the upgrade guide's lease guidance. Leases are limited while a
   controller is stopped, and unleased rules can outlive their TTL.

### 2026-12-21 amendment: audit directory account creation and restoration

Section 7 now distinguishes first sign-in from restoration. Insert the identity
with `ON CONFLICT DO NOTHING RETURNING identity_id`. On conflict, use a separate
statement so `READ COMMITTED` sees a concurrent first sign-in that just committed.
Lock the identity with `FOR UPDATE`, apply the same start-order cutoff and read
`deleted_at` under that lock before clearing it. Keep the identity locked through
grant creation, audit and commit, in the order in section 12.

Write `sso_account.create` for an insert and `sso_account.restore` for a deleted
account that becomes active. Both use the permanent `oidc:<account_id>` as actor
and target, with empty details. A sign-in to an active account writes neither.
A failed audit insert rolls back the identity change and grant. These rows record
the account transition, not the later save of a browser session.

## Alternatives

- **A role or session version on the account.** Rejected because one sign-in
  could change another session's role, configuration or deadline.
- **Directory accounts in `operators`.** They would need null or placeholder
  passwords and roles, and every local-account query would have to exclude
  them. Separate tables enforce the boundary, but notification preferences
  lose a foreign key.
- **The grant only in the session data.** An account deletion could not find or
  revoke every grant, and later session saves could change the expiry.
- **Clock times for the deletion cutoff.** Clock changes could put an old
  sign-in after the deletion.
- **A body timer that starts on arrival or restarts per frame.** Starting on
  arrival, as tower-http's `DeadlineBody` does, counts session and token lookups.
  A slow database could then reject a detector event that arrived on time.
  Reading the inner body before checking that timer does not reliably fix this,
  because the first poll can still be pending. One example is HTTP/1 with
  `Expect: 100-continue`. `TimeoutBody` restarts its timer after each frame, so
  a slow client could hold a request open far longer than the limit.
- **Three separate session checks.** They could drift apart or use different
  lock orders.
- **The pending sign-in in the dashboard session.** Starting a sign-in would
  change an existing session, abandoned ones would last seven days, and
  concurrent callbacks could both read the same row.
- **Better Auth in the dashboard.** Its
  [Microsoft provider](https://better-auth.com/docs/authentication/microsoft)
  could sign users in, but the Rust API would still need a trusted identity
  exchange, coordinated expiry and logout. That adds a second session
  authority.
- **Trusted proxy headers.** Anyone who can reach the controller without going
  through the proxy, or past a proxy that does not strip the headers, could
  choose their own role. Grants, logout and deletion would also depend on the
  proxy.
- **Direct LDAP.** prefixd would handle directory passwords and need secure
  binds, user searches and group rules. `memberOf` omits the primary group, and
  AD's computed `tokenGroups` needs a Global Catalog for complete results
  ([AD security attributes](https://learn.microsoft.com/en-us/windows/win32/ad/security-properties)).
- **`response_mode=form_post`.** This keeps the code out of URLs, but the
  cross-site POST needs a `SameSite=None` cookie and not every issuer supports
  it.

### Connecting other directories

- **Entra ID** connects directly. Assign groups to
  [app roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps),
  which needs a license that supports group assignment, and map the `roles`
  values. Use the tenant-specific issuer.
- **AD with LDAP only** connects through an OIDC issuer such as Keycloak, with
  LDAP user federation, or Dex, with its LDAP connector. That issuer handles
  directory passwords and group searches. Check that it includes nested and
  primary groups if access depends on them.
- **SAML-only identity providers** connect through an OIDC issuer that brokers
  SAML, such as Keycloak. prefixd sees only the resulting OIDC claims.

## Consequences

- A removed group can still give access. The issuer may keep using the old
  membership for a while. After it stops, a pending sign-in can still create a
  grant, as [section 14](#14-removing-access) explains. Unless it is deleted,
  that grant lasts up to `max_session_seconds`.
- An Admin with a directory session can create API tokens and local accounts,
  and reset local passwords. These outlast the session and the directory
  assignment, so removing access also needs the review in section 14.
- A busy issuer can use all 16 slots of one kind. Extra users must try again,
  and refused callbacks must start over. Someone with no account can also fill
  the callback slots ([section 9](#9-connections-to-the-issuer)).
- Changing the `oidc` block does not remove anyone's access. It only makes that
  controller refuse sessions from the old block ([section 2](#2-configuration)).
- A new issuer URL creates new identities. So does a new client registration,
  if the issuer scopes subjects to a client as
  [Entra does](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
  Earlier audit rows keep the old actor IDs, which can still be looked up.
- Issuer, subject and display name are kept after account deletion so the audit
  trail remains usable. This is personal data and needs to be covered by the
  operator's retention policy.
- An issuer cannot connect if it advertises no algorithm on the fixed list, or
  signs ID tokens only with one that is not both advertised and on the list.
  That includes issuers that use only HMAC, ES512 or EdDSA with Ed448. Issuers
  that encrypt ID tokens, or give the role claim as a lone string, cannot
  connect either.
- An issuer cannot connect if it signs ID tokens with an RSA key smaller than
  2048 bits or larger than 4096 bits. Neither RSA nor the elliptic-curve
  algorithms on the list are quantum-safe.
- An issuer also cannot connect if its ID tokens have another standard claim of
  a type that `openidconnect` refuses, beyond the two alternate forms
  [section 9](#9-connections-to-the-issuer) allows.

### Compatibility and upgrade

- **Schema.** Migration 027 adds three tables, including
  `oidc_logins.start_order` and `oidc_identities.sign_in_cutoff`. It also adds
  the `oidc_sign_in_order` sequence and drops the foreign key from
  `notification_preferences` to `operators`. No release has included this
  migration, so it is edited in place. Any database that ran an earlier draft
  must be recreated. There is no repair code. Preferences can now belong
  to either kind of account. Each account's delete transaction removes them.
  A preferences update that was already authorized can recreate a row after
  deletion. That row grants no access, and a returning directory user may see
  those preferences again. The `operators` table and its constraints do not
  change. Dropping the key takes brief exclusive locks on both tables, within
  the migration lock timeout. The migration runs even when OIDC is disabled.
- **Upgrade and rollback.** Migration 027 is one-way. Stop every controller
  that shares the database before upgrading any of them. A rolling upgrade is
  not safe: an older controller cannot read directory sessions, and its local
  deletes lack the new checks. Rollback follows the
  [database downgrade procedure](../how-to/upgrading.md#database-schema-version-and-downgrade).
- **Sessions.** Existing local sessions stay signed in, but any password
  sign-in now always rotates the session ID.
- **Configuration.** `http.auth.oidc` is new and optional. The configuration
  API still returns only `http.auth.mode`. Operators who keep their own nginx or
  proxy configuration must apply the callback logging rules.
- **API.** New: `GET /v1/auth/oidc/login`, `GET /v1/auth/oidc/callback`,
  `GET /v1/sso-accounts` and `DELETE /v1/sso-accounts/{id}`. `/v1/auth/me` can
  include an optional `display_name`, and `/v1/health` an optional
  `oidc_enabled`. Deleting the last local admin returns `409`. Any route that
  reads a body can return `408`, and operator routes refuse a missing
  credential before they read a body. On HTTP/1, any response sent before the body
  is fully read includes `Connection: close`. The three writes in
  [section 12](#12-writes-that-create-lasting-access) return `401` if the session
  ended first.
  Password changes still apply only to local accounts.

## Evidence and limits

On 2026-11-19, local fixtures tested an earlier draft with Keycloak 26.4.0, and
with Dex 2.43.1 backed by OpenLDAP. In both, a user signed in through the login
form, received a viewer session stored in PostgreSQL and got `403` from the
admin operator list. Those checks used loopback HTTP and called the Rust routes
directly. They predate the grants, audit identities, issuer client and failure
handling in this ADR, so they are not evidence for any of them.

On 2026-11-30, experiments outside prefixd checked the library and database
behavior behind sections 8, 12 and 13. They do not test the implementation:

- **PostgreSQL 16.16:** the order of `nextval` and lock waits, the conditional
  upsert, values read after a lock wait, `clock_timestamp()`, and unique-key
  waits with and without `ON CONFLICT DO NOTHING`. The old deletion order
  deadlocked and the new one did not. The sequence kept its order after one
  forced kill.
- **axum 0.8.9, tower-http 0.7.1 and hyper 1.12.0:** deadlines from arrival,
  from the first poll and per frame; bodies that always have data ready, with and
  without the clock check; empty and unread bodies; work before and after the
  body; oversized chunked bodies; HTTP/1 first polls with and without
  `Expect: 100-continue`; and, with the arrival timer, an HTTP/1 connection
  closing after a timeout. HTTP/2 and WebSockets were not tested.

On the same day, one run on one test host sent 600 sign-in starts to a controller
whose issuer had stalled. It used the default rate limit and a limit of 1,024
descriptors for the controller's process. Before the issuer limit was added, the
controller ran out of descriptors. A detector event got no reply in 3 seconds and
a new database connection failed. Both worked again once the clients
disconnected. After the limit was added, the same run opened 16 connections to
the issuer. The most descriptors seen open was 636, of which 600 were incoming
connections that this design does not limit. The event and the new connection
both worked. The run could not separate refusals by the issuer limit from
refusals by the HTTP rate limiter. This is not a capacity test.

During review on 2026-11-30, clients connected directly to the controller and
reused connections after early refusals, before the connection close layer was
added:

- **Connection reuse:** with Bun 1.4.4, the next request failed with `ECONNRESET` in
  39 to 47 of 100 tries after a small refused body, and 97 to 99 of 100 after a
  100 KB body. None failed when the body was read first, or when the `401` included
  `Connection: close`. None failed with Node 24.
- **Through the dashboard:** the problem was not confirmed. One run had 1 unexplained
  `502` in 1,628 requests. A second run, whose pass rule was set first, had none in
  20,862.
- **Large bodies:** Node's `fetch` lost the `401` with `EPIPE` in 23 and 16 of 60
  tries at 900 KB. It always got the `401` at 300 KB or less.

Failover, replication, restores and `pg_dump` were not tested. The claims about
physical recovery rely on the order of PostgreSQL's write-ahead log.

These remain untested:

- production HTTPS, including an issuer that uses a private CA;
- a live Entra tenant, including app roles and overage markers;
- AD FS, including how it sends a single group;
- a complete sign-in through the dashboard proxy and nginx;
- a slow request body through nginx or the dashboard proxy.

The automated tests use the real issuer client over HTTPS with a private CA. They
control the order of each race, and test the WebSocket deadline on a live socket.
`openidconnect` checks the ID token's signature, issuer, audience and expiry, and
the types of its name claims. Tests cover those checks, but prefixd has no code of
its own to remove for a negative control. These fixture results do not qualify
Entra, AD FS or production use.
