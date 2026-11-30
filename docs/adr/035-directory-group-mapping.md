# ADR 035: Map directory groups to dashboard roles

## Status

Proposed 2026-11-19 and accepted 2026-11-30. Implementation is in progress.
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
| `redirect_uri` | HTTPS URL registered with the issuer |
| `extra_scopes` | optional; `openid` and `profile` are always requested |
| `role_claim` | top-level ID token claim that holds an array of strings |
| `role_mappings` | exact, case-sensitive claim value to role; at least one |
| `max_session_seconds` | default `28800` (8 hours), from `300` (5 minutes) to `86400` (24 hours) |

Startup and `prefixd --check` refuse an invalid block, and also a missing,
empty or non-UTF-8 client secret. The error names the key and variable, never
the value. Neither contacts the issuer, so an issuer outage cannot stop the
controller from starting.

`config_hash` is the SHA-256 of the whole serialized block. It covers the name
of the secret variable but not its value, so rotating the secret ends no
session. Any other change, including a shorter session limit, ends existing
directory sessions on that controller when it restarts. Hashing the whole block
means a field added later is covered by default.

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

After discovery, it stores one row and redirects to the issuer:

```sql
CREATE TABLE oidc_logins (
    state_hash    BYTEA PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash  BYTEA NOT NULL CHECK (octet_length(browser_hash) = 32),
    config_hash   BYTEA NOT NULL CHECK (octet_length(config_hash) = 32),
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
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
RETURNING nonce, pkce_verifier;
```

- **Replay.** Exactly one of two identical callbacks gets the row, on whichever
  controller each one lands. The row stays consumed if a later step fails.
- **Other browsers.** A callback without the matching cookie, or with the wrong
  state, consumes nothing. An attacker cannot finish their own sign-in in
  someone else's browser, or cancel someone else's. A leaked callback URL is
  not enough to sign in, because it contains neither the cookie nor the
  verifier.
- **Several tabs.** A second sign-in replaces the cookie. The first tab's
  callback then fails, but the second still works.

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
    UNIQUE (issuer, subject)
);
```

The row is both the account and its permanent audit identity. No code path
deletes it. Deleting the account sets `deleted_at`. The next successful sign-in
for the same issuer and subject clears it and keeps the same ID. The identity
has no role.

**Actor.** The actor is `oidc:<identity_id>` (41 characters). It serves as the
username for every existing audit write, `created_by` field and log line, so no
audit write changes. Local usernames cannot contain `:`, so the two kinds of
actor cannot collide.

**Display name.** It comes from the ID token's `preferred_username`, or `name`
if `preferred_username` is missing or unusable. The username comes first because
the display name mainly helps an Admin match an actor to a person, and full
names are often shared. A usable value is not empty after cleaning. Cleaning
removes control characters, Unicode line and paragraph separators and
bidirectional controls, then trims the value and cuts it to 128 characters. If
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
- For a local ID, `get_user` reads `operators` as it does today. For a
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

1. inserts the identity, or on an `(issuer, subject)` conflict updates its
   display name and last sign-in and clears `deleted_at`; either way, it holds
   the row lock until commit;
2. inserts the grant.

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
  caller's own account. In one transaction, it sets `deleted_at` (locking the
  identity), then deletes every grant and the notification preferences. It
  returns `404` if the account is unknown or already deleted.
- **Cleanup** runs every minute and deletes expired sessions, pending sign-ins
  and grants. The two `oidc_` deletes use `FOR UPDATE SKIP LOCKED`, so they
  never wait for a sign-in or an account deletion. A failed pass is logged and
  retried. This replaces the tower-sessions cleanup loop, which stops for good
  after its first error. Expiry never depends on cleanup.

| Race | Outcome |
| --- | --- |
| Two sign-ins for one new user | The unique key and row lock give both the same identity. Each gets its own grant. |
| Sign-in commits, then deletion | Deletion waits for the identity lock. Its next statement sees the new grant and removes it. |
| Deletion commits, then sign-in | Sign-in reactivates the account with the same ID. Old grants stay gone. |
| Identical callbacks | The atomic claim lets only one reach the issuer. |
| Sign-ins on two devices or POPs | Each grant keeps its own role, configuration and deadline. |

Deletion is not a ban. A user who still has a mapped group can sign in again.
To remove access, remove the directory assignment first, then delete the
account to end current grants.

As with local accounts today, logging out or deleting an account does not close
a WebSocket that is already open. A directory WebSocket still closes at its
grant's deadline.

### 9. Connections to the issuer

The controller uses its existing reqwest 0.13 client for issuer requests.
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
| `login_expired` | no matching pending sign-in: it expired, was already used, or belongs to another browser or configuration |
| `provider_error` | the issuer returned an OAuth error for a claimed sign-in |
| `provider_unavailable` | discovery, the key fetch or the token exchange failed, or the issuer advertises no supported signing algorithm |
| `invalid_response` | the callback was malformed, or the ID token was missing or failed verification |
| `no_role` | the role claim was missing, malformed, incomplete or had no mapped value |
| `rate_limited` | the rate limiter refused the request |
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
  `untrusted_certificate`, `http_status`, `response_too_large`,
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
- The shipped nginx configuration inherits an access log that includes the
  query string, and nginx error entries include the full request line. Both
  callback paths, through the dashboard and direct, will log without the query
  string. They will also discard nginx error entries, whose format cannot be
  changed. Controller failures on these paths are logged by the controller;
  nginx connection failures still show up on every other path.
- The dashboard proxy logs whole error objects today. If its API URL is
  invalid, that includes the callback query. It will log only a fixed message
  and a known error code.
- The proxy also keeps only the last `Set-Cookie` header of a response. The
  callback sets the session cookie and clears the sign-in cookie, so the proxy
  must forward both.

Operators must also remove the callback query from the logs of any TLS proxy in
front of prefixd. The sign-in cookie and the server-held verifier still protect
a callback URL that leaks.

### 11. The last local administrator

`DELETE /v1/operators/{id}` uses one `READ COMMITTED` transaction:

1. lock every local admin with `SELECT operator_id FROM operators WHERE role =
   'admin' ORDER BY operator_id FOR UPDATE`;
2. return `409` if the target is the only row returned;
3. delete the operator's notification preferences, then the operator.

Two simultaneous deletes take the locks in the same order. The second one
waits, and PostgreSQL then leaves the deleted row out of its result. It sees
one remaining admin and refuses to delete it. If an admin was added while it
waited, it may refuse a safe delete, and a retry succeeds. Directory accounts
are never in `operators`, so they are never counted. Self-deletion is still
refused. This protects the API; it cannot stop direct SQL changes.

## Alternatives

- **A role or session version on the account.** Rejected because one sign-in
  could change another session's role, configuration or deadline.
- **Directory accounts in `operators`.** They would need null or placeholder
  passwords and roles, and every local-account query would have to exclude
  them. Separate tables enforce the boundary, but notification preferences
  lose a foreign key.
- **The grant only in the session data.** An account deletion could not find or
  revoke every grant, and later session saves could change the expiry.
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

- A removed group can still give access until the grant expires, which is at
  most `max_session_seconds` after sign-in.
- An Admin with a directory session can create API tokens and local accounts.
  These outlast the session and the directory assignment. When an admin leaves,
  review rows whose `created_by` is that person's actor.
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

- **Schema.** Migration 027 adds the three tables and drops the foreign key
  from `notification_preferences` to `operators`. Preferences can then belong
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
  `oidc_enabled`. Deleting the last local admin returns `409`.
  Password changes still apply only to local accounts.

## Evidence and limits

On 2026-11-19, local fixtures tested an earlier draft with Keycloak 26.4.0, and
with Dex 2.43.1 backed by OpenLDAP. In both, a user signed in through the login
form, received a viewer session stored in PostgreSQL and got `403` from the
admin operator list. Those checks used loopback HTTP and called the Rust routes
directly. They predate the grants, audit identities, issuer client and failure
handling in this ADR, so they are not evidence for any of them.

These remain untested:

- production HTTPS, including an issuer that uses a private CA;
- a live Entra tenant, including app roles and overage markers;
- AD FS, including how it sends a single group;
- a complete sign-in through the dashboard proxy and nginx.

Implementation must test each rule in this ADR and show that each new check
fails when its protection is removed. HTTPS tests must use the real client with
a private CA. Races must use controlled interleavings, and the WebSocket
deadline must be tested on a live socket. Fixture results must not be described
as Entra, AD FS or production qualification.
