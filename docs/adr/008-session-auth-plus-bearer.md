# ADR 008: Hybrid Auth -- Session Cookies + Bearer Tokens

## Status

Accepted. Amended by [ADR 034](034-source-bound-api-tokens.md) (accepted
2026-11-15): named, hashed, revocable API tokens with `ingest`, `operator` and
`admin` scopes replace the shared bearer token, ingest tokens are bound to a
detector source, and the `bearer` auth mode is removed. A bearer token replaces
the session for its request, and only the `Bearer` scheme counts as a token.
The bearer-token decision below describes the behavior before that amendment.

Amended by [ADR 035](035-directory-group-mapping.md) (accepted 2026-11-30):
dashboard sessions also support directory sign-in
through OpenID Connect, with a separate role and deadline for each sign-in.

Amended 2026-12-11: password sessions end after 7 days without a request or
30 days after sign-in, and a request extends them without saving them. See
[idle session refresh](#amendment-idle-session-refresh).

## Date

2026-01-28

## Context

prefixd has two types of clients:

1. **Browser dashboard** -- humans clicking through the UI, need login/logout, CSRF protection
2. **API clients** -- detectors (FastNetMon), CLI (`prefixdctl`), scripts -- need stateless auth

Session cookies are the right fit for browsers (HttpOnly, Secure, SameSite=Strict). Bearer tokens are the right fit for API clients (stateless, easy to rotate, works in headers).

Forcing browser users to manage bearer tokens is bad UX. Forcing API clients to do cookie-based login flows is bad DX.

## Decision

Support both auth mechanisms simultaneously:

- **Session auth**: `POST /v1/auth/login` creates a session cookie. Dashboard uses this. Stored in PostgreSQL via `tower-sessions-sqlx-store`.
- **Bearer auth**: `Authorization: Bearer <token>` header. CLI and detectors use this. Token configured in `prefixd.yaml`.
- **Auth mode `none`**: Disables all auth checks (for dev/lab environments).

Route protection:
- Public routes (health, login, metrics) -- no auth required
- Session routes (logout, me, WebSocket) -- session cookie required
- API routes (events, mitigations, etc.) -- session OR bearer accepted

```rust
// Handlers check auth via helper:
let operator = require_auth(&state, &auth_session, headers).await?;
// Returns Ok if valid session cookie OR valid bearer token
```

## Consequences

**Positive:**
- Dashboard users get proper browser auth (login form, session management, CSRF protection)
- API clients get simple token auth (one header, no state)
- Both can coexist -- a browser user and a detector can hit the same endpoint
- Auth mode `none` keeps the dev experience frictionless

**Negative:**
- Two auth paths means two things to test and secure
- Session storage in PostgreSQL adds a table and cleanup job
- Bearer token is currently a single shared secret (no per-client tokens yet);
  [ADR 034](034-source-bound-api-tokens.md) replaces it

**Future:**
- Per-client API keys with scopes and rotation: [ADR 034](034-source-bound-api-tokens.md)
- LDAP/AD integration for session auth
- OIDC/SAML for enterprise SSO

### Amendment: idle session refresh

Amended 2026-12-11.

**Context.** The session layer was configured with a 7-day inactivity expiry,
and the documentation said sessions expire after inactivity. tower-sessions
applies that expiry, and sends the cookie, only when it saves a changed
session. A request that only reads the session changes nothing, so a session
ended 7 days after sign-in even while in use. The library's `always_save`
option would save on every request. A request that loaded the session before a
concurrent logout or sign-in would then write it back and send its cookie
again, undoing the logout.

**Decision.**

- A password session ends after 7 days without a request, or 30 days after its
  sign-in, whichever comes first. The 30-day limit keeps a dashboard that
  refreshes itself from staying signed in forever. Both are constants in
  `src/auth/mod.rs`, not configuration.
- Every sign-in stores its time in the session. A session saved before that has
  none and is never extended; it ends 7 days after its last save. The sign-in
  time is the controller's clock, and the cap is exact to within host/database
  skew.
- Only a sign-in and a logout change a session. The session layer saves any
  other change with a fresh 7-day expiry, which would lift the 30-day limit.
- A middleware directly inside the auth layer runs after the handler. When the
  request did not change the session and a password user loaded from it, it
  calls `RepositoryTrait::extend_session`. That runs one `UPDATE` of the
  session row's `expiry_date`, to the earlier of now plus 7 days and sign-in
  plus 30 days. The `UPDATE` matches only a row that still exists and has not
  expired, and only when the change moves the expiry later by more than an
  hour. It uses the database clock, as session cleanup does.
- The middleware re-sends the cookie only when that row changed. The cookie
  comes from the same `SessionCookie` value as the session layer, so it has the
  same name and attributes, with a `Max-Age` of the time left. It never saves
  the session or changes its data.
- Only `credentials` mode extends sessions. In `mtls` mode no session
  authenticates a request, though a cookie left from an earlier `credentials`
  deployment still loads its user.
- A directory session is not extended. It ends at its grant deadline, which
  the `oidc_grants` table limits to 24 hours after sign-in.
- Every signed-in HTTP request counts, whatever its status, including the
  WebSocket upgrade. Frames on an open WebSocket do not. A token request
  removes the cookie before the session loads, so it extends nothing. Nor does
  a request whose session loads no user. Standby controllers extend sessions
  too: a session row is not routing state, and a standby already writes
  session rows at sign-in, logout and cleanup. `extend_session` does not check
  the controller fence, and a test extends a session on a standby.

**Why this cannot undo a logout.** An `UPDATE` never inserts. If a logout,
sign-in or cleanup deletes the row first, the `UPDATE` changes nothing and no
cookie is sent. PostgreSQL row locks serialize a concurrent `UPDATE` and
`DELETE`; an `UPDATE` waiting on a committed delete matches nothing. If the
`UPDATE` runs first, the delete still removes the row, and the cookie the
request sent names a session that no longer exists. The next request finds no
row, and the session layer removes the cookie.

**Known limitation.** A refresh can commit just before a concurrent sign-in
rotates the session, yet reach the browser after the sign-in's response. The
browser then keeps the old, deleted session's cookie, and its next request is
signed out. This needs a local user who is already signed in to sign in again,
or start a directory sign-in in another tab, while an hourly refresh is in
flight. The only effect is signing in again: the old row is gone, so the stale
cookie grants nothing. With the same ordering, a logout ends signed out
anyway. The alternative, a cookie with an absolute lifetime and an idle expiry
kept only on the server, fights tower-sessions, which sets the cookie and row
expiry together.

**Consequences.**

- An active operator stays signed in through a long incident, for up to 30
  days.
- A dashboard left open stays signed in until the 30-day limit.
- An active session costs at most one write an hour. Other signed-in requests
  run one indexed `UPDATE` that matches no row.
- The schema does not change.
